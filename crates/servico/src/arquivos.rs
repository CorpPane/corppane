//! Arquivos da VPS sob `/api/v1/areas/{area}/arquivos/*` (Onda 2: `PS-A1..A12`, `PS-C1`, `PS-C3`).
//!
//! - Confinamento atômico pelo kernel via `rustix::fs::openat2` (`RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), sem `unsafe` (`PS-A3`).
//! - Links simbólicos nunca são seguidos (`tipo: "link"`, `destino_interno` só quando lexicalmente
//!   dentro da área e não protegido).
//! - Política única de caminhos ocultos (`.git` → `404`) e trancados (`403` para admin e usuário,
//!   comparados após NFC + minúsculas por componente, `PS-A6`), com registro de segurança sem conteúdo.
//! - Streaming real em blocos de `64 KiB` por `pread` no mesmo `fd` (`Body::from_stream`), com
//!   `Range` / `206` / `416` / `If-Range` forte / `If-None-Match` (`304`), aborto sem zeros se o
//!   arquivo encolher, fechamento imediato do `fd` na queda ou após `60 s` sem consumo, e tetos
//!   `<= 8` streams/pessoa, `<= 48` global e `<= 600 req/min`/pessoa (`PS-A11`).
//! - Escrita atômica via `dirfd` + `O_CREAT|O_EXCL` + `fchmod 0660` + `fchown` + `sync_data` +
//!   `renameat`, com `409 Conflict` (`etag_atual`), `Idempotency-Key` e guarda `PS-A7` para arquivos
//!   de execução automática.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use icu_normalizer::ComposingNormalizerBorrowed;
use nucleo_arquivos_eventos::c5::repositorio::ResultadoIdempotenciaHttp;
use nucleo_fundacao::confinado::openat2_confinado;
use rustix::fs::{
    AtFlags, CWD, FileType, Gid, Mode, OFlags, RawDir, RenameFlags, ResolveFlags, SeekFrom, Stat,
    StatVfsMountFlags, fchmod, fchown, fstat, fstatvfs, mkdirat, openat, readlinkat, renameat,
    renameat_with, seek, statat, unlinkat,
};
use rustix::io::Errno;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::api::ErroApi;
use crate::areas::AreaRegistro;
use crate::arquivos_pdf::{
    self, ERRO_GENERICO_PDF, MAX_PDF_BYTES, MAX_PDF_PAGINAS, chave_cache_meta, chave_cache_pagina,
};
use crate::autenticacao::Ator;
use crate::seguranca::{Identidade, Vaga, Vagas};
use crate::{Publico, Srv, travar, util};

pub const MAX_TEXTO_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PREVIA_BYTES: usize = 5 * 1024 * 1024;
/// Leitura de texto por faixa (visualizador de mídia): tamanho padrão e teto de uma faixa.
pub const FAIXA_TEXTO_PADRAO: usize = 256 * 1024;
pub const FAIXA_TEXTO_MAX: usize = 1024 * 1024;
pub const BLOCO_STREAM_BYTES: usize = 64 * 1024;
pub const TETO_STREAMS_PESSOA: usize = 8;
pub const TETO_STREAMS_GLOBAL: usize = 48;
pub const TETO_REQ_MIN_CONTEUDO: usize = 600;
pub const TETO_BUSCAS_PESSOA: usize = 2;
pub const TETO_BUSCAS_GLOBAL: usize = 8;
pub const TETO_REQ_MIN_BUSCA: usize = 60;
pub const TETO_VERSOES_PESSOA: usize = 2;
pub const TETO_VERSOES_GLOBAL: usize = 6;
pub const TETO_REQ_MIN_VERSOES: usize = 60;
pub const TETO_ARVORES_PESSOA: usize = 6;
pub const TETO_ARVORES_GLOBAL: usize = 24;
pub const TETO_REQ_MIN_ARVORE: usize = 300;
pub const TETO_TEXTOS_PESSOA: usize = 8;
pub const TETO_TEXTOS_GLOBAL: usize = 32;
pub use crate::arquivos_pdf::{TETO_RENDERS_PDF_GLOBAL, TETO_RENDERS_PDF_PESSOA};
pub const TIMEOUT_STREAM_OCIOSO: Duration = Duration::from_secs(60);
pub const TIMEOUT_BUSCA: Duration = Duration::from_secs(2);
pub const TETO_NOS_BUSCA: usize = 50_000;
pub const TIMEOUT_ARVORE: Duration = Duration::from_secs(3);
pub const TETO_NOS_ARVORE: usize = 20_000;
const MAX_DIFF_GIT_BYTES: usize = 1024 * 1024;
const TIMEOUT_GIT: Duration = Duration::from_secs(5);
const RLIMIT_CPU_GIT: u64 = 10;
const RLIMIT_NOFILE_GIT: u64 = 64;

const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

const PASTAS_PULAR_BUSCA: &[&str] = &[
    ".git",
    ".secrets",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".next",
    "dist",
];

// ------------------------------------------------------------ auditoria e erros

fn auditar_recusa(srv: &Srv, pessoa: &str, area: &str, caminho: &str, motivo: &str) {
    srv.banco.auditar(json!({
        "tipo": "arquivos.recusa",
        "pessoa": pessoa,
        "area": area,
        "caminho": caminho,
        "motivo": motivo,
    }));
}

pub(crate) fn erro_429(mensagem: &str, retry_after_s: u64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({
            "ok": false,
            "erro": {
                "codigo": "acesso.taxa_excedida",
                "mensagem": mensagem,
                "pode_repetir": true,
            }
        })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&retry_after_s.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

#[allow(clippy::result_large_err)]
fn conferir_taxa_operacao(
    srv: &Srv,
    pessoa: &str,
    bucket: &'static str,
    limite: usize,
    mensagem: &str,
) -> Result<(), Response> {
    if let Err(espera) = srv.taxa.contar_com_espera(pessoa, bucket, limite) {
        return Err(erro_429(mensagem, espera));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn conferir_taxa_conteudo(srv: &Srv, pessoa: &str) -> Result<(), Response> {
    conferir_taxa_operacao(
        srv,
        pessoa,
        "arquivos_conteudo",
        TETO_REQ_MIN_CONTEUDO,
        "Limite de 600 pedidos/min de arquivos excedido.",
    )
}

#[allow(clippy::result_large_err)]
fn pegar_vagas_operacao(
    vagas: &Arc<Vagas>,
    prefixo: &str,
    pessoa: &str,
    teto_pessoa: usize,
    teto_global: usize,
    msg_pessoa: &str,
    msg_global: &str,
) -> Result<(Vaga, Vaga), Response> {
    let chave_p = format!("{prefixo}:p:{pessoa}");
    let Some(vp) = vagas.pegar(&chave_p, teto_pessoa) else {
        return Err(erro_429(msg_pessoa, 2));
    };
    let chave_g = format!("{prefixo}:__global__");
    let Some(vg) = vagas.pegar(&chave_g, teto_global) else {
        return Err(erro_429(msg_global, 2));
    };
    Ok((vp, vg))
}

// ------------------------------------------------------------ validação lexical (PS-A2)

fn decodificar_query_uma_vez(bruto: &str) -> Option<String> {
    let b = bruto.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = b.get(i + 1..i + 3)?;
                let hex = std::str::from_utf8(h).ok()?;
                let val = u8::from_str_radix(hex, 16).ok()?;
                out.push(val);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            x => {
                out.push(x);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[allow(clippy::result_large_err)]
fn extrair_query_estrita(uri: &Uri) -> Result<HashMap<String, String>, ErroApi> {
    let mut mapa = HashMap::new();
    let Some(q) = uri.query() else {
        return Ok(mapa);
    };
    if q.is_empty() {
        return Ok(mapa);
    }
    for par in q.split('&') {
        if par.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = par.split_once('=').unwrap_or((par, ""));
        let k = decodificar_query_uma_vez(k_raw).ok_or_else(|| {
            ErroApi::novo(
                400,
                "arquivo.caminho_invalido",
                "Parâmetro de consulta com codificação inválida (PS-A2).",
                false,
            )
        })?;
        let v = decodificar_query_uma_vez(v_raw).ok_or_else(|| {
            ErroApi::novo(
                400,
                "arquivo.caminho_invalido",
                "Valor de consulta com codificação inválida (PS-A2).",
                false,
            )
        })?;
        mapa.insert(k, v);
    }
    Ok(mapa)
}

/// PS-A2: validação lexical estrita após única decodificação.
#[allow(clippy::result_large_err)]
pub fn validar_caminho_relativo(bruto: &str, permitir_vazio: bool) -> Result<String, ErroApi> {
    if bruto.is_empty() {
        if permitir_vazio {
            return Ok(String::new());
        }
        return Err(ErroApi::novo(
            400,
            "arquivo.caminho_invalido",
            "Caminho obrigatório ausente (PS-A2).",
            false,
        ));
    }
    if bruto.len() > 1024
        || bruto.starts_with('/')
        || bruto.ends_with('/')
        || bruto.contains('\\')
        || bruto.contains('\0')
        || bruto.chars().any(char::is_control)
    {
        return Err(ErroApi::novo(
            400,
            "arquivo.caminho_invalido",
            "Caminho relativo inválido (PS-A2).",
            false,
        ));
    }
    let mut qtd = 0usize;
    for seg in bruto.split('/') {
        qtd += 1;
        if qtd > 64 || seg.is_empty() || seg == "." || seg == ".." || seg.len() > 255 {
            return Err(ErroApi::novo(
                400,
                "arquivo.caminho_invalido",
                "Segmento de caminho inválido (PS-A2).",
                false,
            ));
        }
    }
    Ok(bruto.to_owned())
}

// ------------------------------------------------------------ PS-A6 / PS-A7 / M-73

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NivelSensivel {
    Normal,
    OcultoGit,
    Trancado,
}

fn normalizar_comp_nfc_lower(seg: &str) -> String {
    let nfc = ComposingNormalizerBorrowed::new_nfc().normalize(seg);
    nfc.to_lowercase()
}

fn eh_chave_ssh_privada(n: &str) -> bool {
    if n.ends_with(".pub") {
        return false;
    }
    for pref in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        if n == pref {
            return true;
        }
        if let Some(resto) = n.strip_prefix(pref)
            && resto.starts_with(['_', '-', '.'])
        {
            return true;
        }
    }
    false
}

fn componente_eh_trancado_nfc(n: &str, anterior: Option<&str>) -> bool {
    const PASTAS_OU_EXATOS: &[&str] = &[
        ".secrets",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".env",
        ".envrc",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "auth.json",
    ];
    const EXTENSOES: &[&str] = &[
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cookies",
    ];
    if PASTAS_OU_EXATOS.contains(&n) || EXTENSOES.iter().any(|e| n.ends_with(e)) {
        return true;
    }
    if n == "gcloud" && anterior == Some(".config") {
        return true;
    }
    if n == "settings.local.json" && anterior == Some(".claude") {
        return true;
    }
    if let Some(resto) = n.strip_prefix(".env.") {
        return !matches!(resto, "example" | "sample" | "template" | "dist");
    }
    if eh_chave_ssh_privada(n) {
        return true;
    }
    if n.ends_with(".json")
        && (n.starts_with("credentials")
            || n.ends_with("-credentials.json")
            || n.starts_with("service-account")
            || n.starts_with("token")
            || n.starts_with("cookies")
            || n.starts_with("storage-state")
            || n.starts_with("storagestate"))
    {
        return true;
    }
    false
}

/// PS-A6: política única e idêntica para administrador e usuário, após NFC + minúsculas por componente.
pub fn classificar_sensivel(rel: &str) -> NivelSensivel {
    if rel.is_empty() {
        return NivelSensivel::Normal;
    }
    let segs: Vec<String> = rel.split('/').map(normalizar_comp_nfc_lower).collect();
    if segs.iter().any(|s| s == ".git") {
        return NivelSensivel::OcultoGit;
    }
    let mut anterior: Option<&str> = None;
    for s in &segs {
        if componente_eh_trancado_nfc(s, anterior) {
            return NivelSensivel::Trancado;
        }
        anterior = Some(s.as_str());
    }
    NivelSensivel::Normal
}

/// PS-A7: arquivos e pastas que disparam execução automática na próxima sessão ou commit.
pub fn eh_execucao_automatica(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let segs: Vec<String> = rel.split('/').map(normalizar_comp_nfc_lower).collect();
    let mut anterior: Option<&str> = None;
    for s in &segs {
        if matches!(
            s.as_str(),
            ".mcp.json" | ".envrc" | ".codex" | ".husky" | ".githooks"
        ) {
            return true;
        }
        if anterior == Some(".claude")
            && (s == "hooks" || (s.starts_with("settings") && s.ends_with(".json")))
        {
            return true;
        }
        if anterior == Some(".github") && s == "workflows" {
            return true;
        }
        anterior = Some(s.as_str());
    }
    false
}

/// A2 (`PS-A6`/`PS-A7`): diretórios ancestrais cujos filhos disparam regras contextuais de
/// sensibilidade ou autoexecução. Renomear tendo qualquer um deles na origem ou no destino exige
/// administrador humano + `confirmacao_execucao: true`.
pub fn eh_ancestral_regra_contextual(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    rel.split('/').map(normalizar_comp_nfc_lower).any(|s| {
        matches!(
            s.as_str(),
            ".claude" | ".github" | ".config" | ".codex" | ".husky" | ".githooks"
        )
    })
}

/// M-73: caracteres de direção bidi, largura zero, tags ou controle (alinhado com `revelar.js`).
pub fn tem_anomalia_unicode(texto: &str, permitir_cr: bool) -> bool {
    texto.chars().any(|c| {
        let cp = c as u32;
        let direcao = cp == 0x061C
            || cp == 0x200E
            || cp == 0x200F
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp);
        let largura_zero = (0x200B..=0x200D).contains(&cp)
            || cp == 0x2060
            || cp == 0xFEFF
            || (0xE0000..=0xE007F).contains(&cp);
        let controle = (cp <= 0x1F && cp != 0x09 && cp != 0x0A && !(permitir_cr && cp == 0x0D))
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp);
        direcao || largura_zero || controle
    })
}

fn escapar_nome_nao_utf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(e) => {
                let valid_len = e.valid_up_to();
                if valid_len > 0
                    && let Ok(s) = std::str::from_utf8(&rest[..valid_len])
                {
                    out.push_str(s);
                }
                let err_len = e.error_len().unwrap_or(1);
                for b in &rest[valid_len..valid_len + err_len] {
                    out.push_str(&format!("\\x{b:02X}"));
                }
                rest = &rest[valid_len + err_len..];
            }
        }
    }
    out
}

// ------------------------------------------------------------ autorização (PS-A4, PS-C1)

struct CtxArea {
    ator: Ator,
    area: AreaRegistro,
    papel_area: String,
    raiz: PathBuf,
}

#[allow(clippy::result_large_err)]
async fn autorizar_arquivos(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    exigir_escrita: bool,
    caminho_log: &str,
) -> Result<CtxArea, ErroApi> {
    let ator = ident.ator()?;
    if !ator.humano() {
        auditar_recusa(
            srv,
            &ator.pessoa,
            area_id,
            caminho_log,
            "tipo_ator_nao_humano",
        );
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Acesso a arquivos da VPS exige sessão humana (PS-A4).",
            false,
        ));
    }
    let pessoa_norm = ator.pessoa.trim().to_ascii_lowercase();
    let escopo: Option<String> = sqlx::query_scalar(
        "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar escopo_acesso: {e}")))?;
    match escopo.as_deref() {
        Some("completo") => {}
        Some("so_apps") => {
            auditar_recusa(srv, &ator.pessoa, area_id, caminho_log, "escopo_so_apps");
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Contas com escopo so_apps não acessam arquivos da VPS (PS-A4).",
                false,
            ));
        }
        None | Some(_) => {
            auditar_recusa(
                srv,
                &ator.pessoa,
                area_id,
                caminho_log,
                "conta_sem_escopo_arquivos",
            );
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Conta sem escopo autorizado para arquivos da VPS (PS-A4).",
                false,
            ));
        }
    }
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Serviço de áreas indisponível.",
            true,
        ));
    };
    let (area, papel_area) = nucleo
        .areas_srv
        .autorizar_ativa(&ator, area_id, false)
        .await?;
    if exigir_escrita && papel_area == "somente_leitura" {
        auditar_recusa(
            srv,
            &ator.pessoa,
            &area.id,
            caminho_log,
            "papel_somente_leitura",
        );
        return Err(ErroApi::novo(
            403,
            "area.somente_leitura",
            "Área em modo somente leitura para esta conta.",
            false,
        ));
    }
    let raiz = PathBuf::from(&area.caminho);
    if crate::config::caminho_raiz_proibido(&raiz) {
        auditar_recusa(srv, &ator.pessoa, &area.id, caminho_log, "raiz_proibida");
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz da área recusada pela política de segurança (PS-A1).",
            false,
        ));
    }
    Ok(CtxArea {
        ator,
        area,
        papel_area,
        raiz,
    })
}

#[allow(clippy::result_large_err)]
fn conferir_sensivel_leitura(ctx: &CtxArea, srv: &Srv, cam: &str) -> Result<(), ErroApi> {
    match classificar_sensivel(cam) {
        NivelSensivel::Normal => Ok(()),
        NivelSensivel::OcultoGit => {
            auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, cam, "oculto_git");
            Err(ErroApi::novo(
                404,
                "arquivo.nao_encontrado",
                "Arquivo não encontrado.",
                false,
            ))
        }
        NivelSensivel::Trancado => {
            auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, cam, "trancado_ps_a6");
            Err(ErroApi::novo(
                403,
                "arquivo.trancado",
                "Item protegido pela política de segurança (PS-A6).",
                false,
            ))
        }
    }
}

#[allow(clippy::result_large_err)]
fn conferir_sensivel_escrita(
    ctx: &CtxArea,
    srv: &Srv,
    cam: &str,
    confirmacao_execucao: bool,
) -> Result<(), ErroApi> {
    match classificar_sensivel(cam) {
        NivelSensivel::OcultoGit => {
            auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, cam, "escrita_git");
            return Err(ErroApi::novo(
                403,
                "arquivo.trancado",
                "Escrita proibida em .git (PS-A6/PS-A7).",
                false,
            ));
        }
        NivelSensivel::Trancado => {
            auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, cam, "escrita_trancado");
            return Err(ErroApi::novo(
                403,
                "arquivo.trancado",
                "Escrita proibida em item protegido (PS-A6).",
                false,
            ));
        }
        NivelSensivel::Normal => {}
    }
    if eh_execucao_automatica(cam)
        && (!ctx.ator.admin() || !ctx.ator.humano() || !confirmacao_execucao)
    {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "execucao_automatica_sem_confirmacao",
        );
        return Err(ErroApi::novo(
            403,
            "arquivo.execucao_automatica",
            "Alteração em arquivo de execução automática exige administrador humano e confirmação explícita (PS-A7).",
            false,
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ confinamento kernel openat2 (PS-A3)

#[allow(clippy::result_large_err)]
fn abrir_raiz_fd(raiz: &Path) -> Result<rustix::fd::OwnedFd, ErroApi> {
    openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR => ErroApi::novo(
            404,
            "area.raiz_indisponivel",
            "Pasta raiz da área não encontrada.",
            false,
        ),
        _ => ErroApi::interno(&format!("abrir raiz da área: {e}")),
    })
}

#[allow(clippy::result_large_err)]
fn mapear_errno_leitura(e: Errno, ctx: &CtxArea, srv: &Srv, cam: &str) -> ErroApi {
    match e {
        Errno::LOOP => {
            auditar_recusa(
                srv,
                &ctx.ator.pessoa,
                &ctx.area.id,
                cam,
                "symlink_bloqueado",
            );
            ErroApi::novo(
                403,
                "arquivo.link_nao_seguido",
                "Links simbólicos não são seguidos (PS-A3).",
                false,
            )
        }
        Errno::XDEV => {
            auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, cam, "escape_ou_xdev");
            ErroApi::novo(
                403,
                "arquivo.fora_da_area",
                "Caminho fora dos limites da área (PS-A3).",
                false,
            )
        }
        Errno::NOENT | Errno::NOTDIR | Errno::ISDIR => ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Arquivo ou pasta não encontrado.",
            false,
        ),
        Errno::ACCESS | Errno::PERM => ErroApi::novo(
            403,
            "acesso.proibido",
            "Sem permissão do sistema operacional para acessar o item.",
            false,
        ),
        _ => ErroApi::interno(&format!("openat2 leitura: {e}")),
    }
}

#[allow(clippy::result_large_err)]
fn mapear_errno_escrita(e: Errno, ctx: &CtxArea, srv: &Srv, cam: &str) -> ErroApi {
    match e {
        Errno::ROFS => {
            auditar_recusa(
                srv,
                &ctx.ator.pessoa,
                &ctx.area.id,
                cam,
                "fs_somente_leitura",
            );
            ErroApi::novo(
                403,
                "area.somente_leitura",
                "Área montada em modo somente leitura.",
                false,
            )
        }
        Errno::EXIST => ErroApi::novo(
            409,
            "arquivo.existe",
            "Já existe um item neste caminho.",
            false,
        ),
        Errno::NOTEMPTY => ErroApi::novo(
            409,
            "arquivo.pasta_nao_vazia",
            "Pasta não está vazia; confirme exclusão recursiva.",
            false,
        ),
        Errno::INVAL => ErroApi::invalido("Operação inválida no caminho informado."),
        Errno::ACCESS | Errno::PERM => ErroApi::novo(
            403,
            "area.somente_leitura",
            "Sem permissão de escrita nesta área.",
            false,
        ),
        other => mapear_errno_leitura(other, ctx, srv, cam),
    }
}

#[allow(clippy::result_large_err)]
fn abrir_pasta_confinada(
    raiz_fd: &rustix::fd::OwnedFd,
    rel: &str,
    ctx: &CtxArea,
    srv: &Srv,
) -> Result<rustix::fd::OwnedFd, ErroApi> {
    let alvo = if rel.is_empty() { "." } else { rel };
    openat2_confinado(
        raiz_fd,
        alvo,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_leitura(e, ctx, srv, rel))
}

#[allow(clippy::result_large_err)]
fn abrir_arquivo_regular(
    raiz_fd: &rustix::fd::OwnedFd,
    rel: &str,
    ctx: &CtxArea,
    srv: &Srv,
) -> Result<(rustix::fd::OwnedFd, Stat), ErroApi> {
    let fd = openat2_confinado(
        raiz_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_leitura(e, ctx, srv, rel))?;
    let st = fstat(&fd).map_err(|e| ErroApi::interno(&format!("fstat: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        // PS-A3: FIFO, socket, dispositivo ou pasta -> 404 sem travar.
        return Err(ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Arquivo regular não encontrado.",
            false,
        ));
    }
    Ok((fd, st))
}

fn dividir_pai_e_nome(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((pai, nome)) => (pai, nome),
        None => ("", rel),
    }
}

/// Resolve destino lexical de symlink dentro da área (sem tocar disco).
/// Só devolve `Some(rel)` se o destino ficar estritamente dentro da área, passar por `PS-A2`
/// e não for `.git` nem trancado (`PS-A6`).
fn destino_interno_symlink(pai_rel: &str, alvo_raw: &CStr, raiz_area: &Path) -> Option<String> {
    let alvo = alvo_raw.to_str().ok()?;
    if alvo.is_empty() || alvo.contains('\0') || alvo.contains('\\') {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    let relativo = if alvo.starts_with('/') {
        let raiz_str = raiz_area.to_str()?;
        let pref = raiz_str.trim_end_matches('/');
        alvo.strip_prefix(pref)?.strip_prefix('/')?
    } else {
        if !pai_rel.is_empty() {
            segs.extend(pai_rel.split('/'));
        }
        alvo
    };
    for comp in relativo.split('/') {
        match comp {
            "" | "." => continue,
            ".." => {
                segs.pop()?;
            }
            s => segs.push(s),
        }
    }
    if segs.is_empty() {
        return None;
    }
    let candidato = segs.join("/");
    let validado = validar_caminho_relativo(&candidato, false).ok()?;
    if classificar_sensivel(&validado) != NivelSensivel::Normal {
        return None;
    }
    Some(validado)
}

fn ler_gid_do_grupo(grupo_so: &str, dir_fd: &rustix::fd::OwnedFd) -> Option<Gid> {
    let nome = grupo_so.trim();
    if !nome.is_empty() {
        if let Ok(raw) = nome.parse::<u32>() {
            return Some(Gid::from_raw(raw));
        }
        if let Ok(txt) = std::fs::read_to_string("/etc/group") {
            for linha in txt.lines() {
                let mut partes = linha.split(':');
                let Some(g_nome) = partes.next() else {
                    continue;
                };
                if g_nome == nome {
                    let _ = partes.next();
                    if let Some(gid_s) = partes.next()
                        && let Ok(raw) = gid_s.parse::<u32>()
                    {
                        return Some(Gid::from_raw(raw));
                    }
                }
            }
        }
    }
    fstat(dir_fd).ok().map(|st| Gid::from_raw(st.st_gid))
}

fn fs_somente_leitura(fd: &rustix::fd::OwnedFd) -> bool {
    fstatvfs(fd)
        .map(|s| s.f_flag.contains(StatVfsMountFlags::RDONLY))
        .unwrap_or(false)
}

// ------------------------------------------------------------ ETag, datas, MIME, ordenação

/// PS-A11: ETag forte `"<dev>-<ino>-<size>-<mtime_ns>-<ctime_ns>"` (nunca `W/`).
pub fn etag_forte(st: &Stat) -> String {
    let mtime_ns = i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec);
    let ctime_ns = i128::from(st.st_ctime) * 1_000_000_000 + i128::from(st.st_ctime_nsec);
    format!(
        "\"{}-{}-{}-{}-{}\"",
        st.st_dev, st.st_ino, st.st_size, mtime_ns, ctime_ns
    )
}

fn mtime_iso(st: &Stat) -> Option<String> {
    let nanos = i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec);
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .map(util::hora_de)
}

fn extensao_lower(nome: &str) -> Option<String> {
    let base = nome.rsplit('/').next().unwrap_or(nome);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn ftyp_tem_marca(b: &[u8], marcas: &[&[u8; 4]]) -> bool {
    if b.len() < 12 || &b[4..8] != b"ftyp" {
        return false;
    }
    let box_len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let fim = box_len.clamp(12, b.len());
    if marcas.iter().any(|m| &b[8..12] == m.as_slice()) {
        return true;
    }
    // Compatible brands começam no offset 16 em blocos de 4 bytes.
    let mut off = 16usize;
    while off + 4 <= fim {
        let slice = &b[off..off + 4];
        if marcas.iter().any(|m| slice == m.as_slice()) {
            return true;
        }
        off += 4;
    }
    false
}

fn parece_svg(prefixo: &[u8]) -> bool {
    let sem_bom = prefixo.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(prefixo);
    let Ok(txt) = std::str::from_utf8(sem_bom) else {
        // Permite truncamento no meio de um caractere UTF-8 no limite de 1024 B.
        let lim = sem_bom.len().saturating_sub(3);
        let Ok(txt2) = std::str::from_utf8(&sem_bom[..lim]) else {
            return false;
        };
        return verificar_marcacao_svg(txt2);
    };
    verificar_marcacao_svg(txt)
}

fn verificar_marcacao_svg(txt: &str) -> bool {
    let low = txt.trim_start().to_ascii_lowercase();
    if low.contains("<html") || low.contains("<!doctype html") {
        return false;
    }
    low.starts_with("<svg")
        || (low.starts_with("<?xml") && low.contains("<svg"))
        || (low.starts_with("<!doctype svg") && low.contains("<svg"))
        || (low.starts_with("<!--") && low.contains("<svg"))
}

/// PS-A8 / PS-A9: MIME real **somente** para imagem raster, SVG, vídeo e áudio com extensão E
/// assinatura binária (magic bytes) conferidas. Qualquer divergência ou outro tipo vira
/// `application/octet-stream`.
pub fn mime_conteudo_seguro(nome: &str, prefixo: &[u8]) -> &'static str {
    let Some(ext) = extensao_lower(nome) else {
        return "application/octet-stream";
    };
    let b = prefixo;
    match ext.as_str() {
        // Imagens raster
        "png" if b.len() >= 8 && &b[..8] == b"\x89PNG\r\n\x1a\n" => "image/png",
        "jpg" | "jpeg" if b.len() >= 3 && &b[..3] == b"\xFF\xD8\xFF" => "image/jpeg",
        "gif" if b.len() >= 6 && (&b[..6] == b"GIF87a" || &b[..6] == b"GIF89a") => "image/gif",
        "webp" if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" => "image/webp",
        "avif" if ftyp_tem_marca(b, &[b"avif", b"avis", b"mif1", b"msf1"]) => "image/avif",
        "bmp" if b.len() >= 2 && &b[..2] == b"BM" => "image/bmp",
        "ico" if b.len() >= 4 && &b[..4] == b"\x00\x00\x01\x00" => "image/x-icon",
        // SVG (servido com attachment + CSP_CONTEUDO; só abre em <img>)
        "svg" if parece_svg(b) => "image/svg+xml",
        // Vídeos
        "mp4" | "m4v" if b.len() >= 12 && &b[4..8] == b"ftyp" => "video/mp4",
        "mov"
            if b.len() >= 12
                && matches!(&b[4..8], b"ftyp" | b"moov" | b"wide" | b"mdat" | b"free") =>
        {
            "video/quicktime"
        }
        "webm" if b.len() >= 4 && &b[..4] == b"\x1A\x45\xDF\xA3" => "video/webm",
        "mkv" if b.len() >= 4 && &b[..4] == b"\x1A\x45\xDF\xA3" => "video/x-matroska",
        "ogv" if b.len() >= 4 && &b[..4] == b"OggS" => "video/ogg",
        // Áudio
        "mp3"
            if (b.len() >= 3 && &b[..3] == b"ID3")
                || (b.len() >= 2 && b[0] == 0xFF && (b[1] & 0xE0) == 0xE0) =>
        {
            "audio/mpeg"
        }
        "m4a" if b.len() >= 12 && &b[4..8] == b"ftyp" => "audio/mp4",
        "aac"
            if (b.len() >= 2 && b[0] == 0xFF && (b[1] & 0xF6) == 0xF0)
                || (b.len() >= 4 && &b[..4] == b"ADIF")
                || (b.len() >= 12 && &b[4..8] == b"ftyp") =>
        {
            "audio/aac"
        }
        "ogg" | "opus" if b.len() >= 4 && &b[..4] == b"OggS" => "audio/ogg",
        "wav" if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WAVE" => "audio/wav",
        "flac" if b.len() >= 4 && &b[..4] == b"fLaC" => "audio/flac",
        "weba" if b.len() >= 4 && &b[..4] == b"\x1A\x45\xDF\xA3" => "audio/webm",
        _ => "application/octet-stream",
    }
}

/// Dica de MIME para metadados da árvore e resposta JSON de `/texto` (nunca usada em `/conteudo`).
pub(crate) fn mime_dica_extensao(nome: &str) -> &'static str {
    match extensao_lower(nome).as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("bmp") => "image/bmp",
        Some("ico") => "image/x-icon",
        Some("svg") => "image/svg+xml",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("ogv") => "video/ogg",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("aac") => "audio/aac",
        Some("ogg" | "opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("weba") => "audio/webm",
        Some("pdf") => "application/pdf",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("md" | "mdx") => "text/markdown; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("tsv") => "text/tab-separated-values; charset=utf-8",
        Some("json") => "application/json",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs" | "cjs") => "text/javascript; charset=utf-8",
        Some(
            "ts" | "tsx" | "jsx" | "rs" | "py" | "go" | "toml" | "yml" | "yaml" | "sh" | "sql"
            | "txt" | "log" | "xml" | "xhtml" | "xsl" | "ini" | "cfg" | "conf",
        ) => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn codificar_rfc5987(nome: &str) -> String {
    let mut out = String::with_capacity(nome.len());
    for b in nome.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn content_disposition(tipo: &str, nome: &str) -> HeaderValue {
    let enc = codificar_rfc5987(if nome.is_empty() { "arquivo" } else { nome });
    HeaderValue::from_str(&format!("{tipo}; filename*=UTF-8''{enc}"))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename*=UTF-8''arquivo"))
}

pub(crate) fn content_disposition_anexo(nome: &str) -> HeaderValue {
    content_disposition("attachment", nome)
}

/// Ordem natural case-insensitive (dígitos comparados numericamente).
fn ordem_natural_ci(a: &str, b: &str) -> Ordering {
    let mut ia = a.chars().peekable();
    let mut ib = b.chars().peekable();
    loop {
        match (ia.peek(), ib.peek()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&ca), Some(&cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let mut na = String::new();
                while let Some(&c) = ia.peek()
                    && c.is_ascii_digit()
                {
                    na.push(c);
                    ia.next();
                }
                let mut nb = String::new();
                while let Some(&c) = ib.peek()
                    && c.is_ascii_digit()
                {
                    nb.push(c);
                    ib.next();
                }
                let sa = na.trim_start_matches('0');
                let sb = nb.trim_start_matches('0');
                let ord = sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), Some(_)) => {
                let ca = ia
                    .next()
                    .map(|c| c.to_lowercase().to_string())
                    .unwrap_or_default();
                let cb = ib
                    .next()
                    .map(|c| c.to_lowercase().to_string())
                    .unwrap_or_default();
                let ord = ca.cmp(&cb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

// ------------------------------------------------------------ pread e streaming 64 KiB (PS-A11)

fn pread_ate(fd: &rustix::fd::OwnedFd, limite: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    let mut off: u64 = 0;
    let mut buf = vec![0u8; BLOCO_STREAM_BYTES];
    loop {
        let falta = limite.saturating_sub(out.len());
        if falta == 0 {
            break;
        }
        let pedir = falta.min(buf.len());
        let n = rustix::io::pread(fd, &mut buf[..pedir], off).map_err(std::io::Error::from)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        off = off.saturating_add(n as u64);
    }
    Ok(out)
}

struct EstadoStream {
    arquivo: Option<Arc<File>>,
    _vagas: Option<(Vaga, Vaga)>,
    ultima_atividade: Instant,
    encerrado: bool,
}

/// Stream `Body::from_stream` baseado em `pread` de 64 KiB sobre o mesmo `fd` aberto (`PS-A11`).
///
/// - Se o arquivo encolher no meio da leitura, encerra com erro `UnexpectedEof` (nunca completa
///   com zeros).
/// - Fecha o `fd` e devolve as vagas imediatamente no fim, na queda do cliente (`Drop`), ou após
///   `60 s` sem consumo pelo cliente.
pub(crate) struct StreamArquivo {
    estado: Arc<Mutex<EstadoStream>>,
    aviso_fim: Arc<tokio::sync::Notify>,
    offset: u64,
    restante: u64,
    leitura_em_voo: Option<tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
}

impl StreamArquivo {
    pub(crate) fn novo(
        arquivo: File,
        vaga_pessoa: Vaga,
        vaga_global: Vaga,
        offset: u64,
        len: u64,
    ) -> Self {
        let estado = Arc::new(Mutex::new(EstadoStream {
            arquivo: Some(Arc::new(arquivo)),
            _vagas: Some((vaga_pessoa, vaga_global)),
            ultima_atividade: Instant::now(),
            encerrado: false,
        }));
        let aviso_fim = Arc::new(tokio::sync::Notify::new());
        let est_vigia = Arc::clone(&estado);
        let aviso_vigia = Arc::clone(&aviso_fim);
        tokio::spawn(async move {
            loop {
                let espera = {
                    let mut g = travar(&est_vigia);
                    if g.encerrado || g.arquivo.is_none() {
                        break;
                    }
                    let decorrido = g.ultima_atividade.elapsed();
                    if decorrido >= TIMEOUT_STREAM_OCIOSO {
                        g.arquivo = None;
                        g._vagas = None;
                        g.encerrado = true;
                        break;
                    }
                    TIMEOUT_STREAM_OCIOSO.saturating_sub(decorrido)
                };
                tokio::select! {
                    _ = aviso_vigia.notified() => break,
                    _ = tokio::time::sleep(espera) => {}
                }
            }
        });
        Self {
            estado,
            aviso_fim,
            offset,
            restante: len,
            leitura_em_voo: None,
        }
    }

    fn fechar(&mut self) {
        if let Some(h) = self.leitura_em_voo.take() {
            h.abort();
        }
        let mut g = travar(&self.estado);
        g.arquivo = None;
        g._vagas = None;
        g.encerrado = true;
        drop(g);
        self.aviso_fim.notify_one();
    }
}

impl Drop for StreamArquivo {
    fn drop(&mut self) {
        self.fechar();
    }
}

impl Stream for StreamArquivo {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.restante == 0 {
            self.fechar();
            return Poll::Ready(None);
        }
        if self.leitura_em_voo.is_none() {
            let arq = {
                let mut g = travar(&self.estado);
                g.ultima_atividade = Instant::now();
                g.arquivo.clone()
            };
            let Some(arq) = arq else {
                return Poll::Ready(Some(Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "stream encerrado por inatividade",
                ))));
            };
            let pedir = self.restante.min(BLOCO_STREAM_BYTES as u64) as usize;
            let off = self.offset;
            let h = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                let mut buf = vec![0u8; pedir];
                let n = rustix::io::pread(&*arq, &mut buf, off).map_err(std::io::Error::from)?;
                buf.truncate(n);
                Ok(buf)
            });
            self.leitura_em_voo = Some(h);
        }
        let Some(handle) = self.leitura_em_voo.as_mut() else {
            return Poll::Ready(None);
        };
        match Pin::new(handle).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.leitura_em_voo = None;
                match res {
                    Ok(Ok(buf)) => {
                        if buf.is_empty() {
                            // PS-A11: arquivo encolheu no meio -> aborta sem zeros.
                            self.fechar();
                            return Poll::Ready(Some(Err(std::io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "arquivo encolheu durante leitura",
                            ))));
                        }
                        let n = buf.len() as u64;
                        self.offset = self.offset.saturating_add(n);
                        self.restante = self.restante.saturating_sub(n);
                        if self.restante == 0 {
                            self.fechar();
                        }
                        Poll::Ready(Some(Ok(Bytes::from(buf))))
                    }
                    Ok(Err(e)) => {
                        self.fechar();
                        Poll::Ready(Some(Err(e)))
                    }
                    Err(e) => {
                        self.fechar();
                        Poll::Ready(Some(Err(std::io::Error::other(format!(
                            "leitura abortada: {e}"
                        )))))
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------ Range RFC 9110 (PS-A11)

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FaixaResultado {
    Ignorar,
    Insatisfazivel,
    Parcial { ini: u64, fim: u64 },
}

pub(crate) fn analisar_range(cab: &str, total: u64) -> FaixaResultado {
    let trimmed = cab.trim();
    let Some(resto) = trimmed.strip_prefix("bytes=").or_else(|| {
        if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes=") {
            Some(&trimmed[6..])
        } else {
            None
        }
    }) else {
        return FaixaResultado::Ignorar;
    };
    let espec = resto.trim();
    if espec.is_empty() {
        return FaixaResultado::Ignorar;
    }
    // PS-A11: dois ou mais intervalos -> 416 (nunca multipart/byteranges).
    if espec.contains(',') {
        return FaixaResultado::Insatisfazivel;
    }
    let Some((ini_s, fim_s)) = espec.split_once('-') else {
        return FaixaResultado::Ignorar;
    };
    if ini_s.is_empty() && fim_s.is_empty() {
        return FaixaResultado::Ignorar;
    }
    if !ini_s.bytes().all(|b| b.is_ascii_digit()) || !fim_s.bytes().all(|b| b.is_ascii_digit()) {
        return FaixaResultado::Ignorar;
    }
    if ini_s.is_empty() {
        let Ok(suf) = fim_s.parse::<u64>() else {
            return FaixaResultado::Insatisfazivel;
        };
        if suf == 0 || total == 0 {
            return FaixaResultado::Insatisfazivel;
        }
        let ini = total.saturating_sub(suf);
        return FaixaResultado::Parcial {
            ini,
            fim: total - 1,
        };
    }
    let Ok(ini) = ini_s.parse::<u64>() else {
        return FaixaResultado::Insatisfazivel;
    };
    if fim_s.is_empty() {
        if ini >= total {
            return FaixaResultado::Insatisfazivel;
        }
        return FaixaResultado::Parcial {
            ini,
            fim: total - 1,
        };
    }
    let Ok(fim_ped) = fim_s.parse::<u64>() else {
        return FaixaResultado::Insatisfazivel;
    };
    if ini > fim_ped {
        // RFC 9110 §14.1.2: first-pos > last-pos é sintaticamente inválido -> ignora (200).
        return FaixaResultado::Ignorar;
    }
    if ini >= total || total == 0 {
        return FaixaResultado::Insatisfazivel;
    }
    FaixaResultado::Parcial {
        ini,
        fim: fim_ped.min(total - 1),
    }
}

pub(crate) fn casa_if_none_match(c: &HeaderMap, etag: &str) -> bool {
    let Some(v) = c.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    v.split(',').map(str::trim).any(|x| {
        let limpo = x.strip_prefix("W/").unwrap_or(x);
        limpo == "*" || limpo == etag
    })
}

pub(crate) fn if_range_permite(c: &HeaderMap, etag: &str) -> bool {
    let Some(v) = c.get(header::IF_RANGE) else {
        return true;
    };
    let Ok(s) = v.to_str() else {
        return false;
    };
    let t = s.trim();
    // RFC 9110 §13.1.5 / PS-A11: comparação forte somente (nunca W/).
    !t.starts_with("W/") && t == etag
}

// ------------------------------------------------------------ item da árvore

struct ItemArvore {
    nome: String,
    caminho: String,
    tipo: &'static str,
    tamanho: Option<u64>,
    modificado_em: Option<String>,
    mime: Option<&'static str>,
    trancado: bool,
    destino_interno: Option<String>,
    anomalia_unicode: bool,
    execucao_automatica: bool,
    filhos: Option<Vec<Value>>,
}

impl ItemArvore {
    fn para_json(&self) -> Value {
        let mut o = json!({
            "nome": self.nome,
            "caminho": self.caminho,
            "tipo": self.tipo,
            "tamanho": self.tamanho,
            "modificado_em": self.modificado_em,
            "mime": self.mime,
            "trancado": self.trancado,
            "destino_interno": self.destino_interno,
            "anomalia_unicode": self.anomalia_unicode,
            "execucao_automatica": self.execucao_automatica,
        });
        if let Some(filhos) = &self.filhos {
            o["filhos"] = json!(filhos);
        }
        o
    }
}

struct CtxLeituraPasta<'a> {
    dir_fd: &'a rustix::fd::OwnedFd,
    pai_rel: &'a str,
    raiz_area: &'a Path,
}

fn construir_item_de_stat(
    rel: &str,
    nome: &str,
    st: &Stat,
    nome_cstr: &CStr,
    pasta: &CtxLeituraPasta<'_>,
    nao_utf8: bool,
) -> Option<ItemArvore> {
    let dir_fd = pasta.dir_fd;
    let pai_rel = pasta.pai_rel;
    let raiz_area = pasta.raiz_area;
    let nivel = classificar_sensivel(rel);
    if nivel == NivelSensivel::OcultoGit {
        return None;
    }
    let trancado = nivel == NivelSensivel::Trancado;
    let ft = FileType::from_raw_mode(st.st_mode);
    let tipo = match ft {
        FileType::Directory => "pasta",
        FileType::Symlink => "link",
        FileType::RegularFile => "arquivo",
        _ => return None,
    };
    let destino_interno = if !trancado && tipo == "link" {
        readlinkat(dir_fd, nome_cstr, Vec::new())
            .ok()
            .and_then(|alvo| destino_interno_symlink(pai_rel, &alvo, raiz_area))
    } else {
        None
    };
    let (tamanho, modificado_em, mime) = if trancado {
        (None, None, None)
    } else {
        let tam = if tipo == "arquivo" {
            u64::try_from(st.st_size).ok()
        } else {
            None
        };
        let mime = if tipo == "arquivo" {
            Some(mime_dica_extensao(nome))
        } else {
            None
        };
        (tam, mtime_iso(st), mime)
    };
    Some(ItemArvore {
        nome: nome.to_owned(),
        caminho: rel.to_owned(),
        tipo,
        tamanho,
        modificado_em,
        mime,
        trancado,
        destino_interno,
        anomalia_unicode: nao_utf8 || tem_anomalia_unicode(nome, false),
        execucao_automatica: !trancado && eh_execucao_automatica(rel),
        filhos: None,
    })
}

struct LimiteArvore {
    prazo: Instant,
    visitados: usize,
    teto_nos: usize,
    truncado: bool,
}

impl LimiteArvore {
    fn novo() -> Self {
        Self {
            prazo: Instant::now() + TIMEOUT_ARVORE,
            visitados: 0,
            teto_nos: TETO_NOS_ARVORE,
            truncado: false,
        }
    }

    fn excedido(&mut self) -> bool {
        if self.visitados >= self.teto_nos || Instant::now() >= self.prazo {
            self.truncado = true;
            true
        } else {
            false
        }
    }
}

fn listar_dir_fd(
    dir_fd: &rustix::fd::OwnedFd,
    pai_rel: &str,
    raiz_area: &Path,
    incluir_ocultos: bool,
    lim: &mut LimiteArvore,
) -> Result<Vec<ItemArvore>, std::io::Error> {
    let mut itens = Vec::new();
    let mut buf = Vec::<u8>::with_capacity(32 * 1024);
    let mut iter = RawDir::new(dir_fd, buf.spare_capacity_mut());
    while let Some(res) = iter.next() {
        if lim.excedido() {
            break;
        }
        let ent = res.map_err(std::io::Error::from)?;
        let nome_cstr = ent.file_name();
        let raw_bytes = nome_cstr.to_bytes();
        if raw_bytes == b"." || raw_bytes == b".." {
            continue;
        }
        lim.visitados += 1;
        let (nome, nao_utf8) = match std::str::from_utf8(raw_bytes) {
            Ok(s) => (s.to_owned(), false),
            Err(_) => (escapar_nome_nao_utf8(raw_bytes), true),
        };
        if !incluir_ocultos && nome.starts_with('.') {
            continue;
        }
        let rel = if pai_rel.is_empty() {
            nome.clone()
        } else {
            format!("{pai_rel}/{nome}")
        };
        if classificar_sensivel(&rel) == NivelSensivel::OcultoGit {
            continue;
        }
        let Ok(st) = statat(dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let pasta_ctx = CtxLeituraPasta {
            dir_fd,
            pai_rel,
            raiz_area,
        };
        if let Some(item) =
            construir_item_de_stat(&rel, &nome, &st, nome_cstr, &pasta_ctx, nao_utf8)
        {
            itens.push(item);
        }
    }
    itens.sort_by(|a, b| {
        let pa = if a.tipo == "pasta" { 0u8 } else { 1u8 };
        let pb = if b.tipo == "pasta" { 0u8 } else { 1u8 };
        pa.cmp(&pb).then_with(|| ordem_natural_ci(&a.nome, &b.nome))
    });
    Ok(itens)
}

fn preencher_filhos(
    raiz_fd: &rustix::fd::OwnedFd,
    itens: &mut [ItemArvore],
    raiz_area: &Path,
    profundidade_restante: usize,
    incluir_ocultos: bool,
    teto_filhos: usize,
    lim: &mut LimiteArvore,
) {
    if profundidade_restante == 0 || lim.excedido() {
        return;
    }
    for it in itens.iter_mut() {
        if lim.excedido() {
            break;
        }
        if it.tipo != "pasta" || it.trancado || it.anomalia_unicode {
            continue;
        }
        if validar_caminho_relativo(&it.caminho, false).is_err() {
            continue;
        }
        let Ok(sub_fd) = openat2_confinado(
            raiz_fd,
            &it.caminho,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO,
        ) else {
            continue;
        };
        let filhos_res = listar_dir_fd(&sub_fd, &it.caminho, raiz_area, incluir_ocultos, lim);
        // Fecha o fd imediatamente antes de descer na recursão (sem empilhar FDs).
        drop(sub_fd);
        if let Ok(mut filhos) = filhos_res {
            if filhos.len() > teto_filhos {
                filhos.truncate(teto_filhos);
                lim.truncado = true;
            }
            if profundidade_restante > 1 && !lim.excedido() {
                preencher_filhos(
                    raiz_fd,
                    &mut filhos,
                    raiz_area,
                    profundidade_restante - 1,
                    incluir_ocultos,
                    teto_filhos,
                    lim,
                );
            }
            it.filhos = Some(filhos.iter().map(ItemArvore::para_json).collect());
        }
    }
}

// ------------------------------------------------------------ handlers GET/HEAD

/// `GET /api/v1/areas/{area}/arquivos/arvore`
pub async fn arvore(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match arvore_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn arvore_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), true)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_operacao(
        srv,
        &ctx.ator.pessoa,
        "arquivos_arvore",
        TETO_REQ_MIN_ARVORE,
        "Limite de 300 listagens/min de árvore excedido.",
    ) {
        return Ok(r);
    }
    let (vaga_p, vaga_g) = match pegar_vagas_operacao(
        &srv.arvores_arquivos,
        "arvore",
        &ctx.ator.pessoa,
        TETO_ARVORES_PESSOA,
        TETO_ARVORES_GLOBAL,
        "Limite de listagens simultâneas de árvore por pessoa atingido.",
        "Limite global de listagens simultâneas de árvore atingido.",
    ) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let profundidade: usize = match q.get("profundidade") {
        None => 1,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=3).contains(&n) => n,
            _ => return Err(ErroApi::invalido("profundidade deve ser de 1 a 3.")),
        },
    };
    let limite: usize = match q.get("limite") {
        None => 500,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=3000).contains(&n) => n,
            _ => return Err(ErroApi::invalido("limite deve ser de 1 a 3000.")),
        },
    };
    let incluir_ocultos = match q.get("ocultos").map(String::as_str) {
        None => true,
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        Some(_) => return Err(ErroApi::invalido("ocultos deve ser 0 ou 1.")),
    };
    let deslocamento: usize = match q.get("cursor").map(String::as_str) {
        None | Some("") => 0,
        Some(c) => util::de_b64(c)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| ErroApi::invalido("cursor inválido."))?,
    };

    let raiz = ctx.raiz.clone();
    let cam_c = cam.clone();
    let raiz_fd = abrir_raiz_fd(&raiz)?;
    let dir_fd_res = abrir_pasta_confinada(&raiz_fd, &cam_c, &ctx, srv);

    let nuv_pasta = if let Some(nucleo) = srv.nucleo() {
        nucleo
            .nuvem_arquivos
            .listar_pasta_e_virtuais(
                nucleo_nuvem_arquivos::dominio::OrigemVinculo::Area,
                &ctx.area.id,
                &cam,
            )
            .await
            .ok()
    } else {
        None
    };

    enum EntradaArvore {
        Local {
            item: ItemArvore,
            nuvem_selo: Option<Value>,
            nuvem_pasta: Option<(usize, u64)>,
        },
        Nuvem {
            eh_pasta: bool,
            nome: String,
            json: Value,
        },
    }

    let montar_selo_json = |selo: &nucleo_nuvem_arquivos::dominio::SeloNuvemArquivo| -> Value {
        json!({
            "vinculo_id": selo.vinculo_id,
            "destino_id": selo.destino_id,
            "destino_nome": selo.destino_nome,
            "provedor": selo.provedor.as_str(),
            "estado": selo.estado_local.as_str(),
            "estado_local": selo.estado_local.as_str(),
            "chave_remota": selo.chave_remota,
            "sincronizado_em": selo.sincronizado_em,
        })
    };

    let (itens, total, truncado, proximo_cursor) = match dir_fd_res {
        Ok(dir_fd) => {
            let tarefa = tokio::task::spawn_blocking(
                move || -> Result<(Vec<Value>, usize, bool, Option<String>), std::io::Error> {
                    let (_vp, _vg) = (vaga_p, vaga_g);
                    let mut lim = LimiteArvore::novo();
                    let todos = listar_dir_fd(&dir_fd, &cam_c, &raiz, incluir_ocultos, &mut lim)?;
                    drop(dir_fd);

                    // Mescla vínculos e pastas virtuais ANTES da paginação:
                    // - LocalENuvem só anota o item local (nunca vira somente_nuvem duplicado na página seguinte);
                    // - SomenteNuvem e pastas virtuais respeitam `incluir_ocultos` e `OcultoGit`.
                    let mut locais_por_cam: HashMap<String, usize> =
                        HashMap::with_capacity(todos.len());
                    let mut entradas: Vec<EntradaArvore> = Vec::with_capacity(todos.len());
                    for item in todos {
                        let idx = entradas.len();
                        locais_por_cam.insert(item.caminho.clone(), idx);
                        entradas.push(EntradaArvore::Local {
                            item,
                            nuvem_selo: None,
                            nuvem_pasta: None,
                        });
                    }
                    if let Some(nuv) = nuv_pasta {
                        for pv in nuv.pastas_virtuais {
                            if let Some(&idx) = locais_por_cam.get(&pv.caminho) {
                                if let EntradaArvore::Local { nuvem_pasta, .. } = &mut entradas[idx]
                                {
                                    *nuvem_pasta = Some((pv.itens_nuvem, pv.bytes_nuvem));
                                }
                            } else if (incluir_ocultos || !pv.nome.starts_with('.'))
                                && classificar_sensivel(&pv.caminho) != NivelSensivel::OcultoGit
                            {
                                let provs: Vec<&str> =
                                    pv.provedores.iter().map(|p| p.as_str()).collect();
                                let nome_pv = pv.nome.clone();
                                entradas.push(EntradaArvore::Nuvem {
                                    eh_pasta: true,
                                    nome: nome_pv,
                                    json: json!({
                                        "nome": pv.nome,
                                        "caminho": pv.caminho,
                                        "tipo": "pasta",
                                        "trancado": false,
                                        "pasta_virtual": true,
                                        "somente_nuvem": true,
                                        "nuvem_itens": pv.itens_nuvem,
                                        "nuvem_bytes": pv.bytes_nuvem,
                                        "nuvem_provedores": provs,
                                    }),
                                });
                            }
                        }
                        for (v, selo) in nuv.arquivos {
                            let selo_json = montar_selo_json(&selo);
                            if let Some(&idx) = locais_por_cam.get(&v.caminho_rel) {
                                if let EntradaArvore::Local { nuvem_selo, .. } = &mut entradas[idx]
                                {
                                    *nuvem_selo = Some(selo_json);
                                }
                            } else if v.estado_local
                                == nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem
                            {
                                let nome = v
                                    .caminho_rel
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or(&v.caminho_rel)
                                    .to_owned();
                                if (incluir_ocultos || !nome.starts_with('.'))
                                    && classificar_sensivel(&v.caminho_rel)
                                        != NivelSensivel::OcultoGit
                                {
                                    entradas.push(EntradaArvore::Nuvem {
                                        eh_pasta: false,
                                        nome: nome.clone(),
                                        json: json!({
                                            "nome": nome,
                                            "caminho": v.caminho_rel,
                                            "tipo": "arquivo",
                                            "tamanho": v.tamanho_bytes,
                                            "mime": v.mime_seguro,
                                            "modificado_em": time::OffsetDateTime::from_unix_timestamp(v.mtime_ms / 1000)
                                                .ok()
                                                .map(util::hora_de),
                                            "trancado": false,
                                            "somente_nuvem": true,
                                            "nuvem": selo_json,
                                        }),
                                    });
                                }
                            }
                        }
                    }

                    entradas.sort_by(|a, b| {
                        let (pa, na) = match a {
                            EntradaArvore::Local { item, .. } => (
                                if item.tipo == "pasta" { 0u8 } else { 1u8 },
                                item.nome.as_str(),
                            ),
                            EntradaArvore::Nuvem { eh_pasta, nome, .. } => {
                                (if *eh_pasta { 0u8 } else { 1u8 }, nome.as_str())
                            }
                        };
                        let (pb, nb) = match b {
                            EntradaArvore::Local { item, .. } => (
                                if item.tipo == "pasta" { 0u8 } else { 1u8 },
                                item.nome.as_str(),
                            ),
                            EntradaArvore::Nuvem { eh_pasta, nome, .. } => {
                                (if *eh_pasta { 0u8 } else { 1u8 }, nome.as_str())
                            }
                        };
                        pa.cmp(&pb).then_with(|| ordem_natural_ci(na, nb))
                    });

                    let total = entradas.len();
                    let inicio = deslocamento.min(total);
                    let fim = inicio.saturating_add(limite).min(total);
                    let truncado_pag = fim < total;
                    let proximo = if truncado_pag {
                        Some(util::b64(fim.to_string().as_bytes()))
                    } else {
                        None
                    };
                    let mut fatia: Vec<EntradaArvore> = entradas.drain(inicio..fim).collect();
                    if profundidade > 1 && !lim.excedido() {
                        for ent in &mut fatia {
                            if let EntradaArvore::Local { item, .. } = ent {
                                preencher_filhos(
                                    &raiz_fd,
                                    std::slice::from_mut(item),
                                    &raiz,
                                    profundidade - 1,
                                    incluir_ocultos,
                                    limite.min(500),
                                    &mut lim,
                                );
                            }
                        }
                    }
                    let json_itens: Vec<Value> = fatia
                        .into_iter()
                        .map(|ent| match ent {
                            EntradaArvore::Local {
                                item,
                                nuvem_selo,
                                nuvem_pasta,
                            } => {
                                let mut v = item.para_json();
                                if let Some(obj) = v.as_object_mut() {
                                    if let Some(selo) = nuvem_selo {
                                        obj.insert("nuvem".to_owned(), selo);
                                    }
                                    if let Some((ni, nb)) = nuvem_pasta {
                                        obj.insert("nuvem_itens".to_owned(), json!(ni));
                                        obj.insert("nuvem_bytes".to_owned(), json!(nb));
                                    }
                                }
                                v
                            }
                            EntradaArvore::Nuvem { json, .. } => json,
                        })
                        .collect();
                    Ok((json_itens, total, truncado_pag || lim.truncado, proximo))
                },
            );
            match tokio::time::timeout(TIMEOUT_ARVORE + Duration::from_millis(250), tarefa).await {
                Ok(Ok(Ok(r))) => r,
                Ok(Ok(Err(e))) => return Err(ErroApi::interno(&format!("listar pasta: {e}"))),
                Ok(Err(e)) => return Err(ErroApi::interno(&format!("tarefa arvore: {e}"))),
                Err(_) => (Vec::new(), 0, true, None),
            }
        }
        Err(err_pasta) => {
            drop((vaga_p, vaga_g));
            if err_pasta.status == 404
                && let Some(nuv) = nuv_pasta
                && (!nuv.arquivos.is_empty() || !nuv.pastas_virtuais.is_empty())
            {
                let mut entradas: Vec<EntradaArvore> = Vec::new();
                for pv in nuv.pastas_virtuais {
                    if (incluir_ocultos || !pv.nome.starts_with('.'))
                        && classificar_sensivel(&pv.caminho) != NivelSensivel::OcultoGit
                    {
                        let provs: Vec<&str> = pv.provedores.iter().map(|p| p.as_str()).collect();
                        let nome_pv = pv.nome.clone();
                        entradas.push(EntradaArvore::Nuvem {
                            eh_pasta: true,
                            nome: nome_pv,
                            json: json!({
                                "nome": pv.nome,
                                "caminho": pv.caminho,
                                "tipo": "pasta",
                                "trancado": false,
                                "pasta_virtual": true,
                                "somente_nuvem": true,
                                "nuvem_itens": pv.itens_nuvem,
                                "nuvem_bytes": pv.bytes_nuvem,
                                "nuvem_provedores": provs,
                            }),
                        });
                    }
                }
                for (v, selo) in nuv.arquivos {
                    if v.estado_local
                        != nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem
                    {
                        continue;
                    }
                    let nome = v
                        .caminho_rel
                        .rsplit('/')
                        .next()
                        .unwrap_or(&v.caminho_rel)
                        .to_owned();
                    if (incluir_ocultos || !nome.starts_with('.'))
                        && classificar_sensivel(&v.caminho_rel) != NivelSensivel::OcultoGit
                    {
                        let selo_json = montar_selo_json(&selo);
                        entradas.push(EntradaArvore::Nuvem {
                            eh_pasta: false,
                            nome: nome.clone(),
                            json: json!({
                                "nome": nome,
                                "caminho": v.caminho_rel,
                                "tipo": "arquivo",
                                "tamanho": v.tamanho_bytes,
                                "mime": v.mime_seguro,
                                "modificado_em": time::OffsetDateTime::from_unix_timestamp(v.mtime_ms / 1000)
                                    .ok()
                                    .map(util::hora_de),
                                "trancado": false,
                                "somente_nuvem": true,
                                "nuvem": selo_json,
                            }),
                        });
                    }
                }
                entradas.sort_by(|a, b| {
                    let (pa, na) = match a {
                        EntradaArvore::Nuvem { eh_pasta, nome, .. } => {
                            (if *eh_pasta { 0u8 } else { 1u8 }, nome.as_str())
                        }
                        EntradaArvore::Local { item, .. } => (
                            if item.tipo == "pasta" { 0u8 } else { 1u8 },
                            item.nome.as_str(),
                        ),
                    };
                    let (pb, nb) = match b {
                        EntradaArvore::Nuvem { eh_pasta, nome, .. } => {
                            (if *eh_pasta { 0u8 } else { 1u8 }, nome.as_str())
                        }
                        EntradaArvore::Local { item, .. } => (
                            if item.tipo == "pasta" { 0u8 } else { 1u8 },
                            item.nome.as_str(),
                        ),
                    };
                    pa.cmp(&pb).then_with(|| ordem_natural_ci(na, nb))
                });
                let total = entradas.len();
                let inicio = deslocamento.min(total);
                let fim = inicio.saturating_add(limite).min(total);
                let truncado_pag = fim < total;
                let proximo = if truncado_pag {
                    Some(util::b64(fim.to_string().as_bytes()))
                } else {
                    None
                };
                let json_itens: Vec<Value> = entradas
                    .drain(inicio..fim)
                    .map(|ent| match ent {
                        EntradaArvore::Nuvem { json, .. } => json,
                        EntradaArvore::Local { item, .. } => item.para_json(),
                    })
                    .collect();
                (json_itens, total, truncado_pag, proximo)
            } else {
                return Err(err_pasta);
            }
        }
    };

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "area": ctx.area.id,
            "caminho": cam,
            "itens": itens,
            "total": total,
            "truncado": truncado,
            "proximo_cursor": proximo_cursor,
        })),
    )
        .into_response())
}

/// `GET /api/v1/areas/{area}/arquivos/buscar`
pub async fn buscar(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match buscar_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn buscar_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, "").await?;
    if let Err(r) = conferir_taxa_operacao(
        srv,
        &ctx.ator.pessoa,
        "arquivos_buscar",
        TETO_REQ_MIN_BUSCA,
        "Limite de 60 buscas/min de arquivos excedido.",
    ) {
        return Ok(r);
    }
    let (vaga_p, vaga_g) = match pegar_vagas_operacao(
        &srv.buscas_arquivos,
        "buscar",
        &ctx.ator.pessoa,
        TETO_BUSCAS_PESSOA,
        TETO_BUSCAS_GLOBAL,
        "Limite de buscas simultâneas por pessoa atingido.",
        "Limite global de buscas simultâneas atingido.",
    ) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let termo_bruto = q.get("q").map(|s| s.trim()).unwrap_or("");
    let termo_chars = termo_bruto.chars().count();
    if termo_chars == 0 || termo_chars > 120 {
        return Err(ErroApi::invalido(
            "Parâmetro q deve ter de 1 a 120 caracteres.",
        ));
    }
    let limite: usize = match q.get("limite") {
        None => 50,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=200).contains(&n) => n,
            _ => return Err(ErroApi::invalido("limite deve ser de 1 a 200.")),
        },
    };
    let termo = ComposingNormalizerBorrowed::new_nfc()
        .normalize(termo_bruto)
        .to_lowercase();
    let raiz = ctx.raiz.clone();
    let raiz_fd = abrir_raiz_fd(&raiz)?;
    // Valida previamente a abertura confinada da raiz, mas sem reter o fd na pilha (M1).
    drop(abrir_pasta_confinada(&raiz_fd, "", &ctx, srv)?);

    let trabalho = tokio::task::spawn_blocking(move || -> (Vec<Value>, bool) {
        let (_vp, _vg) = (vaga_p, vaga_g);
        let prazo = Instant::now() + TIMEOUT_BUSCA;
        // M1: empilha apenas caminhos relativos (`Vec<String>`) e reabre 1 diretório por vez via `openat2`.
        let mut fila: Vec<String> = vec![String::new()];
        let mut achados: Vec<Value> = Vec::new();
        let mut visitados: usize = 0;
        let mut truncado = false;
        let mut buf = Vec::<u8>::with_capacity(32 * 1024);

        while let Some(pai_rel) = fila.pop() {
            if Instant::now() >= prazo || visitados >= TETO_NOS_BUSCA {
                truncado = true;
                break;
            }
            let alvo = if pai_rel.is_empty() {
                "."
            } else {
                pai_rel.as_str()
            };
            let Ok(dir_fd) = openat2_confinado(
                &raiz_fd,
                alvo,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            ) else {
                continue;
            };
            let mut iter = RawDir::new(&dir_fd, buf.spare_capacity_mut());
            while let Some(res) = iter.next() {
                if Instant::now() >= prazo || visitados >= TETO_NOS_BUSCA {
                    truncado = true;
                    break;
                }
                let Ok(ent) = res else { break };
                let nome_cstr = ent.file_name();
                let raw = nome_cstr.to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                visitados += 1;
                let (nome, nao_utf8) = match std::str::from_utf8(raw) {
                    Ok(s) => (s.to_owned(), false),
                    Err(_) => (escapar_nome_nao_utf8(raw), true),
                };
                let nome_norm = normalizar_comp_nfc_lower(&nome);
                if PASTAS_PULAR_BUSCA.contains(&nome_norm.as_str()) {
                    continue;
                }
                let rel = if pai_rel.is_empty() {
                    nome.clone()
                } else {
                    format!("{pai_rel}/{nome}")
                };
                let nivel = classificar_sensivel(&rel);
                if nivel == NivelSensivel::OcultoGit {
                    continue;
                }
                let Ok(st) = statat(&dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW) else {
                    continue;
                };
                let ft = FileType::from_raw_mode(st.st_mode);
                let pasta_ctx = CtxLeituraPasta {
                    dir_fd: &dir_fd,
                    pai_rel: &pai_rel,
                    raiz_area: &raiz,
                };
                if let Some(item) =
                    construir_item_de_stat(&rel, &nome, &st, nome_cstr, &pasta_ctx, nao_utf8)
                {
                    let rel_norm = ComposingNormalizerBorrowed::new_nfc()
                        .normalize(&rel)
                        .to_lowercase();
                    if rel_norm.contains(&termo) || nome_norm.contains(&termo) {
                        if achados.len() < limite {
                            achados.push(item.para_json());
                        } else {
                            truncado = true;
                        }
                    }
                    // Nunca segue symlink e nunca desce em pasta trancada (`PS-A3`, `PS-A6`).
                    if ft == FileType::Directory
                        && !item.trancado
                        && !nao_utf8
                        && validar_caminho_relativo(&rel, false).is_ok()
                    {
                        if fila.len() < TETO_NOS_BUSCA {
                            fila.push(rel);
                        } else {
                            truncado = true;
                        }
                    }
                }
            }
            // `dir_fd` é fechado aqui antes de desempilhar o próximo diretório.
        }
        (achados, truncado)
    });

    let (mut itens, mut truncado) =
        match tokio::time::timeout(TIMEOUT_BUSCA + Duration::from_millis(200), trabalho).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(ErroApi::interno(&format!("tarefa buscar: {e}"))),
            Err(_) => (Vec::new(), true),
        };

    if let Some(nucleo) = srv.nucleo()
        && let Ok(nuv) = nucleo
            .nuvem_arquivos
            .buscar_vinculos(
                Some(nucleo_nuvem_arquivos::dominio::OrigemVinculo::Area),
                &ctx.area.id,
                termo_bruto,
                None,
                200,
            )
            .await
    {
        let mut por_cam: HashMap<String, usize> = HashMap::with_capacity(itens.len());
        for (idx, it) in itens.iter().enumerate() {
            if let Some(c) = it.get("caminho").and_then(Value::as_str) {
                por_cam.insert(c.to_owned(), idx);
            }
        }
        for (v, selo) in nuv {
            let selo_json = json!({
                "vinculo_id": selo.vinculo_id,
                "destino_id": selo.destino_id,
                "destino_nome": selo.destino_nome,
                "provedor": selo.provedor.as_str(),
                "estado": selo.estado_local.as_str(),
                "estado_local": selo.estado_local.as_str(),
            });
            if let Some(&idx) = por_cam.get(&v.caminho_rel) {
                if let Some(obj) = itens[idx].as_object_mut() {
                    obj.insert("nuvem".to_owned(), selo_json);
                }
                continue;
            }
            // Só insere vínculos `somente_nuvem`: itens `local_e_nuvem` fora dos primeiros
            // resultados locais nunca devem ser promovidos falsamente para `somente_nuvem: true`.
            if v.estado_local != nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem {
                continue;
            }
            if classificar_sensivel(&v.caminho_rel) == NivelSensivel::OcultoGit
                || v.caminho_rel.split('/').any(|seg| {
                    let s = normalizar_comp_nfc_lower(seg);
                    PASTAS_PULAR_BUSCA.contains(&s.as_str())
                })
            {
                continue;
            }
            if itens.len() >= limite {
                truncado = true;
                break;
            }
            let nome = v
                .caminho_rel
                .rsplit('/')
                .next()
                .unwrap_or(&v.caminho_rel)
                .to_owned();
            let idx = itens.len();
            por_cam.insert(v.caminho_rel.clone(), idx);
            itens.push(json!({
                "nome": nome,
                "caminho": v.caminho_rel,
                "tipo": "arquivo",
                "tamanho": v.tamanho_bytes,
                "mime": v.mime_seguro,
                "somente_nuvem": true,
                "nuvem": selo_json,
            }));
        }
    }

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "itens": itens,
            "truncado": truncado,
        })),
    )
        .into_response())
}

/// Resultado reduzido de arquivo regular não trancado para a busca global (`/api/v1/busca`).
#[derive(Debug, Clone)]
pub(crate) struct ArquivoBuscaGlobal {
    pub nome: String,
    pub caminho: String,
    pub modificado_em: Option<String>,
    pub mtime_ms: Option<i64>,
}

const TIMEOUT_BUSCA_GLOBAL: Duration = Duration::from_millis(800);

/// Busca de arquivos regulares não trancados dentro de uma área para `GET /api/v1/busca`,
/// reutilizando a mesma autorização, confinamento `openat2`, filtros sensíveis (`PS-A6`) e
/// cotas de concorrência/taxa de `GET /api/v1/areas/{area}/arquivos/buscar`.
/// Degrada para lista vazia se o chamador não tiver acesso a arquivos da VPS ou cota livre.
pub(crate) async fn buscar_para_busca_global(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    termo_bruto: &str,
    limite: usize,
) -> Vec<ArquivoBuscaGlobal> {
    let termo_trim = termo_bruto.trim();
    if termo_trim.is_empty() || termo_trim.chars().count() > 120 || limite == 0 {
        return Vec::new();
    }
    let Ok(ctx) = autorizar_arquivos(srv, ident, area_id, false, "").await else {
        return Vec::new();
    };
    if conferir_taxa_operacao(
        srv,
        &ctx.ator.pessoa,
        "arquivos_buscar",
        TETO_REQ_MIN_BUSCA,
        "Limite de 60 buscas/min de arquivos excedido.",
    )
    .is_err()
    {
        return Vec::new();
    }
    let Ok((vaga_p, vaga_g)) = pegar_vagas_operacao(
        &srv.buscas_arquivos,
        "buscar",
        &ctx.ator.pessoa,
        TETO_BUSCAS_PESSOA,
        TETO_BUSCAS_GLOBAL,
        "Limite de buscas simultâneas por pessoa atingido.",
        "Limite global de buscas simultâneas atingido.",
    ) else {
        return Vec::new();
    };

    let termos: Vec<String> = nucleo_arquivos_eventos::texto::sem_acento_minusculo(termo_trim)
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    if termos.is_empty() {
        return Vec::new();
    }

    let raiz = ctx.raiz.clone();
    let Ok(raiz_fd) = abrir_raiz_fd(&raiz) else {
        return Vec::new();
    };
    let Ok(conf) = abrir_pasta_confinada(&raiz_fd, "", &ctx, srv) else {
        return Vec::new();
    };
    drop(conf);

    let termos_local = termos.clone();
    let limite_coleta = limite.clamp(1, 100);
    let trabalho = tokio::task::spawn_blocking(move || -> Vec<ArquivoBuscaGlobal> {
        let (_vp, _vg) = (vaga_p, vaga_g);
        let prazo = Instant::now() + TIMEOUT_BUSCA_GLOBAL;
        let mut fila: Vec<String> = vec![String::new()];
        let mut achados: Vec<ArquivoBuscaGlobal> = Vec::new();
        let mut visitados: usize = 0;
        let mut buf = Vec::<u8>::with_capacity(32 * 1024);

        while let Some(pai_rel) = fila.pop() {
            if Instant::now() >= prazo || visitados >= TETO_NOS_BUSCA {
                break;
            }
            let alvo = if pai_rel.is_empty() {
                "."
            } else {
                pai_rel.as_str()
            };
            let Ok(dir_fd) = openat2_confinado(
                &raiz_fd,
                alvo,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            ) else {
                continue;
            };
            let mut iter = RawDir::new(&dir_fd, buf.spare_capacity_mut());
            while let Some(res) = iter.next() {
                if Instant::now() >= prazo || visitados >= TETO_NOS_BUSCA {
                    break;
                }
                let Ok(ent) = res else { break };
                let nome_cstr = ent.file_name();
                let raw = nome_cstr.to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                visitados += 1;
                let (nome, nao_utf8) = match std::str::from_utf8(raw) {
                    Ok(s) => (s.to_owned(), false),
                    Err(_) => (escapar_nome_nao_utf8(raw), true),
                };
                let nome_norm = normalizar_comp_nfc_lower(&nome);
                if PASTAS_PULAR_BUSCA.contains(&nome_norm.as_str()) {
                    continue;
                }
                let rel = if pai_rel.is_empty() {
                    nome.clone()
                } else {
                    format!("{pai_rel}/{nome}")
                };
                if classificar_sensivel(&rel) != NivelSensivel::Normal {
                    continue;
                }
                let Ok(st) = statat(&dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW) else {
                    continue;
                };
                let ft = FileType::from_raw_mode(st.st_mode);
                let pasta_ctx = CtxLeituraPasta {
                    dir_fd: &dir_fd,
                    pai_rel: &pai_rel,
                    raiz_area: &raiz,
                };
                if let Some(item) =
                    construir_item_de_stat(&rel, &nome, &st, nome_cstr, &pasta_ctx, nao_utf8)
                {
                    if ft != FileType::Directory
                        && !item.trancado
                        && item.tipo == "arquivo"
                        && achados.len() < limite_coleta
                    {
                        let rel_norm = nucleo_arquivos_eventos::texto::sem_acento_minusculo(&rel);
                        if termos_local.iter().all(|t| rel_norm.contains(t.as_str())) {
                            achados.push(ArquivoBuscaGlobal {
                                nome: item.nome,
                                caminho: item.caminho,
                                modificado_em: item.modificado_em,
                                mtime_ms: None,
                            });
                        }
                    }
                    if ft == FileType::Directory
                        && !item.trancado
                        && !nao_utf8
                        && validar_caminho_relativo(&rel, false).is_ok()
                        && fila.len() < TETO_NOS_BUSCA
                    {
                        fila.push(rel);
                    }
                }
            }
        }
        achados
    });

    let mut itens =
        match tokio::time::timeout(TIMEOUT_BUSCA_GLOBAL + Duration::from_millis(150), trabalho)
            .await
        {
            Ok(Ok(r)) => r,
            _ => Vec::new(),
        };

    if let Some(nucleo) = srv.nucleo()
        && let Ok(nuv) = nucleo
            .nuvem_arquivos
            .buscar_vinculos(
                Some(nucleo_nuvem_arquivos::dominio::OrigemVinculo::Area),
                &ctx.area.id,
                termo_trim,
                None,
                100,
            )
            .await
    {
        let mut vistos: std::collections::HashSet<String> =
            itens.iter().map(|it| it.caminho.clone()).collect();
        for (v, _) in nuv {
            if itens.len() >= limite_coleta {
                break;
            }
            if v.estado_local != nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem {
                continue;
            }
            if classificar_sensivel(&v.caminho_rel) != NivelSensivel::Normal
                || v.caminho_rel.split('/').any(|seg| {
                    let s = normalizar_comp_nfc_lower(seg);
                    PASTAS_PULAR_BUSCA.contains(&s.as_str())
                })
            {
                continue;
            }
            let rel_norm = nucleo_arquivos_eventos::texto::sem_acento_minusculo(&v.caminho_rel);
            if !termos.iter().all(|t| rel_norm.contains(t.as_str())) {
                continue;
            }
            if !vistos.insert(v.caminho_rel.clone()) {
                continue;
            }
            let nome = v
                .caminho_rel
                .rsplit('/')
                .next()
                .unwrap_or(&v.caminho_rel)
                .to_owned();
            itens.push(ArquivoBuscaGlobal {
                nome,
                caminho: v.caminho_rel,
                modificado_em: None,
                mtime_ms: (v.mtime_ms > 0).then_some(v.mtime_ms),
            });
        }
    }

    // Nome que casa diretamente e caminhos mais rasos primeiro.
    itens.sort_by(|a, b| {
        let a_nome = nucleo_arquivos_eventos::texto::sem_acento_minusculo(&a.nome);
        let b_nome = nucleo_arquivos_eventos::texto::sem_acento_minusculo(&b.nome);
        let a_hit = termos.iter().all(|t| a_nome.contains(t.as_str()));
        let b_hit = termos.iter().all(|t| b_nome.contains(t.as_str()));
        b_hit
            .cmp(&a_hit)
            .then_with(|| {
                a.caminho
                    .matches('/')
                    .count()
                    .cmp(&b.caminho.matches('/').count())
            })
            .then_with(|| a.caminho.cmp(&b.caminho))
    });
    itens.truncate(limite_coleta);
    itens
}

/// `GET /api/v1/areas/{area}/arquivos/texto`
pub async fn texto(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match texto_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn texto_interno(
    srv: &Arc<Srv>,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    let (vaga_p, vaga_g) = match pegar_vagas_operacao(
        &srv.arvores_arquivos,
        "texto",
        &ctx.ator.pessoa,
        TETO_TEXTOS_PESSOA,
        TETO_TEXTOS_GLOBAL,
        "Limite de leituras simultâneas de texto por pessoa atingido.",
        "Limite global de leituras simultâneas de texto atingido.",
    ) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let faixa_no = crate::arquivo_no::FaixaTextoQuery {
        inicio: q.get("inicio").map(String::as_str),
        limite: q.get("limite").map(String::as_str),
        etag: q.get("etag").map(String::as_str),
    };
    let no_param = q.get("no").map(|s| s.trim()).filter(|s| !s.is_empty());
    if let Some(no_id) = no_param
        && let crate::arquivo_no::AlvoNoExplicito::PreferirNo(cand) =
            crate::arquivo_no::resolver_no_explicito(srv, &ctx.ator, &ctx.area.id, &ctx.raiz, no_id)
                .await?
        && let Some(resp) = crate::arquivo_no::ler_texto_de_no(srv, &cand, &cam, faixa_no).await?
    {
        return Ok(resp);
    }

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (fd, st) = match abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv) {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            drop((vaga_p, vaga_g));
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, &cam)
                    .await
            {
                let (inicio, limite) = ler_parametros_faixa_texto(
                    q.get("inicio").map(String::as_str),
                    q.get("limite").map(String::as_str),
                )
                .map_err(|()| erro_parametros_faixa_texto())?
                .unwrap_or((0, FAIXA_TEXTO_PADRAO));
                return crate::nuvem_rotas::ler_texto_nuvem(
                    nucleo,
                    &ctx.ator.pessoa,
                    ctx.ator.admin(),
                    &vinc,
                    inicio,
                    limite,
                    q.get("etag").map(String::as_str),
                )
                .await;
            }
            if no_param.is_none()
                && let Some(resp) = crate::arquivo_no::ler_texto_fallback(
                    srv,
                    &ctx.ator,
                    &ctx.area.id,
                    &ctx.raiz,
                    &cam,
                    faixa_no,
                )
                .await?
            {
                return Ok(resp);
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let tam = u64::try_from(st.st_size).unwrap_or(0);
    // Visualizador de mídia: com `inicio` ou `limite`, lê só a faixa pedida (arquivo de qualquer
    // tamanho, sem carregar o resto). Sem eles, a leitura inteira de sempre (teto de 4 MiB).
    let faixa = ler_parametros_faixa_texto(
        q.get("inicio").map(String::as_str),
        q.get("limite").map(String::as_str),
    )
    .map_err(|()| erro_parametros_faixa_texto())?;
    if let Some((inicio, limite)) = faixa {
        let etag = etag_forte(&st);
        // A tela manda a `etag` da primeira faixa: se o arquivo mudou no meio, recomeça do zero.
        if q.get("etag").is_some_and(|e| *e != etag) {
            return Err(ErroApi::novo(
                409,
                "arquivo.mudou",
                "O arquivo mudou desde a primeira faixa; recarregue do começo.",
                false,
            ));
        }
        if inicio > tam {
            return Err(erro_faixa_texto(&RecusaFaixaTexto::ForaDoArquivo));
        }
        let modificado_em = mtime_iso(&st);
        let bytes = tokio::task::spawn_blocking(move || {
            let (_vp, _vg) = (vaga_p, vaga_g);
            pread_faixa(&fd, inicio, limite)
        })
        .await
        .map_err(|e| ErroApi::interno(&format!("tarefa ler faixa de texto: {e}")))?
        .map_err(|e| ErroApi::interno(&format!("ler faixa de texto: {e}")))?;
        let f = recortar_faixa_texto(&bytes, inicio, tam).map_err(|r| erro_faixa_texto(&r))?;
        let anomalia = tem_anomalia_unicode(&cam, false) || tem_anomalia_unicode(&f.conteudo, true);
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "caminho": cam,
                "tamanho": tam,
                "modificado_em": modificado_em,
                "etag": etag,
                "mime": mime_dica_extensao(&cam),
                "conteudo": f.conteudo,
                "inicio": f.inicio,
                "fim": f.fim,
                "total": tam,
                "tem_mais": f.tem_mais,
                "linha_cortada": f.linha_cortada,
                "anomalia_unicode": anomalia,
                // Arquivo aberto por faixa nunca é editável: salvar um pedaço apagaria o resto.
                "somente_leitura": true,
                "execucao_automatica": eh_execucao_automatica(&cam),
            })),
        )
            .into_response());
    }
    if tam > MAX_TEXTO_BYTES as u64 {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo ultrapassa o limite de 4 MiB para leitura de texto.",
            false,
        ));
    }
    let somente_leitura = ctx.papel_area == "somente_leitura" || fs_somente_leitura(&fd);
    let etag = etag_forte(&st);
    let modificado_em = mtime_iso(&st);
    let bytes = tokio::task::spawn_blocking(move || {
        let (_vp, _vg) = (vaga_p, vaga_g);
        pread_ate(&fd, MAX_TEXTO_BYTES + 1)
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("tarefa ler texto: {e}")))?
    .map_err(|e| ErroApi::interno(&format!("ler texto: {e}")))?;
    if bytes.len() > MAX_TEXTO_BYTES {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo ultrapassa o limite de 4 MiB para leitura de texto.",
            false,
        ));
    }
    if bytes.contains(&0) {
        return Err(ErroApi::novo(
            415,
            "arquivo.binario",
            "Arquivo binário não legível como texto UTF-8.",
            false,
        ));
    }
    let conteudo = String::from_utf8(bytes).map_err(|_| {
        ErroApi::novo(
            415,
            "arquivo.binario",
            "Arquivo não é texto UTF-8 válido.",
            false,
        )
    })?;
    let anomalia = tem_anomalia_unicode(&cam, false) || tem_anomalia_unicode(&conteudo, true);
    let exec_auto = eh_execucao_automatica(&cam);
    let mime = mime_dica_extensao(&cam);

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "caminho": cam,
            "tamanho": conteudo.len(),
            "modificado_em": modificado_em,
            "etag": etag,
            "mime": mime,
            "conteudo": conteudo,
            "anomalia_unicode": anomalia,
            "somente_leitura": somente_leitura,
            "execucao_automatica": exec_auto,
        })),
    )
        .into_response())
}

// ------------------------------------------------------------ texto por faixa

/// Uma faixa de texto já recortada em fronteira segura.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FaixaTexto {
    pub conteudo: String,
    /// Primeiro byte da faixa no arquivo.
    pub inicio: u64,
    /// Byte seguinte ao último devolvido: é o `inicio` do próximo pedido.
    pub fim: u64,
    pub tem_mais: bool,
    /// A faixa não tinha fim de linha: o corte foi em fronteira de caractere, no meio da linha.
    pub linha_cortada: bool,
}

/// Por que uma faixa de texto foi recusada.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RecusaFaixaTexto {
    /// `inicio` depois do fim do arquivo.
    ForaDoArquivo,
    /// `inicio` no meio de um caractere UTF-8 (não veio do `fim` de uma faixa anterior).
    InicioNoMeioDeCaractere,
    /// Byte nulo ou UTF-8 inválido na faixa.
    Binario,
}

/// `inicio` e `limite` da query de leitura por faixa. `None` quando nenhum dos dois veio (leitura
/// inteira, como antes). `limite` fora de `1..=FAIXA_TEXTO_MAX` ou número inválido: `Err`.
pub(crate) fn ler_parametros_faixa_texto(
    inicio: Option<&str>,
    limite: Option<&str>,
) -> Result<Option<(u64, usize)>, ()> {
    if inicio.is_none() && limite.is_none() {
        return Ok(None);
    }
    let so_digitos =
        |v: &str| !v.is_empty() && v.len() <= 19 && v.bytes().all(|b| b.is_ascii_digit());
    let ini = match inicio {
        None => 0,
        Some(v) if so_digitos(v) => v.parse::<u64>().map_err(|_| ())?,
        Some(_) => return Err(()),
    };
    let lim = match limite {
        None => FAIXA_TEXTO_PADRAO,
        Some(v) if so_digitos(v) => {
            let n = v.parse::<usize>().map_err(|_| ())?;
            if n == 0 || n > FAIXA_TEXTO_MAX {
                return Err(());
            }
            n
        }
        Some(_) => return Err(()),
    };
    Ok(Some((ini, lim)))
}

/// Recorta os bytes lidos a partir de `inicio` (no máximo o `limite` pedido) numa faixa de texto:
/// termina no último fim de linha; sem fim de linha, na última fronteira de caractere UTF-8
/// (`linha_cortada`). No fim do arquivo devolve tudo. Nunca devolve caractere pela metade.
pub(crate) fn recortar_faixa_texto(
    bruto: &[u8],
    inicio: u64,
    total: u64,
) -> Result<FaixaTexto, RecusaFaixaTexto> {
    if inicio > total {
        return Err(RecusaFaixaTexto::ForaDoArquivo);
    }
    // Byte de continuação (`10xxxxxx`) no começo: o pedido não partiu de fronteira de caractere.
    if inicio > 0 && bruto.first().is_some_and(|b| b & 0xC0 == 0x80) {
        return Err(RecusaFaixaTexto::InicioNoMeioDeCaractere);
    }
    let lidos = bruto.len() as u64;
    let chegou_ao_fim = inicio.saturating_add(lidos) >= total;
    let (corte, linha_cortada) = if chegou_ao_fim {
        (bruto.len(), false)
    } else if let Some(k) = bruto.iter().rposition(|b| *b == b'\n') {
        (k + 1, false)
    } else {
        match std::str::from_utf8(bruto) {
            Ok(_) => (bruto.len(), true),
            // Sequência incompleta no fim: corta antes dela.
            Err(e) if e.error_len().is_none() => (e.valid_up_to(), true),
            Err(_) => return Err(RecusaFaixaTexto::Binario),
        }
    };
    let pedaco = &bruto[..corte];
    if pedaco.contains(&0) {
        return Err(RecusaFaixaTexto::Binario);
    }
    let Ok(texto) = std::str::from_utf8(pedaco) else {
        return Err(RecusaFaixaTexto::Binario);
    };
    // Faixa não vazia que não rende nenhum caractere inteiro: não é texto legível.
    if corte == 0 && !bruto.is_empty() {
        return Err(RecusaFaixaTexto::Binario);
    }
    let fim = inicio.saturating_add(corte as u64);
    Ok(FaixaTexto {
        conteudo: texto.to_owned(),
        inicio,
        fim,
        tem_mais: fim < total,
        linha_cortada,
    })
}

/// Erro HTTP de uma faixa de texto recusada (os mesmos códigos em toda origem).
pub(crate) fn erro_faixa_texto(r: &RecusaFaixaTexto) -> ErroApi {
    match r {
        RecusaFaixaTexto::ForaDoArquivo => ErroApi::novo(
            416,
            "arquivo.faixa_invalida",
            "Início da faixa depois do fim do arquivo.",
            false,
        ),
        RecusaFaixaTexto::InicioNoMeioDeCaractere => ErroApi::novo(
            400,
            "arquivo.faixa_invalida",
            "Início da faixa no meio de um caractere; use o `fim` da faixa anterior.",
            false,
        ),
        RecusaFaixaTexto::Binario => ErroApi::novo(
            415,
            "arquivo.binario",
            "Arquivo binário não legível como texto UTF-8.",
            false,
        ),
    }
}

/// Erro de `inicio`/`limite` inválidos na query.
pub(crate) fn erro_parametros_faixa_texto() -> ErroApi {
    ErroApi::novo(
        400,
        "arquivo.faixa_invalida",
        "Parâmetros `inicio` e `limite` inválidos (limite de 1 a 1048576 bytes).",
        false,
    )
}

/// Lê até `limite` bytes do `fd` a partir de `inicio` (`pread`, sem mexer na posição do arquivo).
pub(crate) fn pread_faixa(
    fd: &rustix::fd::OwnedFd,
    inicio: u64,
    limite: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = vec![0u8; limite];
    let mut lido = 0usize;
    while lido < limite {
        let n = rustix::io::pread(fd, &mut out[lido..], inicio.saturating_add(lido as u64))
            .map_err(std::io::Error::from)?;
        if n == 0 {
            break;
        }
        lido += n;
    }
    out.truncate(lido);
    Ok(out)
}

/// `GET /api/v1/areas/{area}/arquivos/conteudo`
pub async fn conteudo_get(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    conteudo_comum(&srv, &area_id, &cabecalhos, &uri, &ident, false).await
}

/// `HEAD /api/v1/areas/{area}/arquivos/conteudo`
pub async fn conteudo_head(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    conteudo_comum(&srv, &area_id, &cabecalhos, &uri, &ident, true).await
}

async fn conteudo_comum(
    srv: &Arc<Srv>,
    area_id: &str,
    cabecalhos: &HeaderMap,
    uri: &Uri,
    ident: &Identidade,
    somente_cabeca: bool,
) -> Response {
    let q = match extrair_query_estrita(uri) {
        Ok(q) => q,
        Err(e) => return e.into_response(),
    };
    let cam =
        match validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false) {
            Ok(c) => c,
            Err(e) => return e.into_response(),
        };
    let ctx = match autorizar_arquivos(srv, ident, area_id, false, &cam).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return r;
    }
    if let Err(e) = conferir_sensivel_leitura(&ctx, srv, &cam) {
        return e.into_response();
    }
    let no_param = q.get("no").map(|s| s.trim()).filter(|s| !s.is_empty());
    if let Some(no_id) = no_param {
        match crate::arquivo_no::resolver_no_explicito(
            srv,
            &ctx.ator,
            &ctx.area.id,
            &ctx.raiz,
            no_id,
        )
        .await
        {
            Ok(crate::arquivo_no::AlvoNoExplicito::PreferirNo(cand)) => {
                match crate::arquivo_no::servir_conteudo_de_no(
                    srv,
                    &ctx.ator.pessoa,
                    &cand,
                    &cam,
                    cabecalhos,
                    somente_cabeca,
                )
                .await
                {
                    Ok(Some(resp)) => return resp,
                    Ok(None) => {}
                    Err(e) => return e.into_response(),
                }
            }
            Ok(
                crate::arquivo_no::AlvoNoExplicito::LocalVps
                | crate::arquivo_no::AlvoNoExplicito::IndisponivelFallbackVps,
            ) => {}
            Err(e) => return e.into_response(),
        }
    }
    let raiz_fd = match abrir_raiz_fd(&ctx.raiz) {
        Ok(fd) => fd,
        Err(e) => return e.into_response(),
    };
    let (fd, st) = match abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv) {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, &cam)
                    .await
            {
                if let Err(err) = crate::nuvem_rotas::recusar_vinculo_em_erro(&vinc) {
                    return err.into_response();
                }
                return crate::nuvem_rotas::servir_conteudo_nuvem(
                    srv,
                    nucleo,
                    &ctx.ator.pessoa,
                    ctx.ator.admin(),
                    cabecalhos,
                    somente_cabeca,
                    &vinc,
                )
                .await;
            }
            if no_param.is_none() {
                match crate::arquivo_no::servir_conteudo_fallback(
                    srv,
                    &ctx.ator,
                    &ctx.area.id,
                    &ctx.raiz,
                    &cam,
                    cabecalhos,
                    somente_cabeca,
                )
                .await
                {
                    Ok(Some(resp)) => return resp,
                    Ok(None) => {}
                    Err(err) => return err.into_response(),
                }
            }
            return e.into_response();
        }
        Err(e) => return e.into_response(),
    };

    let total = u64::try_from(st.st_size).unwrap_or(0);
    let etag = etag_forte(&st);
    let nome = cam.rsplit('/').next().unwrap_or("arquivo");

    let mut sniff = [0u8; 1024];
    let sniff_len = rustix::io::pread(&fd, &mut sniff, 0).unwrap_or(0);
    let mime = mime_conteudo_seguro(nome, &sniff[..sniff_len]);

    let aplicar_base = |h: &mut HeaderMap| {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        h.insert(
            header::CONTENT_DISPOSITION,
            content_disposition("attachment", nome),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(v) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, v);
        }
    };

    if casa_if_none_match(cabecalhos, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        aplicar_base(resp.headers_mut());
        return resp;
    }

    let range_cab = cabecalhos.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, ini, len, content_range) = if let Some(rc) = range_cab
        && if_range_permite(cabecalhos, &etag)
    {
        match analisar_range(rc, total) {
            FaixaResultado::Insatisfazivel => {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                aplicar_base(resp.headers_mut());
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return resp;
            }
            FaixaResultado::Parcial { ini, fim } => (
                StatusCode::PARTIAL_CONTENT,
                ini,
                fim - ini + 1,
                Some(format!("bytes {ini}-{fim}/{total}")),
            ),
            FaixaResultado::Ignorar => (StatusCode::OK, 0, total, None),
        }
    } else {
        (StatusCode::OK, 0, total, None)
    };

    if somente_cabeca {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = status;
        aplicar_base(resp.headers_mut());
        if let Some(cr) = content_range
            && let Ok(v) = HeaderValue::from_str(&cr)
        {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, v);
        }
        return resp;
    }

    // PS-A11: <= 8 streams por pessoa e <= 48 globais.
    let chave_pessoa = format!("p:{}", ctx.ator.pessoa);
    let Some(vaga_pessoa) = srv
        .streams_arquivos
        .pegar(&chave_pessoa, TETO_STREAMS_PESSOA)
    else {
        return erro_429("Limite de streams simultâneos por pessoa atingido.", 5);
    };
    let Some(vaga_global) = srv
        .streams_arquivos
        .pegar("__global__", TETO_STREAMS_GLOBAL)
    else {
        return erro_429("Limite global de streams de arquivos atingido.", 5);
    };

    let arquivo = File::from(fd);
    let stream = StreamArquivo::novo(arquivo, vaga_pessoa, vaga_global, ini, len);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    aplicar_base(resp.headers_mut());
    if let Some(cr) = content_range
        && let Ok(v) = HeaderValue::from_str(&cr)
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    resp
}

// ------------------------------------------------------------ prévia HTML

/// `Connection-Allowlist` da prévia: nenhum endereço. A prévia estática é um documento autocontido.
const CONNECTION_ALLOWLIST_PREVIA: &str = "()";

/// Marca de codificação do UTF-8. Abre toda prévia, para o documento ser lido em UTF-8 também no
/// cliente que repassa o corpo sem o `charset` do `Content-Type`.
const BOM_UTF8: &[u8] = b"\xEF\xBB\xBF";

/// Marcas de UTF-16 e UTF-32 (a de UTF-32 LE começa igual à de UTF-16 LE).
const BOMS_NAO_UTF8: [&[u8]; 3] = [b"\xFF\xFE", b"\xFE\xFF", b"\x00\x00\xFE\xFF"];

/// Elementos que apontam para outro documento ou recurso e o nome inerte com que saem na prévia
/// estática (inclusive `<iframe srcdoc>`, mantido inerte na varredura). `link`, `embed` e `frame`
/// são vazios no HTML e viram `basefont`, que também é: com um nome qualquer, o resto da página
/// ficaria dentro deles.
const ELEMENTOS_INERTES_PREVIA: [(&[u8], &[u8]); 8] = [
    (b"link", b"basefont"),
    (b"embed", b"basefont"),
    (b"frame", b"basefont"),
    (b"iframe", b"orq-iframe"),
    (b"frameset", b"orq-frameset"),
    (b"object", b"orq-object"),
    (b"portal", b"orq-portal"),
    (b"fencedframe", b"orq-fencedframe"),
];

/// Prepara o HTML da prévia estática: UTF-8 e sem os elementos de [`ELEMENTOS_INERTES_PREVIA`].
///
/// É uma varredura de bytes, sem interpretar o documento: troca o nome em qualquer `<nome` ou
/// `</nome` que o HTML leria como etiqueta, mesmo dentro de comentário ou de atributo.
#[allow(clippy::result_large_err)]
fn preparar_html_previa(html: &[u8]) -> Result<Vec<u8>, ErroApi> {
    if BOMS_NAO_UTF8.iter().any(|b| html.starts_with(b)) {
        return Err(ErroApi::novo(
            415,
            "arquivo.codificacao",
            "A prévia aceita HTML em UTF-8. Salve o arquivo em UTF-8 e abra de novo.",
            false,
        ));
    }
    let html = html.strip_prefix(BOM_UTF8).unwrap_or(html);
    let mut out = Vec::with_capacity(BOM_UTF8.len() + html.len() + 256);
    out.extend_from_slice(BOM_UTF8);
    let mut copiado = 0usize;
    for (i, _) in html.iter().enumerate().filter(|(_, b)| **b == b'<') {
        let nome = i + 1 + usize::from(html.get(i + 1) == Some(&b'/'));
        let resto = &html[nome..];
        let troca = ELEMENTOS_INERTES_PREVIA.iter().find(|(de, _)| {
            resto
                .get(..de.len())
                .is_some_and(|n| n.eq_ignore_ascii_case(de))
                && resto.get(de.len()).is_none_or(|b| {
                    matches!(b, b'\t' | b'\n' | b'\x0C' | b'\r' | b' ' | b'/' | b'>')
                })
        });
        if let Some((de, para)) = troca {
            out.extend_from_slice(&html[copiado..nome]);
            out.extend_from_slice(para);
            copiado = nome + de.len();
        }
    }
    out.extend_from_slice(&html[copiado..]);
    Ok(out)
}

/// `GET /api/v1/areas/{area}/arquivos/previa`
pub async fn previa(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match previa_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn previa_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    if !matches!(extensao_lower(&cam).as_deref(), Some("html" | "htm")) {
        return Err(ErroApi::novo(
            415,
            "arquivo.tipo_invalido",
            "A prévia isolada aceita somente arquivos .html e .htm.",
            false,
        ));
    }
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (fd, st) = abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv)?;
    let tam = u64::try_from(st.st_size).unwrap_or(0);
    if tam > MAX_PREVIA_BYTES as u64 {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo HTML ultrapassa o limite de 5 MiB para prévia.",
            false,
        ));
    }
    // Lê e prepara na mesma tarefa: a varredura de um arquivo de 5 MiB não ocupa o executor.
    let bytes = tokio::task::spawn_blocking(move || {
        let bytes = pread_ate(&fd, MAX_PREVIA_BYTES + 1)
            .map_err(|e| ErroApi::interno(&format!("ler previa: {e}")))?;
        if bytes.len() > MAX_PREVIA_BYTES {
            return Err(ErroApi::novo(
                413,
                "arquivo.grande_demais",
                "Arquivo HTML ultrapassa o limite de 5 MiB para prévia.",
                false,
            ));
        }
        preparar_html_previa(&bytes)
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("tarefa previa: {e}")))??;
    let n = bytes.len();
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        "connection-allowlist",
        HeaderValue::from_static(CONNECTION_ALLOWLIST_PREVIA),
    );
    if let Ok(v) = HeaderValue::from_str(&n.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    Ok(resp)
}

// ------------------------------------------------------------ miniatura de imagem

/// `GET /api/v1/areas/{area}/arquivos/miniatura?caminho=&lado=256|1024` (visualizador de mídia).
///
/// Miniatura de PNG, JPEG ou WebP da área, desenhada em subprocesso confinado
/// (`arquivos_mini.rs`) e guardada em cache por `ETag`. Mesma autorização, mesmo caminho
/// confinado e mesma régua de arquivo sensível do `/conteudo`; só depois disso o cache e os
/// cabeçalhos condicionais são consultados.
pub async fn miniatura(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match miniatura_interno(&srv, &area_id, &cabecalhos, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn miniatura_interno(
    srv: &Srv,
    area_id: &str,
    cabecalhos: &HeaderMap,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    // PS-C1: autorização SEMPRE antes de consultar o cache.
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;
    let lado = crate::arquivos_mini::lado_da_query(q.get("lado").map(String::as_str))
        .ok_or_else(crate::arquivos_mini::erro_lado_invalido)?;

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (fd, st) = match abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv) {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, &cam)
                    .await
            {
                return crate::nuvem_rotas::servir_miniatura_nuvem(
                    srv,
                    nucleo,
                    &ctx.ator.pessoa,
                    ctx.ator.admin(),
                    cabecalhos,
                    lado,
                    "area",
                    &ctx.area.id,
                    &cam,
                    &vinc,
                )
                .await;
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let tam = u64::try_from(st.st_size).unwrap_or(0);
    let etag = etag_forte(&st);
    let mut prefixo = [0u8; crate::arquivos_mini::PREFIXO_ASSINATURA_MINI];
    let n = rustix::io::pread(&fd, &mut prefixo, 0).unwrap_or(0);
    Ok(crate::arquivos_mini::responder_miniatura(
        srv,
        cabecalhos,
        lado,
        crate::arquivos_mini::OriginalMini {
            origem: "area",
            dono: &ctx.area.id,
            recurso: &cam,
            pessoa: &ctx.ator.pessoa,
            etag_original: &etag,
            arquivo: File::from(fd),
            tamanho: tam,
            prefixo: &prefixo[..n],
        },
    )
    .await)
}

// ------------------------------------------------------------ PDF (PS-A10, PS-A12)

#[allow(clippy::result_large_err)]
fn validar_cabecalho_pdf(fd: &rustix::fd::OwnedFd, st: &Stat) -> Result<u64, ErroApi> {
    let tam = u64::try_from(st.st_size).unwrap_or(0);
    if tam > MAX_PDF_BYTES {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            ERRO_GENERICO_PDF,
            false,
        ));
    }
    let mut hdr = [0u8; 1024];
    let n = rustix::io::pread(fd, &mut hdr, 0).unwrap_or(0);
    if !hdr[..n].windows(5).any(|w| w == b"%PDF-") {
        return Err(ErroApi::novo(
            415,
            "arquivo.nao_pdf",
            ERRO_GENERICO_PDF,
            false,
        ));
    }
    Ok(tam)
}

enum FontePdf {
    Local {
        fd: rustix::fd::OwnedFd,
        tam: u64,
        etag: String,
        modificado_em: Option<String>,
    },
    Nuvem {
        vinculo: Box<nucleo_nuvem_arquivos::dominio::VinculoNuvem>,
        tam: u64,
        etag: String,
        modificado_em: Option<String>,
    },
}

impl FontePdf {
    fn tam(&self) -> u64 {
        match self {
            Self::Local { tam, .. } | Self::Nuvem { tam, .. } => *tam,
        }
    }
    fn etag(&self) -> &str {
        match self {
            Self::Local { etag, .. } | Self::Nuvem { etag, .. } => etag,
        }
    }
    fn modificado_em(&self) -> Option<&str> {
        match self {
            Self::Local { modificado_em, .. } | Self::Nuvem { modificado_em, .. } => {
                modificado_em.as_deref()
            }
        }
    }
}

#[allow(clippy::result_large_err)]
async fn resolver_fonte_pdf(srv: &Srv, ctx: &CtxArea, cam: &str) -> Result<FontePdf, ErroApi> {
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    match abrir_arquivo_regular(&raiz_fd, cam, ctx, srv) {
        Ok((fd, st)) => {
            let tam = validar_cabecalho_pdf(&fd, &st)?;
            Ok(FontePdf::Local {
                fd,
                tam,
                etag: etag_forte(&st),
                modificado_em: mtime_iso(&st),
            })
        }
        Err(e) if e.status == 404 => {
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, cam)
                    .await
            {
                crate::nuvem_rotas::recusar_vinculo_em_erro(&vinc)?;
                if vinc.tamanho_bytes > MAX_PDF_BYTES {
                    return Err(ErroApi::novo(
                        413,
                        "arquivo.grande_demais",
                        ERRO_GENERICO_PDF,
                        false,
                    ));
                }
                let etag = format!("\"nuv-{}-{}-{}\"", vinc.id, vinc.sha256, vinc.tamanho_bytes);
                let modificado_em = time::OffsetDateTime::from_unix_timestamp(vinc.mtime_ms / 1000)
                    .ok()
                    .map(util::hora_de);
                let tam = vinc.tamanho_bytes;
                return Ok(FontePdf::Nuvem {
                    vinculo: Box::new(vinc),
                    tam,
                    etag,
                    modificado_em,
                });
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::result_large_err)]
async fn abrir_arquivo_fonte_pdf(
    srv: &Srv,
    ctx: &CtxArea,
    fonte: FontePdf,
) -> Result<(File, u64), ErroApi> {
    match fonte {
        FontePdf::Local { fd, tam, .. } => Ok((File::from(fd), tam)),
        FontePdf::Nuvem { vinculo, .. } => {
            let Some(nucleo) = srv.nucleo() else {
                return Err(ErroApi::novo(
                    503,
                    "servidor.indisponivel",
                    "Domínio do núcleo indisponível.",
                    true,
                ));
            };
            crate::nuvem_rotas::baixar_pdf_nuvem_temporario(
                nucleo,
                &ctx.ator.pessoa,
                ctx.ator.admin(),
                &vinculo,
                MAX_PDF_BYTES,
                ERRO_GENERICO_PDF,
            )
            .await
        }
    }
}

/// `GET /api/v1/areas/{area}/arquivos/pdf/meta`
pub async fn pdf_meta(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match pdf_meta_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn pdf_meta_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    // PS-C1: autorização SEMPRE antes de consultar o cache.
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let fonte = resolver_fonte_pdf(srv, &ctx, &cam).await?;
    let tam = fonte.tam();
    let etag = fonte.etag().to_owned();
    let modificado_em = fonte.modificado_em().map(str::to_owned);

    let chave_cache = chave_cache_meta(&etag);
    if let Some(bytes_cache) = srv.cache_pdf.obter(&chave_cache)
        && let Ok(v) = serde_json::from_slice::<Value>(&bytes_cache)
        && let Some(paginas) = v["paginas"].as_u64()
    {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "caminho": cam,
                "etag": etag,
                "paginas": paginas,
                "tamanho": tam,
                "modificado_em": modificado_em,
            })),
        )
            .into_response());
    }

    let _vaga_pdf = match srv.renders_pdf.adquirir(&ctx.ator.pessoa).await {
        Ok(v) => v,
        Err(msg) => return Ok(erro_429(msg, 3)),
    };
    if let Some(bytes_cache) = srv.cache_pdf.obter(&chave_cache)
        && let Ok(v) = serde_json::from_slice::<Value>(&bytes_cache)
        && let Some(paginas) = v["paginas"].as_u64()
    {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "caminho": cam,
                "etag": etag,
                "paginas": paginas,
                "tamanho": tam,
                "modificado_em": modificado_em,
            })),
        )
            .into_response());
    }

    let (arq_pdf, tam_real) = abrir_arquivo_fonte_pdf(srv, &ctx, fonte).await?;
    let paginas = match arquivos_pdf::obter_meta_pdf(arq_pdf, tam_real).await {
        Ok(p) => p,
        Err(detalhe) => {
            util::registrar(&format!(
                "pdf/meta falhou em area={}: {detalhe}",
                ctx.area.id
            ));
            return Err(ErroApi::novo(
                422,
                "pdf.erro_leitura",
                ERRO_GENERICO_PDF,
                false,
            ));
        }
    };

    let cache_payload = json!({ "paginas": paginas }).to_string();
    srv.cache_pdf.gravar(&chave_cache, cache_payload.as_bytes());

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "caminho": cam,
            "etag": etag,
            "paginas": paginas,
            "tamanho": tam_real,
            "modificado_em": modificado_em,
        })),
    )
        .into_response())
}

/// `GET /api/v1/areas/{area}/arquivos/pdf/pagina/{n}`
pub async fn pdf_pagina(
    State(srv): State<Arc<Srv>>,
    AxumPath((area_id, n_str)): AxumPath<(String, String)>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match pdf_pagina_interno(&srv, &area_id, &n_str, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn pdf_pagina_interno(
    srv: &Srv,
    area_id: &str,
    n_str: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    // PS-C1: autorização SEMPRE antes de consultar o cache.
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let pagina: usize = n_str
        .parse()
        .ok()
        .filter(|&p| (1..=MAX_PDF_PAGINAS).contains(&p))
        .ok_or_else(|| ErroApi::novo(400, "pdf.pagina_invalida", ERRO_GENERICO_PDF, false))?;
    let escala_norm = match q.get("escala").map(String::as_str).unwrap_or("1.5") {
        "1" | "1.0" => "1",
        "1.5" => "1.5",
        "2" | "2.0" => "2",
        _ => {
            return Err(ErroApi::invalido(
                "escala inválida (permitidas: 1, 1.5, 2).",
            ));
        }
    };

    let fonte = resolver_fonte_pdf(srv, &ctx, &cam).await?;
    let etag = fonte.etag().to_owned();

    let chave_cache = chave_cache_pagina(&etag, pagina, escala_norm);
    if let Some(png) = srv.cache_pdf.obter(&chave_cache) {
        return Ok(resposta_png_pdf(png, &etag));
    }

    let _vaga_pdf = match srv.renders_pdf.adquirir(&ctx.ator.pessoa).await {
        Ok(v) => v,
        Err(msg) => return Ok(erro_429(msg, 3)),
    };
    if let Some(png) = srv.cache_pdf.obter(&chave_cache) {
        return Ok(resposta_png_pdf(png, &etag));
    }

    let (arq_pdf, tam_real) = abrir_arquivo_fonte_pdf(srv, &ctx, fonte).await?;
    let png =
        match arquivos_pdf::rasterizar_pagina_pdf(arq_pdf, tam_real, pagina, escala_norm).await {
            Ok(p) => p,
            Err(detalhe) => {
                util::registrar(&format!(
                    "pdf/pagina falhou em area={} pag={}: {detalhe}",
                    ctx.area.id, pagina
                ));
                return Err(ErroApi::novo(
                    422,
                    "pdf.erro_render",
                    ERRO_GENERICO_PDF,
                    false,
                ));
            }
        };

    srv.cache_pdf.gravar(&chave_cache, &png);
    Ok(resposta_png_pdf(png, &etag))
}

fn resposta_png_pdf(png: Vec<u8>, etag: &str) -> Response {
    let n = png.len();
    let mut resp = Response::new(Body::from(png));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if let Ok(v) = HeaderValue::from_str(&n.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = HeaderValue::from_str(etag) {
        h.insert(header::ETAG, v);
    }
    resp
}

/// `GET /api/v1/areas/{area}/arquivos/pdf/original` (`PS-A10`)
pub async fn pdf_original(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match pdf_original_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn pdf_original_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let fonte = resolver_fonte_pdf(srv, &ctx, &cam).await?;
    let etag = fonte.etag().to_owned();
    let nome = cam.rsplit('/').next().unwrap_or("documento.pdf");

    let chave_pessoa = format!("p:{}", ctx.ator.pessoa);
    let Some(vaga_pessoa) = srv
        .streams_arquivos
        .pegar(&chave_pessoa, TETO_STREAMS_PESSOA)
    else {
        return Ok(erro_429(
            "Limite de streams simultâneos por pessoa atingido.",
            5,
        ));
    };
    let Some(vaga_global) = srv
        .streams_arquivos
        .pegar("__global__", TETO_STREAMS_GLOBAL)
    else {
        return Ok(erro_429(
            "Limite global de streams de arquivos atingido.",
            5,
        ));
    };

    let (arq_pdf, tam_real) = abrir_arquivo_fonte_pdf(srv, &ctx, fonte).await?;
    let stream = StreamArquivo::novo(arq_pdf, vaga_pessoa, vaga_global, 0, tam_real);
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        content_disposition("inline", nome),
    );
    if let Ok(v) = HeaderValue::from_str(&tam_real.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    Ok(resp)
}

// ------------------------------------------------------------ I-2i: idempotência pelo C5 (CM-31)

/// Mesma normalização de `banco::normalizar_chave_idem`: a chave fora de `16..=128` bytes vira
/// `k256:<48 hex>`. Assim a linha gravada pelo C5 coincide com as que a via antiga (`banco`)
/// gravou na mesma tabela `idempotencia_http`, e o `CHECK` de tamanho da 049 nunca recusa.
fn chave_idem_c5(chave: &str) -> String {
    if (16..=128).contains(&chave.len()) {
        chave.to_owned()
    } else {
        let h = util::sha256_hex(chave.as_bytes());
        format!("k256:{}", &h[..48])
    }
}

/// CM-31 antes de executar a mutação (I-2i): consulta `idempotencia_http` do C5. O repositório
/// só oferece "registrar ou repetir" com a resposta pronta (`registrar_ou_replay_idempotencia`),
/// então a consulta prévia é este `SELECT` pela chave primária (provado no sqlite3 sobre a 049).
/// Mesma semântica de `comandos::verificar_idempotencia_http`:
/// - `Ok(None)`: nada concluído com essa chave (seguir);
/// - `Ok(Some((status, json)))`: resposta `2xx` já gravada, devolver sem reexecutar;
/// - `Err(409 contrato.conflito_idempotencia)`: mesma chave com corpo diferente.
#[allow(clippy::result_large_err)]
async fn idem_c5_verificar(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave_cli: &str,
    corpo_sha256: &str,
) -> Result<Option<(u16, String)>, ErroApi> {
    let chave = chave_idem_c5(crate::comandos::validar_chave_http(chave_cli)?);
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Serviço de arquivos indisponível.",
            true,
        ));
    };
    let linha: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT corpo_sha256, status_http, resposta_json FROM idempotencia_http \
         WHERE pessoa = ?1 AND metodo = ?2 AND rota = ?3 AND idempotency_key = ?4",
    )
    .bind(pessoa.trim())
    .bind(metodo)
    .bind(rota)
    .bind(&chave)
    .fetch_optional(nucleo.c5.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar idempotencia_http: {e}")))?;
    let Some((hash, status, resposta)) = linha else {
        return Ok(None);
    };
    let status = u16::try_from(status).unwrap_or(0);
    if !(200..300).contains(&status) || resposta.trim().is_empty() {
        return Ok(None);
    }
    if !hash.is_empty() && !hash.eq_ignore_ascii_case(corpo_sha256) {
        return Err(ErroApi::novo(
            409,
            "contrato.conflito_idempotencia",
            "Esta chave de idempotência já foi usada com outro conteúdo.",
            false,
        ));
    }
    Ok(Some((status, resposta)))
}

/// CM-31 depois da mutação concluída (`2xx`): grava pela função do C5
/// (`registrar_ou_replay_idempotencia`, `BEGIN IMMEDIATE`). Falha não derruba a resposta (como
/// `comandos::salvar_idempotencia_http`); o registro leva só o código do erro, nunca a chave.
#[allow(clippy::too_many_arguments)]
async fn idem_c5_salvar(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave_cli: &str,
    corpo_sha256: &str,
    status_http: u16,
    resposta_json: &str,
) {
    if !(200..300).contains(&status_http) {
        return;
    }
    let Ok(chave) = crate::comandos::validar_chave_http(chave_cli) else {
        return;
    };
    let chave = chave_idem_c5(chave);
    let Some(nucleo) = srv.nucleo() else {
        return;
    };
    match nucleo
        .c5
        .registrar_ou_replay_idempotencia(
            pessoa,
            metodo,
            rota,
            &chave,
            corpo_sha256,
            status_http,
            resposta_json,
            util::agora_unix(),
        )
        .await
    {
        Ok(ResultadoIdempotenciaHttp::GravadoNovo(_)) => {}
        Ok(ResultadoIdempotenciaHttp::ReplayExistente(_)) => {
            util::registrar(
                "aviso: idempotencia_http (C5): chave já gravada por pedido concorrente",
            );
        }
        Err(e) => {
            util::registrar(&format!(
                "aviso: gravar idempotencia_http (C5): {}",
                e.codigo
            ));
        }
    }
}

// ------------------------------------------------------------ I-2i: entradas para `c5_versoes.rs`
// ------------------------------------------------------------ Z8 M17: upload `arquivo_area`

/// Como pôr na área um upload já concluído no C5 (`ResultadoConclusaoUpload::acao`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColocacaoUpload {
    /// Destino livre: cria sem nunca sobrescrever (`RENAME_NOREPLACE`).
    Novo,
    /// `politica_conflito = substituir`: troca o arquivo regular que está lá.
    Substituir,
    /// `politica_conflito = manter_ambos`: grava como `nome (N).ext`, N de 1 a 99.
    ManterAmbos,
    /// `politica_conflito = pular`: não grava nada.
    Pular,
}

/// Arquivo regular, pasta-mãe confinada e checagens de escrita de um destino de upload:
/// escrita na área (PS-A4, papel), caminho lexical (PS-A2), `.git`/trancado (PS-A6) e execução
/// automática recusada (PS-A7: o upload nunca leva a confirmação explícita).
#[allow(clippy::result_large_err)]
async fn destino_upload(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    caminho: &str,
) -> Result<(CtxArea, String, rustix::fd::OwnedFd), ErroApi> {
    let cam = validar_caminho_relativo(caminho, false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, true, &cam).await?;
    conferir_sensivel_escrita(&ctx, srv, &cam, false)?;
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (pai_rel, _) = dividir_pai_e_nome(&cam);
    let pai_fd = abrir_pasta_confinada(&raiz_fd, pai_rel, &ctx, srv)?;
    Ok((ctx, cam, pai_fd))
}

/// `POST /api/v1/uploads` com `destino: "arquivo_area"` (Z8 M17): confere o destino ANTES de
/// reservar (a pasta-mãe tem de existir dentro da área). Devolve o id canônico da área.
#[allow(clippy::result_large_err)]
pub(crate) async fn conferir_destino_upload_area(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    caminho: &str,
) -> Result<String, ErroApi> {
    let (ctx, _, _) = destino_upload(srv, ident, area_id, caminho).await?;
    Ok(ctx.area.id)
}

/// Há item (de qualquer tipo, sem seguir link) no destino? É o `destino_ja_existe` que o C5
/// usa para decidir a `politica_conflito` no `/concluir`.
#[allow(clippy::result_large_err)]
pub(crate) async fn destino_upload_existe(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    caminho: &str,
) -> Result<bool, ErroApi> {
    let (ctx, cam, pai_fd) = destino_upload(srv, ident, area_id, caminho).await?;
    let (_, nome) = dividir_pai_e_nome(&cam);
    match statat(&pai_fd, nome, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(mapear_errno_leitura(e, &ctx, srv, &cam)),
    }
}

/// Põe na área, em `caminho`, os bytes de um upload concluído (`origem`, arquivo da pasta de
/// uploads, fora da área). Escrita confinada (PS-A3): cópia para um temporário `O_EXCL` na
/// pasta-mãe aberta por `openat2` com `RESOLVE_BENEATH | NO_SYMLINKS`, `fchmod 0660`, grupo da
/// área, `sync_data` e `renameat` no fim (sem sobrescrever, salvo `Substituir`, e só por cima de
/// arquivo regular). A origem não é apagada aqui: quem chama apaga depois do sucesso. Não publica
/// `arquivo.alterado`: o C5 já pôs o evento no outbox ao concluir (quem chama cutuca o dreno).
/// Devolve o item gravado (`caminho` final, `etag`, `tamanho`) ou, em `Pular`, só o caminho.
#[allow(clippy::result_large_err)]
pub(crate) async fn colocar_upload_na_area(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    caminho: &str,
    origem: &Path,
    colocacao: ColocacaoUpload,
) -> Result<Value, ErroApi> {
    let (ctx, cam, pai_fd) = destino_upload(srv, ident, area_id, caminho).await?;
    let (pai_rel, nome) = dividir_pai_e_nome(&cam);
    if colocacao == ColocacaoUpload::Pular {
        return Ok(json!({ "caminho": cam, "acao": "pulado" }));
    }
    let gid = ler_gid_do_grupo(&ctx.area.grupo_so, &pai_fd);
    let nome_dono = nome.to_owned();
    let origem_dono = origem.to_path_buf();
    let feito = tokio::task::spawn_blocking(move || {
        colocar_bloqueante(&pai_fd, &nome_dono, &origem_dono, colocacao, gid)
    })
    .await
    .map_err(|_| ErroApi::interno("colocar upload: tarefa interrompida"))?;
    let (nome_final, st) = feito.map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
    let cam_final = if pai_rel.is_empty() {
        nome_final.clone()
    } else {
        format!("{pai_rel}/{nome_final}")
    };
    let acao = match colocacao {
        ColocacaoUpload::Novo => "gravado",
        ColocacaoUpload::Substituir => "substituido",
        ColocacaoUpload::ManterAmbos => "mantido_ambos",
        ColocacaoUpload::Pular => "pulado",
    };
    Ok(json!({
        "caminho": cam_final,
        "acao": acao,
        "etag": etag_forte(&st),
        "tamanho": u64::try_from(st.st_size).unwrap_or(0),
        "modificado_em": mtime_iso(&st),
        "mime": mime_dica_extensao(&nome_final),
        "execucao_automatica": eh_execucao_automatica(&cam_final),
    }))
}

fn errno_de_io(e: &std::io::Error) -> Errno {
    e.raw_os_error()
        .map(Errno::from_raw_os_error)
        .unwrap_or(Errno::IO)
}

/// `nome (n).ext` (ou `nome (n)` sem extensão; arquivo oculto `.x` vira `.x (n)`).
fn nome_com_sufixo(nome: &str, n: u32) -> String {
    match nome.rsplit_once('.') {
        Some((base, ext)) if !base.is_empty() => format!("{base} ({n}).{ext}"),
        _ => format!("{nome} ({n})"),
    }
}

fn colocar_bloqueante(
    pai_fd: &rustix::fd::OwnedFd,
    nome: &str,
    origem: &Path,
    colocacao: ColocacaoUpload,
    gid: Option<Gid>,
) -> Result<(String, Stat), Errno> {
    let src = openat(
        CWD,
        origem,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    let st_src = fstat(&src)?;
    if FileType::from_raw_mode(st_src.st_mode) != FileType::RegularFile {
        return Err(Errno::INVAL);
    }
    let rnd = util::aleatorio::<8>().map_err(|_| Errno::IO)?;
    let tmp_nome = format!(".nucleo-upload-{}", util::b64(&rnd));
    let tmp_fd = openat2_confinado(
        pai_fd,
        &tmp_nome,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o660),
        RESOLVE_CONFINADO,
    )?;
    let res = (|| -> Result<(String, Stat), Errno> {
        fchmod(&tmp_fd, Mode::from_raw_mode(0o660))?;
        if let Some(g) = gid {
            let _ = fchown(&tmp_fd, None, Some(g));
        }
        let mut saida = File::from(tmp_fd);
        let mut entrada = File::from(src);
        std::io::copy(&mut entrada, &mut saida).map_err(|e| errno_de_io(&e))?;
        saida.sync_data().map_err(|e| errno_de_io(&e))?;
        let st = fstat(&saida)?;
        if st.st_size != st_src.st_size {
            return Err(Errno::IO);
        }
        let final_ = match colocacao {
            ColocacaoUpload::Novo => {
                renameat_with(pai_fd, &tmp_nome, pai_fd, nome, RenameFlags::NOREPLACE)?;
                nome.to_owned()
            }
            ColocacaoUpload::Substituir => {
                // Não é atômico: entre o `statat` e o `renameat` alguém com escrita na pasta
                // pode trocar o arquivo por um link simbólico (ou pasta vazia, que o `renameat`
                // recusa). Nesse caso o `rename` troca **a entrada** do link pelo arquivo novo:
                // nunca segue o link nem escreve no alvo dele, então não sai do confinamento
                // (`pai_fd` já veio de `openat2` com `RESOLVE_BENEATH | NO_SYMLINKS`). O pior caso
                // é substituir um link que outra pessoa da área acabou de pôr ali.
                match statat(pai_fd, nome, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(s) if FileType::from_raw_mode(s.st_mode) != FileType::RegularFile => {
                        // Nunca troca pasta, link ou especial por arquivo.
                        return Err(Errno::EXIST);
                    }
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(e) => return Err(e),
                }
                renameat(pai_fd, &tmp_nome, pai_fd, nome)?;
                nome.to_owned()
            }
            ColocacaoUpload::ManterAmbos => {
                let mut escolhido = None;
                for n in 1..=99u32 {
                    let cand = nome_com_sufixo(nome, n);
                    if cand.len() > 255 {
                        return Err(Errno::NAMETOOLONG);
                    }
                    match renameat_with(pai_fd, &tmp_nome, pai_fd, &cand, RenameFlags::NOREPLACE) {
                        Ok(()) => {
                            escolhido = Some(cand);
                            break;
                        }
                        Err(Errno::EXIST) => {}
                        Err(e) => return Err(e),
                    }
                }
                escolhido.ok_or(Errno::EXIST)?
            }
            ColocacaoUpload::Pular => return Err(Errno::INVAL),
        };
        Ok((final_, st))
    })();
    if res.is_err() {
        let _ = unlinkat(pai_fd, &tmp_nome, AtFlags::empty());
    }
    res
}

/// Autorização de arquivos da área (`PS-A4`: pessoa, escopo `completo`, membro da área ativa,
/// escrita fora de `somente_leitura`, raiz permitida) para as rotas de versões e sync da I-2i.
/// Devolve o ator e o id canônico da área.
#[allow(clippy::result_large_err)]
pub(crate) async fn autorizar_area_versoes(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    exigir_escrita: bool,
) -> Result<(Ator, String), ErroApi> {
    let ctx = autorizar_arquivos(srv, ident, area_id, exigir_escrita, "").await?;
    Ok((ctx.ator, ctx.area.id))
}

/// Igual a [`autorizar_area_versoes`], devolvendo também o papel **real** da pessoa na área
/// (`administrador`/`operador`/`somente_leitura`, de `autorizar_ativa`), para quem monta o
/// contexto C5-04 (Z8: nada de papel fixo). A área já é ativa (`autorizar_ativa`
/// recusa arquivada com `409`).
#[allow(clippy::result_large_err)]
pub(crate) async fn autorizar_area_versoes_com_papel(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    exigir_escrita: bool,
) -> Result<(Ator, String, String), ErroApi> {
    let ctx = autorizar_arquivos(srv, ident, area_id, exigir_escrita, "").await?;
    Ok((ctx.ator, ctx.area.id, ctx.papel_area))
}

/// Checagens de `POST .../arquivos/versoes/restaurar` antes da execução (I-2i): caminho pela
/// mesma validação lexical (`PS-A2`), autorização de escrita, `.git`/trancado recusados
/// (`PS-A6`) e arquivo de execução automática só para administrador humano (`PS-A7`).
/// Devolve `true` quando o caminho é de execução automática (o caderno pede Nível 3).
#[allow(clippy::result_large_err)]
pub(crate) async fn conferir_restaurar(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    caminho: &str,
) -> Result<bool, ErroApi> {
    let cam = validar_caminho_relativo(caminho, false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, true, &cam).await?;
    conferir_sensivel_escrita(&ctx, srv, &cam, true)?;
    Ok(eh_execucao_automatica(&cam))
}

/// `sha` de versão no formato do caderno (`^[0-9a-f]{7,40}$`, só minúsculas).
pub(crate) fn sha_versao_valido(s: &str) -> bool {
    sha_git_valido(s)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `GET /api/v1/areas/{area}/arquivos/versoes/{sha}/diff?caminho=<rel>` (C5-20.6, I-2i).
/// Mesmas travas do `?sha=` de `GET /versoes` (git confinado só leitura pelo `git-leitor-worker`,
/// caminhos da versão conferidos contra `PS-A6`, teto de `1 MiB` no diff), mais `estado`,
/// `truncado` e `sinais_texto` (`M-73`).
#[allow(clippy::result_large_err)]
pub(crate) async fn versao_diff(
    srv: &Srv,
    area_id: &str,
    sha: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    // Sem credencial, `401` antes de qualquer `400` de entrada (a rota passa pelo filtro sem
    // login e autentica aqui).
    ident.ator()?;
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let sha = sha.trim();
    if !sha_versao_valido(sha) {
        return Err(ErroApi::novo(
            400,
            "versoes.sha_invalido",
            "sha deve ter de 7 a 40 caracteres hexadecimais minúsculos.",
            false,
        ));
    }
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_operacao(
        srv,
        &ctx.ator.pessoa,
        "arquivos_versoes",
        TETO_REQ_MIN_VERSOES,
        "Limite de 60 consultas/min de versões excedido.",
    ) {
        return Ok(r);
    }
    let (_vaga_p, _vaga_g) = match pegar_vagas_operacao(
        &srv.versoes_arquivos,
        "versoes",
        &ctx.ator.pessoa,
        TETO_VERSOES_PESSOA,
        TETO_VERSOES_GLOBAL,
        "Limite de consultas simultâneas de versões por pessoa atingido.",
        "Limite global de consultas simultâneas de versões atingido.",
    ) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let nao_encontrada = || {
        ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Versão (commit) não encontrada.",
            false,
        )
    };
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (_fd, _st) = abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv)?;
    if !validar_repo_git_confinado(&raiz_fd, &ctx, srv)? {
        return Err(nao_encontrada());
    }
    let eh_repo = rodar_git_seguro(&ctx.raiz, &["rev-parse", "--is-inside-work-tree"], 64)
        .await
        .ok()
        .flatten()
        .is_some_and(|b| String::from_utf8_lossy(&b).trim() == "true");
    if !eh_repo {
        return Err(nao_encontrada());
    }

    let (commit_sha, ns_bytes, diff_bytes) = diff_commit_confinado(srv, &ctx, &cam, sha).await?;
    let Some(status) = ns_bytes
        .split(|&b| b == 0)
        .map(|t| t.strip_prefix(b"\n").unwrap_or(t))
        .find(|t| !t.is_empty())
        .and_then(|t| t.first().copied())
    else {
        return Err(ErroApi::novo(
            404,
            "versoes.sem_alteracao",
            "Esta versão não altera o arquivo pedido.",
            false,
        ));
    };
    let truncado = diff_bytes.len() >= MAX_DIFF_GIT_BYTES;
    let diff = String::from_utf8_lossy(&diff_bytes).into_owned();
    let binario = diff
        .lines()
        .any(|l| l.starts_with("Binary files ") || l == "GIT binary patch");
    let estado = if binario {
        "binario"
    } else {
        match status {
            b'A' => "criado",
            b'D' => "apagado",
            _ => "alterado",
        }
    };
    let diff = if binario { String::new() } else { diff };
    let mut sinais: Vec<&str> = Vec::new();
    if tem_anomalia_unicode(&diff, true) {
        sinais.push("anomalia_unicode");
    }
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "sha": commit_sha,
            "caminho": cam,
            "estado": estado,
            "diff": diff,
            "truncado": truncado,
            "sinais_texto": sinais,
        })),
    )
        .into_response())
}

/// `GET /api/v1/areas/{area}/arquivos/office/previa?caminho=<rel>&aba=&pagina=1` (C5-16, I-2i).
/// CSV/TSV: leitura confinada (`openat2`) até `4 MiB` e parser literal do C5
/// (`parsear_csv_tsv_paginado`, células nunca avaliadas como fórmula). Office binário
/// (`docx`, `xlsx`, `pptx`, `odt`, `ods`, `odp`): a conversão em sandbox (`C5-16.2`) não existe
/// no núcleo, então `501 servidor.nao_ligado` depois das checagens.
#[allow(clippy::result_large_err)]
pub(crate) async fn office_previa(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
        LIMITE_CSV_BYTES, parsear_csv_tsv_paginado,
    };

    // Sem credencial, `401` antes de qualquer `400` de entrada.
    ident.ator()?;
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let pagina: usize = match q.get("pagina").map(|s| s.trim()) {
        None | Some("") => 1,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=100_000).contains(&n) => n,
            _ => return Err(ErroApi::invalido("pagina deve ser de 1 a 100000.")),
        },
    };
    if let Some(aba) = q.get("aba")
        && (aba.chars().count() > 128 || tem_anomalia_unicode(aba, false))
    {
        return Err(ErroApi::invalido("aba inválida."));
    }
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_conteudo(srv, &ctx.ator.pessoa) {
        return Ok(r);
    }
    conferir_sensivel_leitura(&ctx, srv, &cam)?;
    let eh_tsv = match extensao_lower(&cam).as_deref() {
        Some("csv") => Some(false),
        Some("tsv") => Some(true),
        Some("docx" | "odt" | "xlsx" | "ods" | "pptx" | "odp") => None,
        _ => {
            return Err(ErroApi::novo(
                415,
                "arquivo.tipo_invalido",
                "A prévia de Office aceita CSV, TSV e documentos Office.",
                false,
            ));
        }
    };
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (fd, st) = abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv)?;
    let Some(eh_tsv) = eh_tsv else {
        return Err(crate::i2_comum::erro_nao_ligado());
    };
    let tam = u64::try_from(st.st_size).unwrap_or(0);
    if tam > LIMITE_CSV_BYTES as u64 {
        return Err(ErroApi::novo(
            413,
            "office.csv_grande_demais",
            "Arquivo CSV/TSV excede o teto de 4 MiB.",
            false,
        ));
    }
    let etag = etag_forte(&st);
    let pagina_lida = tokio::task::spawn_blocking(move || {
        pread_ate(&fd, LIMITE_CSV_BYTES + 1)
            .map(|bytes| parsear_csv_tsv_paginado(&bytes, eh_tsv, pagina))
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("tarefa office previa: {e}")))?
    .map_err(|e| ErroApi::interno(&format!("ler office previa: {e}")))?
    .map_err(crate::i2_comum::erro_c5)?;
    let formato = if eh_tsv { "tsv" } else { "csv" };
    let anomalia = pagina_lida
        .linhas
        .iter()
        .flatten()
        .any(|c| tem_anomalia_unicode(c, true));
    let mut sinais: Vec<&str> = Vec::new();
    if anomalia {
        sinais.push("anomalia_unicode");
    }
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "caminho": cam,
            "tipo": "planilha",
            "formato": formato,
            "etag": etag,
            "pagina": pagina_lida.pagina,
            "total_linhas": pagina_lida.total_linhas,
            "linhas": pagina_lida.linhas,
            "colunas_truncadas": pagina_lida.colunas_truncadas,
            "tem_proxima_pagina": pagina_lida.tem_proxima_pagina,
            "celulas_sempre_literais": pagina_lida.celulas_sempre_literais,
            "sinais_texto": sinais,
        })),
    )
        .into_response())
}

// ------------------------------------------------------------ mutações atômicas (PS-A7)

fn publicar_alteracao(srv: &Srv, area_id: &str, caminho: &str, acao: &str) {
    srv.avisar(
        "arquivo.alterado",
        json!({
            "area": area_id,
            "caminho": caminho,
            "acao": acao,
        }),
        Publico::Area {
            area: area_id.to_owned(),
            pessoa: None,
        },
    );
}

#[derive(Debug, Deserialize)]
struct CorpoSalvar {
    caminho: String,
    conteudo: String,
    #[serde(default)]
    etag_base: String,
    #[serde(default)]
    confirmacao_execucao: bool,
}

/// `PUT /api/v1/areas/{area}/arquivos/conteudo`
pub async fn conteudo_put(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match conteudo_put_interno(&srv, &area_id, &cabecalhos, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn conteudo_put_interno(
    srv: &Srv,
    area_id: &str,
    cabecalhos: &HeaderMap,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_arquivos(srv, ident, area_id, true, "").await?;
    let rota_idem = format!("/api/v1/areas/{}/arquivos/conteudo", ctx.area.id);
    let chave_idem = cabecalhos
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok());
    let corpo_hash = util::sha256_hex(corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) =
            idem_c5_verificar(srv, &ctx.ator.pessoa, "PUT", &rota_idem, k, &corpo_hash).await?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok((status, axum::Json(v)).into_response());
    }

    let ent: CorpoSalvar = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido para salvar arquivo."))?;
    let cam = validar_caminho_relativo(&ent.caminho, false)?;
    conferir_sensivel_escrita(&ctx, srv, &cam, ent.confirmacao_execucao)?;

    let bytes = ent.conteudo.as_bytes();
    if bytes.len() > MAX_TEXTO_BYTES {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Conteúdo ultrapassa o limite de 4 MiB.",
            false,
        ));
    }

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (pai_rel, nome) = dividir_pai_e_nome(&cam);
    let pai_fd = match abrir_pasta_confinada(&raiz_fd, pai_rel, &ctx, srv) {
        Ok(fd) => fd,
        Err(e) if e.status == 404 => {
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, &cam)
                    .await
                && vinc.estado_local
                    == nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem
            {
                return Err(ErroApi::novo(
                    409,
                    "nuvem.somente_nuvem",
                    "Arquivo está somente na nuvem. Traga para o disco local antes de editar.",
                    false,
                ));
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };

    // Confere arquivo existente (não segue symlink, precisa ser regular) e ETag forte.
    let (alvo_fd, st_atual) = match abrir_arquivo_regular(&pai_fd, nome, &ctx, srv) {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            if let Some(nucleo) = srv.nucleo()
                && let Ok(Some(vinc)) = nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&ctx.area.id, &cam)
                    .await
                && vinc.estado_local
                    == nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem
            {
                return Err(ErroApi::novo(
                    409,
                    "nuvem.somente_nuvem",
                    "Arquivo está somente na nuvem. Traga para o disco local antes de editar.",
                    false,
                ));
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let etag_atual = etag_forte(&st_atual);
    // L3: preserva o bit `+x` de arquivos existentes sem setuid/setgid nem permissão a outros.
    let modo_final = (st_atual.st_mode & 0o770) | 0o660;
    drop(alvo_fd);
    if ent.etag_base.trim() != etag_atual {
        let mut e = ErroApi::novo(
            409,
            "arquivo.conflito",
            "O arquivo foi alterado no disco.",
            false,
        );
        e.detalhes = Some(Box::new(json!({ "etag_atual": etag_atual })));
        return Err(e);
    }

    // Escrita atômica via dirfd + O_CREAT|O_EXCL + fchmod(modo_final) + fchown + sync_data + renameat.
    let rnd = util::aleatorio::<8>().map_err(|e| ErroApi::interno(&e))?;
    let tmp_nome = format!(".nucleo-tmp-{}", util::b64(&rnd));
    let tmp_fd = openat2_confinado(
        &pai_fd,
        &tmp_nome,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(modo_final),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;

    let gid = ler_gid_do_grupo(&ctx.area.grupo_so, &pai_fd);
    let escrever_res = (|| -> Result<Stat, Errno> {
        fchmod(&tmp_fd, Mode::from_raw_mode(modo_final))?;
        if let Some(g) = gid {
            let _ = fchown(&tmp_fd, None, Some(g));
        }
        let mut f = File::from(tmp_fd);
        f.write_all(bytes).map_err(|e| {
            e.raw_os_error()
                .map(Errno::from_raw_os_error)
                .unwrap_or(Errno::IO)
        })?;
        f.sync_data().map_err(|e| {
            e.raw_os_error()
                .map(Errno::from_raw_os_error)
                .unwrap_or(Errno::IO)
        })?;
        // Reconfere ETag logo antes do renameat para estreitar janela de corrida.
        let st_reconf = statat(&pai_fd, nome, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(st_reconf.st_mode) != FileType::RegularFile {
            return Err(Errno::LOOP);
        }
        if etag_forte(&st_reconf) != etag_atual {
            return Err(Errno::AGAIN);
        }
        renameat(&pai_fd, &tmp_nome, &pai_fd, nome)?;
        fstat(&f)
    })();

    let st_novo = match escrever_res {
        Ok(st) => st,
        Err(e) => {
            let _ = unlinkat(&pai_fd, &tmp_nome, AtFlags::empty());
            if e == Errno::AGAIN {
                let atual_agora = statat(&pai_fd, nome, AtFlags::SYMLINK_NOFOLLOW)
                    .map(|s| etag_forte(&s))
                    .unwrap_or(etag_atual);
                let mut err = ErroApi::novo(
                    409,
                    "arquivo.conflito",
                    "O arquivo foi alterado concorrentemente no disco.",
                    false,
                );
                err.detalhes = Some(Box::new(json!({ "etag_atual": atual_agora })));
                return Err(err);
            }
            return Err(mapear_errno_escrita(e, &ctx, srv, &cam));
        }
    };

    let novo_etag = etag_forte(&st_novo);
    let modificado_em = mtime_iso(&st_novo);
    let tamanho = u64::try_from(st_novo.st_size).unwrap_or(bytes.len() as u64);
    let payload = json!({
        "ok": true,
        "etag": novo_etag,
        "tamanho": tamanho,
        "modificado_em": modificado_em,
    });
    if let Some(k) = chave_idem {
        idem_c5_salvar(
            srv,
            &ctx.ator.pessoa,
            "PUT",
            &rota_idem,
            k,
            &corpo_hash,
            200,
            &payload.to_string(),
        )
        .await;
    }
    publicar_alteracao(srv, &ctx.area.id, &cam, "salvo");
    Ok((StatusCode::OK, axum::Json(payload)).into_response())
}

#[derive(Debug, Deserialize)]
struct CorpoCriar {
    caminho: String,
    tipo: String,
    #[serde(default)]
    conteudo: Option<String>,
    #[serde(default)]
    confirmacao_execucao: bool,
}

/// `POST /api/v1/areas/{area}/arquivos/criar`
pub async fn criar(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match criar_interno(&srv, &area_id, &cabecalhos, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn criar_interno(
    srv: &Srv,
    area_id: &str,
    cabecalhos: &HeaderMap,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_arquivos(srv, ident, area_id, true, "").await?;
    let rota_idem = format!("/api/v1/areas/{}/arquivos/criar", ctx.area.id);
    let chave_idem = cabecalhos
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok());
    let corpo_hash = util::sha256_hex(corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) =
            idem_c5_verificar(srv, &ctx.ator.pessoa, "POST", &rota_idem, k, &corpo_hash).await?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::CREATED);
        return Ok((status, axum::Json(v)).into_response());
    }

    let ent: CorpoCriar = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido para criar item."))?;
    let cam = validar_caminho_relativo(&ent.caminho, false)?;
    if !matches!(ent.tipo.as_str(), "arquivo" | "pasta") {
        return Err(ErroApi::invalido("tipo deve ser \"arquivo\" ou \"pasta\"."));
    }
    conferir_sensivel_escrita(&ctx, srv, &cam, ent.confirmacao_execucao)?;

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (pai_rel, nome) = dividir_pai_e_nome(&cam);
    let pai_fd = abrir_pasta_confinada(&raiz_fd, pai_rel, &ctx, srv)?;
    let gid = ler_gid_do_grupo(&ctx.area.grupo_so, &pai_fd);

    let (st_novo, tipo_str): (Stat, &'static str) = if ent.tipo == "pasta" {
        mkdirat(&pai_fd, nome, Mode::from_raw_mode(0o770))
            .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
        let dir_novo = openat2_confinado(
            &pai_fd,
            nome,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CONFINADO,
        )
        .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
        let _ = fchmod(&dir_novo, Mode::from_raw_mode(0o2770));
        if let Some(g) = gid {
            let _ = fchown(&dir_novo, None, Some(g));
        }
        let st = fstat(&dir_novo).map_err(|e| ErroApi::interno(&format!("fstat pasta: {e}")))?;
        (st, "pasta")
    } else {
        let texto = ent.conteudo.unwrap_or_default();
        if texto.len() > MAX_TEXTO_BYTES {
            return Err(ErroApi::novo(
                413,
                "pedido.grande_demais",
                "Conteúdo inicial ultrapassa o limite de 4 MiB.",
                false,
            ));
        }
        let fd = openat2_confinado(
            &pai_fd,
            nome,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o660),
            RESOLVE_CONFINADO,
        )
        .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
        let res = (|| -> Result<Stat, Errno> {
            fchmod(&fd, Mode::from_raw_mode(0o660))?;
            if let Some(g) = gid {
                let _ = fchown(&fd, None, Some(g));
            }
            let mut f = File::from(fd);
            if !texto.is_empty() {
                f.write_all(texto.as_bytes()).map_err(|e| {
                    e.raw_os_error()
                        .map(Errno::from_raw_os_error)
                        .unwrap_or(Errno::IO)
                })?;
            }
            f.sync_data().map_err(|e| {
                e.raw_os_error()
                    .map(Errno::from_raw_os_error)
                    .unwrap_or(Errno::IO)
            })?;
            fstat(&f)
        })();
        match res {
            Ok(st) => (st, "arquivo"),
            Err(e) => {
                let _ = unlinkat(&pai_fd, nome, AtFlags::empty());
                return Err(mapear_errno_escrita(e, &ctx, srv, &cam));
            }
        }
    };

    let etag = etag_forte(&st_novo);
    let item = json!({
        "nome": nome,
        "caminho": cam,
        "tipo": tipo_str,
        "tamanho": if tipo_str == "arquivo" { u64::try_from(st_novo.st_size).ok() } else { None },
        "modificado_em": mtime_iso(&st_novo),
        "mime": if tipo_str == "arquivo" { Some(mime_dica_extensao(nome)) } else { None },
        "trancado": false,
        "destino_interno": Value::Null,
        "anomalia_unicode": tem_anomalia_unicode(nome, false),
        "execucao_automatica": eh_execucao_automatica(&cam),
    });
    let payload = json!({
        "ok": true,
        "item": item,
        "etag": etag,
    });
    if let Some(k) = chave_idem {
        idem_c5_salvar(
            srv,
            &ctx.ator.pessoa,
            "POST",
            &rota_idem,
            k,
            &corpo_hash,
            201,
            &payload.to_string(),
        )
        .await;
    }
    publicar_alteracao(srv, &ctx.area.id, &cam, "criado");
    Ok((StatusCode::CREATED, axum::Json(payload)).into_response())
}

#[derive(Debug, Deserialize)]
struct CorpoRenomear {
    origem: String,
    destino: String,
    #[serde(default)]
    confirmacao_execucao: bool,
}

/// `POST /api/v1/areas/{area}/arquivos/renomear`
pub async fn renomear(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match renomear_interno(&srv, &area_id, &cabecalhos, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
fn conferir_ancestral_contextual_renomear(
    ctx: &CtxArea,
    srv: &Srv,
    cam: &str,
    confirmacao_execucao: bool,
) -> Result<(), ErroApi> {
    if eh_ancestral_regra_contextual(cam)
        && (!ctx.ator.admin() || !ctx.ator.humano() || !confirmacao_execucao)
    {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "ancestral_regra_contextual_sem_confirmacao",
        );
        return Err(ErroApi::novo(
            403,
            "arquivo.execucao_automatica",
            "Renomear pasta de regra contextual (.claude, .github, .config, .codex, .husky, .githooks) exige administrador humano e confirmação explícita (PS-A7).",
            false,
        ));
    }
    Ok(())
}

/// A2 (`PS-A6`/`PS-A7`): percorre iterativamente toda a subárvore de um diretório sendo renomeado
/// (sem empilhar `OwnedFd`, máximo 1 fd de pasta aberto por vez, mesmo teto de profundidade `64`
/// e teto de `50.000` nós), validando `classificar_sensivel`, `eh_execucao_automatica` e
/// `eh_ancestral_regra_contextual` tanto no caminho **antigo** quanto no **novo** (prefixo remapeado).
#[allow(clippy::result_large_err)]
fn conferir_subarvore_renomeavel(
    raiz_fd: &rustix::fd::OwnedFd,
    origem: &str,
    destino: &str,
    ctx: &CtxArea,
    srv: &Srv,
    confirmacao_execucao: bool,
) -> Result<(), ErroApi> {
    const MAX_PROFUNDIDADE: usize = 64;
    const MAX_NOS: usize = 50_000;
    let mut fila: Vec<(String, usize)> = vec![(origem.to_owned(), 0)];
    let mut visitados: usize = 0;
    let mut buf = Vec::<u8>::with_capacity(16 * 1024);

    while let Some((dir_rel, prof)) = fila.pop() {
        if prof > MAX_PROFUNDIDADE {
            return Err(ErroApi::invalido(
                "Profundidade máxima excedida ao renomear pasta.",
            ));
        }
        let dir_fd = openat2_confinado(
            raiz_fd,
            &dir_rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO,
        )
        .map_err(|e| mapear_errno_escrita(e, ctx, srv, &dir_rel))?;

        let mut subpastas: Vec<String> = Vec::new();
        {
            let mut iter = RawDir::new(&dir_fd, buf.spare_capacity_mut());
            while let Some(res) = iter.next() {
                let ent = res.map_err(|e| mapear_errno_escrita(e, ctx, srv, &dir_rel))?;
                let nome_cstr = ent.file_name();
                let raw = nome_cstr.to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                visitados += 1;
                if visitados > MAX_NOS {
                    auditar_recusa(
                        srv,
                        &ctx.ator.pessoa,
                        &ctx.area.id,
                        origem,
                        "renomear_subarvore_teto_nos",
                    );
                    return Err(ErroApi::novo(
                        403,
                        "arquivo.pasta_muito_grande",
                        "Pasta excede o limite de verificação de segurança para renomear.",
                        false,
                    ));
                }
                let nome = std::str::from_utf8(raw).map_err(|_| {
                    ErroApi::novo(
                        400,
                        "arquivo.caminho_invalido",
                        "Item interno com nome não UTF-8 não pode ser renomeado.",
                        false,
                    )
                })?;
                let rel_antigo = format!("{dir_rel}/{nome}");
                let sufixo = rel_antigo
                    .strip_prefix(origem)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or(nome);
                let rel_novo = format!("{destino}/{sufixo}");
                let _ = validar_caminho_relativo(&rel_novo, false)?;
                conferir_sensivel_escrita(ctx, srv, &rel_antigo, confirmacao_execucao)?;
                conferir_sensivel_escrita(ctx, srv, &rel_novo, confirmacao_execucao)?;
                conferir_ancestral_contextual_renomear(
                    ctx,
                    srv,
                    &rel_antigo,
                    confirmacao_execucao,
                )?;
                conferir_ancestral_contextual_renomear(ctx, srv, &rel_novo, confirmacao_execucao)?;
                let st = statat(&dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| mapear_errno_escrita(e, ctx, srv, &rel_antigo))?;
                if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                    subpastas.push(rel_antigo);
                }
            }
        }
        // Fecha `dir_fd` antes de abrir qualquer subpasta (sem empilhar `OwnedFd`).
        drop(dir_fd);
        for sub in subpastas {
            fila.push((sub, prof + 1));
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn renomear_interno(
    srv: &Srv,
    area_id: &str,
    cabecalhos: &HeaderMap,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_arquivos(srv, ident, area_id, true, "").await?;
    let rota_idem = format!("/api/v1/areas/{}/arquivos/renomear", ctx.area.id);
    let chave_idem = cabecalhos
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok());
    let corpo_hash = util::sha256_hex(corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) =
            idem_c5_verificar(srv, &ctx.ator.pessoa, "POST", &rota_idem, k, &corpo_hash).await?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok((status, axum::Json(v)).into_response());
    }

    let ent: CorpoRenomear = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido para renomear item."))?;
    let origem = validar_caminho_relativo(&ent.origem, false)?;
    let destino = validar_caminho_relativo(&ent.destino, false)?;
    if origem == destino {
        return Err(ErroApi::invalido("Origem e destino devem ser diferentes."));
    }
    conferir_sensivel_escrita(&ctx, srv, &origem, ent.confirmacao_execucao)?;
    conferir_sensivel_escrita(&ctx, srv, &destino, ent.confirmacao_execucao)?;
    conferir_ancestral_contextual_renomear(&ctx, srv, &origem, ent.confirmacao_execucao)?;
    conferir_ancestral_contextual_renomear(&ctx, srv, &destino, ent.confirmacao_execucao)?;

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (orig_pai, orig_nome) = dividir_pai_e_nome(&origem);
    let (dest_pai, dest_nome) = dividir_pai_e_nome(&destino);
    let orig_pai_fd = abrir_pasta_confinada(&raiz_fd, orig_pai, &ctx, srv)?;
    let dest_pai_fd = abrir_pasta_confinada(&raiz_fd, dest_pai, &ctx, srv)?;

    let st_orig = statat(&orig_pai_fd, orig_nome, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| mapear_errno_leitura(e, &ctx, srv, &origem))?;
    let ft_orig = FileType::from_raw_mode(st_orig.st_mode);
    if ft_orig == FileType::Symlink {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            &origem,
            "renomear_symlink_proibido",
        );
        return Err(ErroApi::novo(
            403,
            "arquivo.link_nao_seguido",
            "Não é permitido renomear link simbólico (PS-A3).",
            false,
        ));
    }
    if ft_orig == FileType::Directory {
        conferir_subarvore_renomeavel(
            &raiz_fd,
            &origem,
            &destino,
            &ctx,
            srv,
            ent.confirmacao_execucao,
        )?;
    }

    // RENAME_NOREPLACE evita sobrescrita silenciosa de destino existente (409).
    renameat_with(
        &orig_pai_fd,
        orig_nome,
        &dest_pai_fd,
        dest_nome,
        RenameFlags::NOREPLACE,
    )
    .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &destino))?;

    let st_dest = statat(&dest_pai_fd, dest_nome, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| ErroApi::interno(&format!("stat pós-renomear: {e}")))?;
    let tipo_str = if FileType::from_raw_mode(st_dest.st_mode) == FileType::Directory {
        "pasta"
    } else {
        "arquivo"
    };
    let item = json!({
        "nome": dest_nome,
        "caminho": destino,
        "tipo": tipo_str,
        "tamanho": if tipo_str == "arquivo" { u64::try_from(st_dest.st_size).ok() } else { None },
        "modificado_em": mtime_iso(&st_dest),
        "mime": if tipo_str == "arquivo" { Some(mime_dica_extensao(dest_nome)) } else { None },
        "trancado": false,
        "destino_interno": Value::Null,
        "anomalia_unicode": tem_anomalia_unicode(dest_nome, false),
        "execucao_automatica": eh_execucao_automatica(&destino),
    });
    let payload = json!({
        "ok": true,
        "item": item,
    });
    if let Some(k) = chave_idem {
        idem_c5_salvar(
            srv,
            &ctx.ator.pessoa,
            "POST",
            &rota_idem,
            k,
            &corpo_hash,
            200,
            &payload.to_string(),
        )
        .await;
    }
    publicar_alteracao(srv, &ctx.area.id, &destino, "renomeado");
    Ok((StatusCode::OK, axum::Json(payload)).into_response())
}

#[derive(Debug, Default, Deserialize)]
struct CorpoApagar {
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    recursivo: Option<bool>,
    #[serde(default)]
    confirmacao: Option<bool>,
    #[serde(default)]
    confirmacao_execucao: Option<bool>,
}

/// `DELETE /api/v1/areas/{area}/arquivos/item`
pub async fn apagar(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    cabecalhos: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match apagar_interno(&srv, &area_id, &cabecalhos, &uri, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
fn conferir_subarvore_apagavel(
    dir_fd: &rustix::fd::OwnedFd,
    rel_base: &str,
    ctx: &CtxArea,
    srv: &Srv,
    confirmacao_execucao: bool,
    profundidade: usize,
) -> Result<(), ErroApi> {
    if profundidade > 64 {
        return Err(ErroApi::invalido(
            "Profundidade máxima excedida ao apagar pasta.",
        ));
    }
    let mut buf = Vec::<u8>::with_capacity(16 * 1024);
    let mut iter = RawDir::new(dir_fd, buf.spare_capacity_mut());
    while let Some(res) = iter.next() {
        let ent = res.map_err(|e| mapear_errno_escrita(e, ctx, srv, rel_base))?;
        let nome_cstr = ent.file_name();
        let raw = nome_cstr.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let nome = std::str::from_utf8(raw).map_err(|_| {
            ErroApi::novo(
                400,
                "arquivo.caminho_invalido",
                "Item interno com nome não UTF-8 não pode ser apagado.",
                false,
            )
        })?;
        let rel = format!("{rel_base}/{nome}");
        conferir_sensivel_escrita(ctx, srv, &rel, confirmacao_execucao)?;
        let st = statat(dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| mapear_errno_escrita(e, ctx, srv, &rel))?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub_fd = openat2_confinado(
                dir_fd,
                nome_cstr,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            )
            .map_err(|e| mapear_errno_escrita(e, ctx, srv, &rel))?;
            conferir_subarvore_apagavel(
                &sub_fd,
                &rel,
                ctx,
                srv,
                confirmacao_execucao,
                profundidade + 1,
            )?;
        }
    }
    Ok(())
}

fn apagar_recursivo_fd(dir_fd: &rustix::fd::OwnedFd, profundidade: usize) -> Result<(), Errno> {
    if profundidade > 64 {
        return Err(Errno::LOOP);
    }
    let _ = seek(dir_fd, SeekFrom::Start(0))?;
    let mut nomes: Vec<(std::ffi::CString, bool)> = Vec::new();
    {
        let mut buf = Vec::<u8>::with_capacity(16 * 1024);
        let mut iter = RawDir::new(dir_fd, buf.spare_capacity_mut());
        while let Some(res) = iter.next() {
            let ent = res?;
            let nome_cstr = ent.file_name();
            let raw = nome_cstr.to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            let st = statat(dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW)?;
            let eh_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
            nomes.push((nome_cstr.to_owned(), eh_dir));
        }
    }
    for (nome, eh_dir) in nomes {
        if eh_dir {
            let sub_fd = openat2_confinado(
                dir_fd,
                &nome,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            )?;
            apagar_recursivo_fd(&sub_fd, profundidade + 1)?;
            drop(sub_fd);
            unlinkat(dir_fd, &nome, AtFlags::REMOVEDIR)?;
        } else {
            unlinkat(dir_fd, &nome, AtFlags::empty())?;
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn apagar_interno(
    srv: &Srv,
    area_id: &str,
    cabecalhos: &HeaderMap,
    uri: &Uri,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, true, "").await?;
    let rota_idem = format!("/api/v1/areas/{}/arquivos/item", ctx.area.id);
    let chave_idem = cabecalhos
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok());
    let mut hash_in = uri.query().unwrap_or("").as_bytes().to_vec();
    hash_in.push(0);
    hash_in.extend_from_slice(corpo);
    let corpo_hash = util::sha256_hex(&hash_in);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) =
            idem_c5_verificar(srv, &ctx.ator.pessoa, "DELETE", &rota_idem, k, &corpo_hash).await?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok((status, axum::Json(v)).into_response());
    }

    let body: CorpoApagar = if corpo.is_empty() {
        CorpoApagar::default()
    } else {
        serde_json::from_slice(corpo)
            .map_err(|_| ErroApi::invalido("Corpo JSON inválido para apagar item."))?
    };
    let cam_bruto = body
        .caminho
        .as_deref()
        .or_else(|| q.get("caminho").map(String::as_str))
        .unwrap_or("");
    let cam = validar_caminho_relativo(cam_bruto, false)?;
    let recursivo = body.recursivo.unwrap_or_else(|| {
        q.get("recursivo")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    });
    let confirmacao = body.confirmacao.unwrap_or(false);
    let confirmacao_execucao = body.confirmacao_execucao.unwrap_or(false);
    conferir_sensivel_escrita(&ctx, srv, &cam, confirmacao_execucao)?;

    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (pai_rel, nome) = dividir_pai_e_nome(&cam);
    let pai_fd = abrir_pasta_confinada(&raiz_fd, pai_rel, &ctx, srv)?;

    let st = statat(&pai_fd, nome, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| mapear_errno_leitura(e, &ctx, srv, &cam))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Directory {
        if !recursivo {
            unlinkat(&pai_fd, nome, AtFlags::REMOVEDIR)
                .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
        } else {
            if !confirmacao {
                return Err(ErroApi::invalido(
                    "Exclusão recursiva de pasta exige confirmacao: true no corpo.",
                ));
            }
            let dir_alvo = openat2_confinado(
                &pai_fd,
                nome,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            )
            .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
            conferir_subarvore_apagavel(&dir_alvo, &cam, &ctx, srv, confirmacao_execucao, 0)?;
            apagar_recursivo_fd(&dir_alvo, 0)
                .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
            drop(dir_alvo);
            unlinkat(&pai_fd, nome, AtFlags::REMOVEDIR)
                .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
        }
    } else {
        unlinkat(&pai_fd, nome, AtFlags::empty())
            .map_err(|e| mapear_errno_escrita(e, &ctx, srv, &cam))?;
    }

    let payload = json!({
        "ok": true,
        "caminho": cam,
    });
    if let Some(k) = chave_idem {
        idem_c5_salvar(
            srv,
            &ctx.ator.pessoa,
            "DELETE",
            &rota_idem,
            k,
            &corpo_hash,
            200,
            &payload.to_string(),
        )
        .await;
    }
    publicar_alteracao(srv, &ctx.area.id, &cam, "apagado");
    Ok((StatusCode::OK, axum::Json(payload)).into_response())
}

// ------------------------------------------------------------ GET /versoes (git somente leitura)

/// `GET /api/v1/areas/{area}/arquivos/versoes`
pub async fn versoes(
    State(srv): State<Arc<Srv>>,
    AxumPath(area_id): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    match versoes_interno(&srv, &area_id, &uri, &ident).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

fn sha_git_valido(s: &str) -> bool {
    (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn dir_tem_symlink_imediato(dir_fd: &rustix::fd::OwnedFd) -> Result<bool, Errno> {
    let _ = seek(dir_fd, SeekFrom::Start(0));
    let mut buf = Vec::<u8>::with_capacity(16 * 1024);
    let mut iter = RawDir::new(dir_fd, buf.spare_capacity_mut());
    while let Some(res) = iter.next() {
        let ent = res?;
        let nome = ent.file_name();
        let raw = nome.to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let st = statat(dir_fd, nome, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
            return Ok(true);
        }
    }
    Ok(false)
}

/// B1 (`PS-A3`/`PS-A12`): valida via `openat2` confinado na raiz que `.git` é um diretório real
/// (nunca gitfile nem symlink), sem `commondir`, sem `objects/info/alternates` (ou `http-alternates`)
/// e sem symlinks internos que possam apontar para outra área.
///
/// Retorna:
/// - `Ok(false)` quando a área simplesmente não tem `.git` (`disponivel: false`).
/// - `Ok(true)` quando `.git` é um diretório real validado dentro da área.
/// - `Err(403)` quando detecta gitfile, symlink, `commondir`, `alternates` ou escape.
#[allow(clippy::result_large_err)]
fn validar_repo_git_confinado(
    raiz_fd: &rustix::fd::OwnedFd,
    ctx: &CtxArea,
    srv: &Srv,
) -> Result<bool, ErroApi> {
    let recusa_git = |caminho: &str, motivo: &str, msg: &'static str| -> ErroApi {
        auditar_recusa(srv, &ctx.ator.pessoa, &ctx.area.id, caminho, motivo);
        ErroApi::novo(403, "arquivo.fora_da_area", msg, false)
    };

    let st_git = match statat(raiz_fd, ".git", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(mapear_errno_leitura(e, ctx, srv, ".git")),
    };
    if FileType::from_raw_mode(st_git.st_mode) != FileType::Directory {
        return Err(recusa_git(
            ".git",
            "git_nao_diretorio",
            "Repositório git da área deve ser diretório real (gitfile/symlink recusado).",
        ));
    }
    let git_fd = openat2_confinado(
        raiz_fd,
        ".git",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| match e {
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => recusa_git(
            ".git",
            "git_escape",
            "Repositório git recusado pela política de confinamento (PS-A3/PS-A12).",
        ),
        other => mapear_errno_leitura(other, ctx, srv, ".git"),
    })?;

    // Recusa `.git/commondir` (worktree / redirecionamento para fora da área).
    match statat(&git_fd, "commondir", AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => {}
        Ok(_) | Err(_) => {
            return Err(recusa_git(
                ".git/commondir",
                "git_commondir_proibido",
                "Repositório git com commondir recusado pela política de confinamento.",
            ));
        }
    }

    if dir_tem_symlink_imediato(&git_fd).unwrap_or(true) {
        return Err(recusa_git(
            ".git",
            "git_symlink_interno",
            "Repositório git com link simbólico interno recusado pela política de confinamento.",
        ));
    }

    // Valida `.git/objects` e recusa `.git/objects/info/alternates` / `http-alternates`.
    match openat2_confinado(
        &git_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    ) {
        Err(Errno::NOENT) => {}
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => {
            return Err(recusa_git(
                ".git/objects",
                "git_objects_escape",
                "Repositório git com .git/objects inválido ou symlink recusado.",
            ));
        }
        Err(e) => return Err(mapear_errno_leitura(e, ctx, srv, ".git/objects")),
        Ok(obj_fd) => {
            if dir_tem_symlink_imediato(&obj_fd).unwrap_or(true) {
                return Err(recusa_git(
                    ".git/objects",
                    "git_objects_symlink",
                    "Repositório git com link simbólico em .git/objects recusado.",
                ));
            }
            match openat2_confinado(
                &obj_fd,
                "info",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO,
            ) {
                Err(Errno::NOENT) => {}
                Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => {
                    return Err(recusa_git(
                        ".git/objects/info",
                        "git_objects_info_escape",
                        "Repositório git com .git/objects/info inválido recusado.",
                    ));
                }
                Err(e) => return Err(mapear_errno_leitura(e, ctx, srv, ".git/objects/info")),
                Ok(info_fd) => {
                    for arq in ["alternates", "http-alternates"] {
                        match statat(&info_fd, arq, AtFlags::SYMLINK_NOFOLLOW) {
                            Err(Errno::NOENT) => {}
                            Ok(_) | Err(_) => {
                                return Err(recusa_git(
                                    ".git/objects/info/alternates",
                                    "git_alternates_proibido",
                                    "Repositório git com alternates recusado pela política de confinamento.",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // Valida `.git/refs` contra symlink / escape.
    match openat2_confinado(
        &git_fd,
        "refs",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    ) {
        Err(Errno::NOENT) => {}
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => {
            return Err(recusa_git(
                ".git/refs",
                "git_refs_escape",
                "Repositório git com .git/refs inválido ou symlink recusado.",
            ));
        }
        Err(e) => return Err(mapear_errno_leitura(e, ctx, srv, ".git/refs")),
        Ok(refs_fd) => {
            if dir_tem_symlink_imediato(&refs_fd).unwrap_or(true) {
                return Err(recusa_git(
                    ".git/refs",
                    "git_refs_symlink",
                    "Repositório git com link simbólico em .git/refs recusado.",
                ));
            }
        }
    }

    Ok(true)
}

/// Extrai `PT_INTERP` de um binário ELF (64 ou 32 bits, little-endian) em Rust seguro.
fn extrair_interp_elf(bin: &Path) -> Option<PathBuf> {
    let mut f = File::open(bin).ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut lido = 0usize;
    while lido < buf.len() {
        match f.read(&mut buf[lido..]) {
            Ok(0) => break,
            Ok(n) => lido += n,
            Err(_) => break,
        }
    }
    let data = &buf[..lido];
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[5] != 1 {
        return None;
    }
    let classe = data[4];
    let (phoff, phentsize, phnum) = if classe == 2 {
        let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().ok()?)).ok()?;
        let phentsize = usize::from(u16::from_le_bytes(data[54..56].try_into().ok()?));
        let phnum = usize::from(u16::from_le_bytes(data[56..58].try_into().ok()?));
        (phoff, phentsize, phnum)
    } else if classe == 1 {
        let phoff = usize::try_from(u32::from_le_bytes(data[28..32].try_into().ok()?)).ok()?;
        let phentsize = usize::from(u16::from_le_bytes(data[42..44].try_into().ok()?));
        let phnum = usize::from(u16::from_le_bytes(data[44..46].try_into().ok()?));
        (phoff, phentsize, phnum)
    } else {
        return None;
    };
    if phentsize < 32 || phnum > 256 {
        return None;
    }
    for i in 0..phnum {
        let ini = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let fim = ini.checked_add(phentsize)?;
        let ph = data.get(ini..fim)?;
        let p_type = u32::from_le_bytes(ph[0..4].try_into().ok()?);
        if p_type != 3 {
            continue;
        }
        let (off, sz) = if classe == 2 && ph.len() >= 40 {
            let off = usize::try_from(u64::from_le_bytes(ph[8..16].try_into().ok()?)).ok()?;
            let sz = usize::try_from(u64::from_le_bytes(ph[32..40].try_into().ok()?)).ok()?;
            (off, sz)
        } else if classe == 1 && ph.len() >= 20 {
            let off = usize::try_from(u32::from_le_bytes(ph[4..8].try_into().ok()?)).ok()?;
            let sz = usize::try_from(u32::from_le_bytes(ph[16..20].try_into().ok()?)).ok()?;
            (off, sz)
        } else {
            return None;
        };
        if sz == 0 || sz > 512 {
            return None;
        }
        let raw = data.get(off..off.checked_add(sz)?)?;
        let fim_nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let s = std::str::from_utf8(&raw[..fim_nul]).ok()?;
        if s.starts_with('/') {
            return Some(PathBuf::from(s));
        }
    }
    None
}

fn localizar_binario_git() -> Result<PathBuf, String> {
    for cand in ["/usr/bin/git", "/bin/git", "/usr/local/bin/git"] {
        let p = Path::new(cand);
        if p.is_file() {
            return std::fs::canonicalize(p).map_err(|e| format!("canonicalize {cand}: {e}"));
        }
    }
    Err("binário /usr/bin/git não encontrado".to_owned())
}

fn validar_repo_git_no_worker(raiz_canon: &Path) -> Result<(), String> {
    let raiz_fd = openat(
        CWD,
        raiz_canon,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("abrir raiz git: {e}"))?;
    let st_git = statat(&raiz_fd, ".git", AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| format!("stat .git: {e}"))?;
    if FileType::from_raw_mode(st_git.st_mode) != FileType::Directory {
        return Err(".git não é diretório real".to_owned());
    }
    let git_fd = openat2_confinado(
        &raiz_fd,
        ".git",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| format!("openat2 .git: {e}"))?;
    if !matches!(
        statat(&git_fd, "commondir", AtFlags::SYMLINK_NOFOLLOW),
        Err(Errno::NOENT)
    ) {
        return Err(".git/commondir proibido".to_owned());
    }
    if dir_tem_symlink_imediato(&git_fd).unwrap_or(true) {
        return Err("symlink interno em .git proibido".to_owned());
    }
    if let Ok(obj_fd) = openat2_confinado(
        &git_fd,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    ) {
        if dir_tem_symlink_imediato(&obj_fd).unwrap_or(true) {
            return Err("symlink em .git/objects proibido".to_owned());
        }
        if let Ok(info_fd) = openat2_confinado(
            &obj_fd,
            "info",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO,
        ) {
            for arq in ["alternates", "http-alternates"] {
                if !matches!(
                    statat(&info_fd, arq, AtFlags::SYMLINK_NOFOLLOW),
                    Err(Errno::NOENT)
                ) {
                    return Err(format!(".git/objects/info/{arq} proibido"));
                }
            }
        }
    }
    Ok(())
}

/// Defesa em profundidade B1: aplica Landlock ABI v4 + rlimits antes de executar `/usr/bin/git`:
/// - Leitura somente na raiz da área (`raiz_canon`), bibliotecas compartilhadas do sistema e `/dev/null`;
/// - Execução somente no próprio `/usr/bin/git` e no carregador dinâmico ELF (`PT_INTERP`);
/// - Zero escrita em disco (`RLIMIT_FSIZE = 0`, nenhuma permissão de escrita Landlock);
/// - Zero rede TCP (`AccessNet::from_all(ABI::V4)`) e `RLIMIT_CPU = 10 s`, `RLIMIT_NOFILE = 64`.
fn aplicar_confinamento_git(
    raiz_canon: &Path,
    git_bin: &Path,
    interps: &[PathBuf],
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use landlock::{
            ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
            RulesetCreatedAttr, RulesetStatus, path_beneath_rules,
        };
        use rustix::process::{Resource, Rlimit, setpriority_process, setrlimit};

        let _ = setpriority_process(None, 10);

        let abi = ABI::V4;
        let acesso_fs_todos = AccessFs::from_all(abi);
        let acesso_net_todos = AccessNet::from_all(abi);
        let acesso_exec = AccessFs::ReadFile | AccessFs::Execute;
        let acesso_dir_ro = AccessFs::ReadFile | AccessFs::ReadDir;
        let acesso_arq_ro = AccessFs::ReadFile;

        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(acesso_fs_todos)
            .map_err(|e| format!("landlock git handle_access fs: {e}"))?
            .handle_access(acesso_net_todos)
            .map_err(|e| format!("landlock git handle_access net: {e}"))?
            .create()
            .map_err(|e| format!("landlock git create: {e}"))?;

        let mut exec_paths: Vec<PathBuf> = vec![git_bin.to_path_buf()];
        for ip in interps {
            if ip.is_file() && !exec_paths.contains(ip) {
                exec_paths.push(ip.clone());
            }
        }
        ruleset = ruleset
            .add_rules(path_beneath_rules(&exec_paths, acesso_exec))
            .map_err(|e| format!("landlock git add_rules exec: {e}"))?;

        let mut dirs_ro: Vec<PathBuf> = vec![raiz_canon.to_path_buf()];
        for d in [
            "/lib",
            "/lib64",
            "/usr/lib",
            "/usr/lib64",
            "/usr/share/git-core",
        ] {
            let p = Path::new(d);
            if p.is_dir()
                && let Ok(c) = std::fs::canonicalize(p)
                && !dirs_ro.contains(&c)
            {
                dirs_ro.push(c);
            }
        }
        ruleset = ruleset
            .add_rules(path_beneath_rules(&dirs_ro, acesso_dir_ro))
            .map_err(|e| format!("landlock git add_rules ro_dirs: {e}"))?;

        let mut arqs_ro: Vec<PathBuf> = Vec::new();
        for f in ["/etc/ld.so.cache", "/etc/ld.so.preload"] {
            let p = Path::new(f);
            if p.exists()
                && let Ok(c) = std::fs::canonicalize(p)
                && !arqs_ro.contains(&c)
            {
                arqs_ro.push(c);
            }
        }
        if !arqs_ro.is_empty() {
            ruleset = ruleset
                .add_rules(path_beneath_rules(&arqs_ro, acesso_arq_ro))
                .map_err(|e| format!("landlock git add_rules ro_files: {e}"))?;
        }
        // `git` abre `/dev/null` com `O_RDWR` em `sanitize_stdfds()`; libera só o dispositivo nulo.
        if Path::new("/dev/null").exists() {
            ruleset = ruleset
                .add_rules(path_beneath_rules(
                    &["/dev/null"],
                    AccessFs::ReadFile | AccessFs::WriteFile,
                ))
                .map_err(|e| format!("landlock git add_rules dev_null: {e}"))?;
        }

        let status = ruleset
            .restrict_self()
            .map_err(|e| format!("landlock git restrict_self: {e}"))?;
        if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
            return Err(format!(
                "landlock git não totalmente aplicado: {:?} (no_new_privs={})",
                status.ruleset, status.no_new_privs
            ));
        }

        setrlimit(
            Resource::Fsize,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .map_err(|e| format!("RLIMIT_FSIZE git: {e}"))?;
        setrlimit(
            Resource::Cpu,
            Rlimit {
                current: Some(RLIMIT_CPU_GIT),
                maximum: Some(RLIMIT_CPU_GIT),
            },
        )
        .map_err(|e| format!("RLIMIT_CPU git: {e}"))?;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(RLIMIT_NOFILE_GIT),
                maximum: Some(RLIMIT_NOFILE_GIT),
            },
        )
        .map_err(|e| format!("RLIMIT_NOFILE git: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (raiz_canon, git_bin, interps);
        Err("confinamento Landlock requer Linux".to_owned())
    }
}

/// Ponto de entrada do subcomando `servico git-leitor-worker <raiz> -- <subcmd> <args...>`.
///
/// Aplica Landlock ABI v4 somente-leitura (execução restrita a `/usr/bin/git`), `rlimits`
/// (`FSIZE=0`, `CPU=10`, `NOFILE=64`) e substitui o processo diretamente por `/usr/bin/git`
/// via `CommandExt::exec` (zero `unsafe`), com todas as chaves executáveis de `.git/config`
/// neutralizadas e sem `safe.directory`.
pub fn git_worker_main(args: &[String]) -> ExitCode {
    match executar_git_worker(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("git-leitor-worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn executar_git_worker(args: &[String]) -> Result<(), String> {
    let raiz_arg = args
        .first()
        .ok_or_else(|| "raiz da área ausente".to_owned())?;
    let sep = args
        .get(1)
        .map(String::as_str)
        .ok_or_else(|| "separador -- ausente".to_owned())?;
    if sep != "--" {
        return Err("uso: git-leitor-worker <raiz> -- <subcmd> [args...]".to_owned());
    }
    let git_args = &args[2..];
    let subcmd = git_args
        .first()
        .map(String::as_str)
        .ok_or_else(|| "subcomando git ausente".to_owned())?;
    if !matches!(subcmd, "rev-parse" | "log" | "show") {
        return Err(format!("subcomando git não permitido: {subcmd}"));
    }

    let raiz_canon =
        std::fs::canonicalize(raiz_arg).map_err(|e| format!("canonicalize raiz: {e}"))?;
    validar_repo_git_no_worker(&raiz_canon)?;
    let git_bin = localizar_binario_git()?;

    let mut interps: Vec<PathBuf> = Vec::new();
    if let Some(ip) = extrair_interp_elf(&git_bin)
        && let Ok(c) = std::fs::canonicalize(&ip)
    {
        interps.push(c);
    }
    for cand in [
        "/lib64/ld-linux-x86-64.so.2",
        "/usr/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/ld-musl-x86_64.so.1",
        "/lib/ld-musl-aarch64.so.1",
    ] {
        if let Ok(c) = std::fs::canonicalize(cand)
            && !interps.contains(&c)
        {
            interps.push(c);
        }
    }

    aplicar_confinamento_git(&raiz_canon, &git_bin, &interps)?;

    let git_dir = raiz_canon.join(".git");
    let mut cmd = std::process::Command::new(&git_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("TZ", "UTC")
        .env("LC_ALL", "C");
    if let Some(pai) = raiz_canon.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", pai);
    }
    // B1 + A1 + R2-M1: neutraliza todas as chaves executáveis de `.git/config` e o lazy fetch de
    // promisor/partialClone (`ext::`), fixa `--git-dir` e `--work-tree` explícitos sem
    // `safe.directory`, e força pathspecs literais sem replace objects.
    cmd.arg("--no-pager")
        .arg("--literal-pathspecs")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(&raiz_canon)
        .arg(format!("--git-dir={}", git_dir.display()))
        .arg(format!("--work-tree={}", raiz_canon.display()))
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("log.showSignature=false")
        .arg("-c")
        .arg("gpg.format=openpgp")
        .arg("-c")
        .arg("gpg.program=/bin/false")
        .arg("-c")
        .arg("gpg.ssh.program=/bin/false")
        .arg("-c")
        .arg("gpg.x509.program=/bin/false")
        .arg("-c")
        .arg("core.sshCommand=/bin/false")
        .arg("-c")
        .arg("core.editor=/bin/false")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("diff.textconv=")
        .arg("-c")
        .arg("core.attributesFile=/dev/null")
        .arg("-c")
        .arg("core.excludesFile=/dev/null")
        .arg("-c")
        .arg("core.alternateRefsCommand=/bin/false")
        .arg("-c")
        .arg("log.mailmap=false")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-c")
        .arg("protocol.allow=never")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("protocol.file.allow=never")
        .args(git_args);

    let err = cmd.exec();
    Err(format!("exec {}: {err}", git_bin.display()))
}

async fn rodar_git_seguro(
    raiz: &Path,
    args: &[&str],
    limite_saida: usize,
) -> Result<Option<Vec<u8>>, String> {
    let bin = arquivos_pdf::localizar_binario_worker()?;
    let mut cmd = Command::new(bin);
    cmd.arg("git-leitor-worker")
        .arg(raiz)
        .arg("--")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let Ok(mut filho) = cmd.spawn() else {
        return Ok(None);
    };
    let Some(mut out_pipe) = filho.stdout.take() else {
        return Ok(None);
    };
    let leitura = async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let mut truncado = false;
        loop {
            let n = out_pipe
                .read(&mut tmp)
                .await
                .map_err(|e| format!("ler git stdout: {e}"))?;
            if n == 0 {
                break;
            }
            let cabem = limite_saida.saturating_sub(buf.len());
            if cabem == 0 {
                truncado = true;
                break;
            }
            buf.extend_from_slice(&tmp[..n.min(cabem)]);
            if buf.len() >= limite_saida {
                truncado = true;
                break;
            }
        }
        if truncado {
            let _ = filho.kill().await;
            let _ = filho.wait().await;
            return Ok(Some(buf));
        }
        let status = filho
            .wait()
            .await
            .map_err(|e| format!("aguardar git: {e}"))?;
        if !status.success() {
            return Ok(None);
        }
        Ok(Some(buf))
    };
    match tokio::time::timeout(TIMEOUT_GIT, leitura).await {
        Ok(r) => r,
        Err(_) => Ok(None),
    }
}

fn caminho_git_eh_normal(raw: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(raw) else {
        return false;
    };
    !s.is_empty() && classificar_sensivel(s) == NivelSensivel::Normal
}

fn status_git_espera_dois_caminhos(status: &[u8]) -> bool {
    matches!(status.first(), Some(b'R' | b'C'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntradaLogGit {
    sha: String,
    sha_curto: String,
    autor: String,
    data: String,
    mensagem: String,
    toca_sensivel: bool,
}

/// Analisa saída NUL-delimitada de `git log --follow --name-status -z --format=%x1e%H%x1f%h%x1f%an%x1f%aI%x1f%s`.
/// Marca `toca_sensivel = true` se qualquer caminho antigo ou novo no commit não for UTF-8 ou
/// cair em `PS-A6` (`.git` / trancado).
fn analisar_log_follow_z(raw: &[u8]) -> Vec<EntradaLogGit> {
    let tokens: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut saida: Vec<EntradaLogGit> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].strip_prefix(b"\n").unwrap_or(tokens[i]);
        if tok.is_empty() {
            i += 1;
            continue;
        }
        let Some(cab_bytes) = tok.strip_prefix(&[0x1e]) else {
            // Token fora de formato esperado: aborta de forma conservadora.
            break;
        };
        let cab_str = String::from_utf8_lossy(cab_bytes);
        let partes: Vec<&str> = cab_str.split('\x1f').collect();
        let sha = partes.first().copied().unwrap_or("").to_owned();
        let sha_curto = partes.get(1).copied().unwrap_or("").to_owned();
        let autor = partes.get(2).copied().unwrap_or("").to_owned();
        let data = partes.get(3).copied().unwrap_or("").to_owned();
        let mensagem = partes.get(4).copied().unwrap_or("").to_owned();
        i += 1;

        let mut toca_sensivel = false;
        while i < tokens.len() {
            let st_tok = tokens[i].strip_prefix(b"\n").unwrap_or(tokens[i]);
            if st_tok.is_empty() {
                i += 1;
                continue;
            }
            if st_tok.starts_with(&[0x1e]) {
                break;
            }
            let espera = if status_git_espera_dois_caminhos(st_tok) {
                2
            } else {
                1
            };
            i += 1;
            for _ in 0..espera {
                if let Some(cam_bytes) = tokens.get(i) {
                    if !caminho_git_eh_normal(cam_bytes) {
                        toca_sensivel = true;
                    }
                    i += 1;
                } else {
                    toca_sensivel = true;
                }
            }
        }
        if !sha.is_empty() {
            saida.push(EntradaLogGit {
                sha,
                sha_curto,
                autor,
                data,
                mensagem,
                toca_sensivel,
            });
        }
    }
    saida
}

/// Analisa saída NUL-delimitada de `git show --name-status -z --format= <sha> -- <cam>`.
/// Devolve `Err(())` se houver qualquer caminho não-UTF-8, trancado, `.git` ou malformado.
fn validar_caminhos_name_status_z(raw: &[u8]) -> Result<usize, ()> {
    let tokens: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut total = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        let st_tok = tokens[i].strip_prefix(b"\n").unwrap_or(tokens[i]);
        if st_tok.is_empty() {
            i += 1;
            continue;
        }
        let espera = if status_git_espera_dois_caminhos(st_tok) {
            2
        } else {
            1
        };
        i += 1;
        for _ in 0..espera {
            let Some(cam_bytes) = tokens.get(i) else {
                return Err(());
            };
            if !caminho_git_eh_normal(cam_bytes) {
                return Err(());
            }
            total += 1;
            i += 1;
        }
    }
    Ok(total)
}

/// Resolve `sha_alvo` para um commit (recusa blob/tree/tag), confere contra `PS-A6` todos os
/// caminhos que o commit toca em `cam` (inclusive renomeação por `--follow`) e devolve
/// `(commit_sha, name_status_z, diff)`; o diff vem vazio se o commit não toca `cam` e é cortado em
/// `MAX_DIFF_GIT_BYTES`. Usado por `GET /versoes?sha=` e pelo diff da I-2i.
#[allow(clippy::result_large_err)]
async fn diff_commit_confinado(
    srv: &Srv,
    ctx: &CtxArea,
    cam: &str,
    sha_alvo: &str,
) -> Result<(String, Vec<u8>, Vec<u8>), ErroApi> {
    let alvo_commit_spec = format!("{sha_alvo}^{{commit}}");
    let Some(rev_bytes) = rodar_git_seguro(
        &ctx.raiz,
        &["rev-parse", "--verify", &alvo_commit_spec],
        128,
    )
    .await
    .map_err(|e| ErroApi::interno(&e))?
    else {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "versoes_sha_nao_commit",
        );
        return Err(ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Versão (commit) não encontrada.",
            false,
        ));
    };
    let commit_sha = String::from_utf8_lossy(&rev_bytes).trim().to_owned();
    if commit_sha.len() != 40 || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Versão (commit) não encontrada.",
            false,
        ));
    }

    // A1: valida todos os caminhos retornados pelo commit/diff contra `classificar_sensivel`.
    let ns_bytes = rodar_git_seguro(
        &ctx.raiz,
        &[
            "show",
            "--no-show-signature",
            "--no-ext-diff",
            "--no-textconv",
            "--no-use-mailmap",
            "--name-status",
            "-z",
            "--format=",
            &commit_sha,
            "--",
            cam,
        ],
        256 * 1024,
    )
    .await
    .map_err(|e| ErroApi::interno(&e))?
    .unwrap_or_default();
    if ns_bytes.len() >= 256 * 1024 {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "versoes_name_status_truncado",
        );
        return Err(ErroApi::novo(
            403,
            "arquivo.trancado",
            "Não foi possível verificar todos os caminhos da versão com segurança (PS-A6).",
            false,
        ));
    }
    let qtd_caminhos = validar_caminhos_name_status_z(&ns_bytes).map_err(|()| {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "versoes_diff_sensivel",
        );
        ErroApi::novo(
            403,
            "arquivo.trancado",
            "Versão referencia item protegido pela política de segurança (PS-A6).",
            false,
        )
    })?;

    // A1: também confere renomeação `--follow` nesse commit (ex.: `.secrets/x` -> `cam`).
    let follow_commit_bytes = rodar_git_seguro(
        &ctx.raiz,
        &[
            "log",
            "--follow",
            "--no-show-signature",
            "--no-ext-diff",
            "--no-textconv",
            "--no-use-mailmap",
            "--name-status",
            "-z",
            "-n",
            "1",
            "--format=%x1e%H",
            &commit_sha,
            "--",
            cam,
        ],
        64 * 1024,
    )
    .await
    .map_err(|e| ErroApi::interno(&e))?
    .unwrap_or_default();
    if analisar_log_follow_z(&follow_commit_bytes)
        .iter()
        .any(|e| e.sha == commit_sha && e.toca_sensivel)
    {
        auditar_recusa(
            srv,
            &ctx.ator.pessoa,
            &ctx.area.id,
            cam,
            "versoes_rename_sensivel",
        );
        return Err(ErroApi::novo(
            403,
            "arquivo.trancado",
            "Versão referencia renomeação de item protegido (PS-A6).",
            false,
        ));
    }

    let diff_bytes = if qtd_caminhos == 0 {
        Vec::new()
    } else {
        rodar_git_seguro(
            &ctx.raiz,
            &[
                "show",
                "--no-show-signature",
                "--no-ext-diff",
                "--no-textconv",
                "--no-use-mailmap",
                "--format=",
                &commit_sha,
                "--",
                cam,
            ],
            MAX_DIFF_GIT_BYTES,
        )
        .await
        .map_err(|e| ErroApi::interno(&e))?
        .unwrap_or_default()
    };
    Ok((commit_sha, ns_bytes, diff_bytes))
}

#[allow(clippy::result_large_err)]
async fn versoes_interno(
    srv: &Srv,
    area_id: &str,
    uri: &Uri,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let q = extrair_query_estrita(uri)?;
    let cam = validar_caminho_relativo(q.get("caminho").map(String::as_str).unwrap_or(""), false)?;
    let ctx = autorizar_arquivos(srv, ident, area_id, false, &cam).await?;
    if let Err(r) = conferir_taxa_operacao(
        srv,
        &ctx.ator.pessoa,
        "arquivos_versoes",
        TETO_REQ_MIN_VERSOES,
        "Limite de 60 consultas/min de versões excedido.",
    ) {
        return Ok(r);
    }
    let (_vaga_p, _vaga_g) = match pegar_vagas_operacao(
        &srv.versoes_arquivos,
        "versoes",
        &ctx.ator.pessoa,
        TETO_VERSOES_PESSOA,
        TETO_VERSOES_GLOBAL,
        "Limite de consultas simultâneas de versões por pessoa atingido.",
        "Limite global de consultas simultâneas de versões atingido.",
    ) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    conferir_sensivel_leitura(&ctx, srv, &cam)?;

    let limite: usize = match q.get("limite") {
        None => 20,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => return Err(ErroApi::invalido("limite deve ser de 1 a 100.")),
        },
    };
    let sha = match q.get("sha").map(|s| s.trim()) {
        None | Some("") => None,
        Some(s) if sha_git_valido(s) => Some(s.to_owned()),
        Some(_) => return Err(ErroApi::invalido("sha git inválido.")),
    };

    // Confere existência via openat2 (nunca expõe .git nem segue symlink).
    let raiz_fd = abrir_raiz_fd(&ctx.raiz)?;
    let (_fd, _st) = abrir_arquivo_regular(&raiz_fd, &cam, &ctx, srv)?;

    // B1: valida via openat2 que `.git` é diretório real confinado, sem commondir nem alternates.
    if !validar_repo_git_confinado(&raiz_fd, &ctx, srv)? {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "disponivel": false,
                "versoes": [],
            })),
        )
            .into_response());
    }

    // Confere se há repositório git válido dentro da raiz da área (nunca sobe acima da raiz).
    let eh_repo = rodar_git_seguro(&ctx.raiz, &["rev-parse", "--is-inside-work-tree"], 64)
        .await
        .ok()
        .flatten()
        .is_some_and(|b| String::from_utf8_lossy(&b).trim() == "true");
    if !eh_repo {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "disponivel": false,
                "versoes": [],
            })),
        )
            .into_response());
    }

    let lim_str = limite.to_string();
    let log_bytes = rodar_git_seguro(
        &ctx.raiz,
        &[
            "log",
            "--follow",
            "--no-show-signature",
            "--no-ext-diff",
            "--no-textconv",
            "--no-use-mailmap",
            "--name-status",
            "-z",
            "-n",
            &lim_str,
            "--format=%x1e%H%x1f%h%x1f%an%x1f%aI%x1f%s",
            "--",
            &cam,
        ],
        512 * 1024,
    )
    .await
    .map_err(|e| ErroApi::interno(&e))?
    .unwrap_or_default();

    let mut entradas_log = analisar_log_follow_z(&log_bytes);
    if log_bytes.len() >= 512 * 1024 {
        // N4: se o log atingiu o teto de 512 KiB, descarta a última entrada potencialmente cortada.
        entradas_log.pop();
    }
    let mut versoes_lista = Vec::new();
    for ent in entradas_log {
        // A1: se `--follow` cruzar renomeação/origem em caminho trancado/oculto (`PS-A6`), para aqui.
        if ent.toca_sensivel {
            auditar_recusa(
                srv,
                &ctx.ator.pessoa,
                &ctx.area.id,
                &cam,
                "versoes_follow_sensivel",
            );
            break;
        }
        versoes_lista.push(json!({
            "sha": ent.sha,
            "sha_curto": ent.sha_curto,
            "autor": ent.autor,
            "data": ent.data,
            "mensagem": ent.mensagem,
        }));
    }

    let mut payload = json!({
        "ok": true,
        "disponivel": true,
        "versoes": versoes_lista,
    });
    if let Some(sha_alvo) = sha {
        // A1: o commit, os caminhos (PS-A6) e o diff saem de `diff_commit_confinado`.
        let (_commit, _ns, diff_bytes) = diff_commit_confinado(srv, &ctx, &cam, &sha_alvo).await?;
        let diff_out = String::from_utf8_lossy(&diff_bytes).into_owned();
        payload["diff"] = json!(diff_out);
    }

    Ok((StatusCode::OK, axum::Json(payload)).into_response())
}

/// Abertura confinada por `openat2` + `fstat` (`S_ISREG`) + `pread` (mesmo caminho do kernel usado
/// pelas rotas HTTP, exposta para provas de corrida 10.000× de `PS-G1`).
pub fn ler_regular_confinado(raiz: &Path, rel: &str, limite: usize) -> Result<Vec<u8>, Errno> {
    let raiz_fd = openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let fd = openat2_confinado(
        &raiz_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )?;
    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Errno::NOENT);
    }
    pread_ate(&fd, limite).map_err(|e| {
        e.raw_os_error()
            .map(Errno::from_raw_os_error)
            .unwrap_or(Errno::IO)
    })
}

// ------------------------------------------------------------ utilitários de permissão Unix (usados em testes)

#[allow(dead_code)]
pub fn modo_arquivo(caminho: &Path) -> Option<u32> {
    std::fs::metadata(caminho)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

#[allow(dead_code)]
pub fn bytes_nome_os(p: &Path) -> &[u8] {
    p.as_os_str().as_bytes()
}

// ------------------------------------------------------------ testes unitários

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod testes {
    use super::*;

    /// O documento preparado, sem a marca de UTF-8 que abre toda prévia.
    fn preparado(html: &[u8]) -> Vec<u8> {
        let v = preparar_html_previa(html).unwrap();
        v.strip_prefix(BOM_UTF8).unwrap().to_vec()
    }

    #[test]
    fn previa_troca_cada_elemento_em_qualquer_caixa_e_separador() {
        for (de, para) in ELEMENTOS_INERTES_PREVIA {
            let mut mista = de.to_vec();
            mista[1..3].make_ascii_uppercase();
            for nome in [de.to_vec(), de.to_ascii_uppercase(), mista] {
                for abre in [&b"<"[..], b"</"] {
                    // Depois do nome: cada separador do HTML e o fim do arquivo.
                    for resto in ["\t", "\n", "\x0C", "\r", " a=1>b", "/>", ">b", ""] {
                        let entrada = [&b"x<<"[..], &abre[1..], &nome, resto.as_bytes()].concat();
                        let saida = [&b"x<<"[..], &abre[1..], para, resto.as_bytes()].concat();
                        assert_eq!(
                            String::from_utf8_lossy(&preparado(&entrada)),
                            String::from_utf8_lossy(&saida)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn previa_nao_mexe_em_mais_nada() {
        let pagina = "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
            <title>Relatório</title><style>a>b{color:red}</style></head><body>\
            <p>link iframe object</p><a href=\"#link\">ç €</a><img src=\"data:,\"></body></html>";
        assert_eq!(preparado(pagina.as_bytes()), pagina.as_bytes());
        let iguais = "|<|</|a<|a</|<linker>|<links >|<link-x>|<x-link>|<iframes>|<framework>|<objects/>\
            |<embedded>|<portais>|< link>|<li nk>|&lt;link>|<lin\u{212A}>|<orq-iframe>|<basefont>";
        for igual in iguais.split('|') {
            assert_eq!(preparado(igual.as_bytes()), igual.as_bytes(), "{igual}");
        }
        // Bytes que não são UTF-8 passam como estão, e a troca ao lado deles continua valendo.
        assert_eq!(preparado(b"\xE7\xFF<link>\xE7"), b"\xE7\xFF<basefont>\xE7");
        // Preparar de novo o que já saiu não muda nada.
        let uma = preparar_html_previa(b"<link><iframe></iframe><embed>").unwrap();
        assert_eq!(preparar_html_previa(&uma).unwrap(), uma);
    }

    #[test]
    fn previa_sai_sempre_em_utf8() {
        // Uma marca só, com ou sem ela no arquivo.
        for entrada in [&b"<p>a"[..], b"\xEF\xBB\xBF<p>a"] {
            assert_eq!(preparar_html_previa(entrada).unwrap(), b"\xEF\xBB\xBF<p>a");
        }
        for marca in [
            &b"\xFF\xFE"[..],    // UTF-16 LE
            b"\xFE\xFF",         // UTF-16 BE
            b"\xFF\xFE\x00\x00", // UTF-32 LE
            b"\x00\x00\xFE\xFF", // UTF-32 BE
        ] {
            let e = preparar_html_previa(&[marca, b"<p>a"].concat()).unwrap_err();
            assert_eq!((e.status, e.codigo.as_str()), (415, "arquivo.codificacao"));
        }
    }

    #[test]
    fn faixa_de_texto_corta_em_fim_de_linha_e_nunca_no_meio_de_caractere() {
        // Corte no último fim de linha dentro do que foi lido.
        let arq = "linha um\nlinha dois\nlinha três\n".as_bytes();
        let total = arq.len() as u64;
        let f = recortar_faixa_texto(&arq[..14], 0, total).unwrap();
        assert_eq!(f.conteudo, "linha um\n");
        assert_eq!(
            (f.inicio, f.fim, f.tem_mais, f.linha_cortada),
            (0, 9, true, false)
        );
        // A faixa seguinte parte do `fim` da anterior e vai até o fim do arquivo.
        let f2 = recortar_faixa_texto(&arq[9..], 9, total).unwrap();
        assert_eq!(f2.conteudo, "linha dois\nlinha três\n");
        assert_eq!((f2.fim, f2.tem_mais), (total, false));
        // Sem fim de linha: corta na fronteira de caractere (o "ê" tem 2 bytes, o "€" tem 3).
        let longa = "aê€b".as_bytes(); // a(1) ê(2) €(3) b(1) = 7 bytes
        for (lidos, esperado) in [
            (1, "a"),
            (2, "a"),
            (3, "aê"),
            (4, "aê"),
            (5, "aê"),
            (6, "aê€"),
        ] {
            let f = recortar_faixa_texto(&longa[..lidos], 0, 7).unwrap();
            assert_eq!(f.conteudo, esperado, "{lidos} bytes lidos");
            assert!(f.linha_cortada && f.tem_mais);
            assert_eq!(f.fim, esperado.len() as u64);
        }
        // Só um pedaço de caractere: nenhum caractere inteiro, não é texto legível nessa faixa.
        assert_eq!(
            recortar_faixa_texto(&longa[1..2], 1, 7),
            Err(RecusaFaixaTexto::Binario)
        );
        // `inicio` no meio de um caractere, byte nulo, UTF-8 inválido e início fora do arquivo.
        assert_eq!(
            recortar_faixa_texto(&longa[2..], 2, 7),
            Err(RecusaFaixaTexto::InicioNoMeioDeCaractere)
        );
        assert_eq!(
            recortar_faixa_texto(b"ab\0cd\n", 0, 6),
            Err(RecusaFaixaTexto::Binario)
        );
        assert_eq!(
            recortar_faixa_texto(b"\xff\xfe\n resto", 0, 100),
            Err(RecusaFaixaTexto::Binario)
        );
        assert_eq!(
            recortar_faixa_texto(b"", 8, 7),
            Err(RecusaFaixaTexto::ForaDoArquivo)
        );
        // `inicio` igual ao tamanho: faixa vazia, sem mais nada.
        let vazio = recortar_faixa_texto(b"", 7, 7).unwrap();
        assert_eq!((vazio.conteudo.as_str(), vazio.tem_mais), ("", false));
        // Arquivo vazio.
        let vazio = recortar_faixa_texto(b"", 0, 0).unwrap();
        assert_eq!((vazio.fim, vazio.tem_mais), (0, false));
    }

    #[test]
    fn parametros_de_faixa_de_texto() {
        assert_eq!(ler_parametros_faixa_texto(None, None), Ok(None));
        assert_eq!(
            ler_parametros_faixa_texto(Some("0"), None),
            Ok(Some((0, FAIXA_TEXTO_PADRAO)))
        );
        assert_eq!(
            ler_parametros_faixa_texto(None, Some("1024")),
            Ok(Some((0, 1024)))
        );
        assert_eq!(
            ler_parametros_faixa_texto(Some("10"), Some("1048576")),
            Ok(Some((10, FAIXA_TEXTO_MAX)))
        );
        for (i, l) in [
            (Some("-1"), None),
            (Some("1e3"), None),
            (Some(""), None),
            (None, Some("0")),
            (None, Some("1048577")),
            (None, Some("abc")),
            (Some("99999999999999999999"), None),
        ] {
            assert_eq!(ler_parametros_faixa_texto(i, l), Err(()), "{i:?} {l:?}");
        }
    }

    #[test]
    fn validacao_lexical_ps_a2() {
        assert_eq!(validar_caminho_relativo("", true).unwrap(), "");
        assert!(validar_caminho_relativo("", false).is_err());
        assert_eq!(
            validar_caminho_relativo("pasta/sub/arquivo.md", false).unwrap(),
            "pasta/sub/arquivo.md"
        );
        for ruim in [
            "../etc/passwd",
            "a/../b",
            ".",
            "./a",
            "/etc/passwd",
            "a/b/",
            "a//b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\u{007f}b",
            "a\u{0085}b",
        ] {
            assert!(validar_caminho_relativo(ruim, false).is_err(), "{ruim:?}");
        }
        let longo = "a".repeat(256);
        assert!(validar_caminho_relativo(&longo, false).is_err());
        let fundo = vec!["a"; 65].join("/");
        assert!(validar_caminho_relativo(&fundo, false).is_err());
    }

    #[test]
    fn politica_sensiveis_ps_a6_e_exec_auto_ps_a7() {
        assert_eq!(
            classificar_sensivel(".git/config"),
            NivelSensivel::OcultoGit
        );
        assert_eq!(
            classificar_sensivel("sub/.GIT/HEAD"),
            NivelSensivel::OcultoGit
        );

        for tr in [
            ".secrets/x",
            ".ssh/id_rsa",
            ".gnupg/secring.gpg",
            ".aws/credentials",
            ".azure/token",
            ".kube/config",
            ".docker/config.json",
            ".password-store/a",
            ".config/gcloud/application_default_credentials.json",
            ".env",
            ".ENV",
            ".env.local",
            ".env.production",
            "chaves.env",
            "sub/PROD.ENV",
            ".envrc",
            ".npmrc",
            ".yarnrc.yml",
            ".pypirc",
            ".netrc",
            "_netrc",
            ".git-credentials",
            ".pgpass",
            ".my.cnf",
            "cert.pem",
            "priv.key",
            "cert.p12",
            "cert.pfx",
            "store.jks",
            "app.keystore",
            "senhas.kdbx",
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "id_ed25519",
            "id_ed25519_prod",
            "credentials.json",
            "credentials-google.json",
            "gcp-credentials.json",
            "service-account-prod.json",
            "token.json",
            "token-oauth.json",
            "auth.json",
            "cookies.json",
            "cookies-site.json",
            "sessao.cookies",
            "storage-state.json",
            "storageState.json",
            ".claude/settings.local.json",
        ] {
            assert_eq!(classificar_sensivel(tr), NivelSensivel::Trancado, "{tr}");
        }

        // Exceções permitidas explícitas em PS-A6.
        for ok in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            "id_ed25519.pub",
            "id_rsa.pub",
            "README.md",
            ".claude/settings.json",
        ] {
            assert_eq!(classificar_sensivel(ok), NivelSensivel::Normal, "{ok}");
        }

        // Execução automática PS-A7.
        for exec in [
            ".claude/settings.json",
            ".claude/hooks/pre-tool.sh",
            ".mcp.json",
            ".codex/config.toml",
            ".husky/pre-commit",
            ".githooks/commit-msg",
            ".github/workflows/ci.yml",
            ".envrc",
        ] {
            assert!(eh_execucao_automatica(exec), "{exec}");
        }
        assert!(!eh_execucao_automatica("README.md"));
        assert!(!eh_execucao_automatica("src/main.rs"));
    }

    #[test]
    fn range_rfc9110_ps_a11() {
        assert_eq!(
            analisar_range("bytes=0-1", 100),
            FaixaResultado::Parcial { ini: 0, fim: 1 }
        );
        assert_eq!(
            analisar_range("bytes=-500", 1000),
            FaixaResultado::Parcial { ini: 500, fim: 999 }
        );
        assert_eq!(
            analisar_range("bytes=-500", 100),
            FaixaResultado::Parcial { ini: 0, fim: 99 }
        );
        assert_eq!(
            analisar_range("bytes=0-", 100),
            FaixaResultado::Parcial { ini: 0, fim: 99 }
        );
        assert_eq!(
            analisar_range("bytes=0-1, 2-3", 100),
            FaixaResultado::Insatisfazivel
        );
        assert_eq!(
            analisar_range("bytes=100-200", 100),
            FaixaResultado::Insatisfazivel
        );
        assert_eq!(analisar_range("bytes=lixo", 100), FaixaResultado::Ignorar);
        assert_eq!(analisar_range("bytes=10-5", 100), FaixaResultado::Ignorar);
        assert_eq!(analisar_range("items=0-1", 100), FaixaResultado::Ignorar);
    }

    #[test]
    fn magic_bytes_ps_a8() {
        assert_eq!(
            mime_conteudo_seguro("foto.png", b"\x89PNG\r\n\x1a\nxxxx"),
            "image/png"
        );
        // .png com HTML -> octet-stream (PS-G2)
        assert_eq!(
            mime_conteudo_seguro("falso.png", b"<html><script>alert(1)</script></html>"),
            "application/octet-stream"
        );
        assert_eq!(
            mime_conteudo_seguro("index.html", b"<!doctype html><html></html>"),
            "application/octet-stream"
        );
        assert_eq!(
            mime_conteudo_seguro(
                "icone.svg",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
            ),
            "image/svg+xml"
        );
        assert_eq!(
            mime_conteudo_seguro("falso.svg", b"<html><svg></svg></html>"),
            "application/octet-stream"
        );
        assert_eq!(
            mime_conteudo_seguro("clipe.mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00"),
            "video/mp4"
        );
    }

    #[test]
    fn ancoras_contextuais_a2_e_parsers_git_a1() {
        for anc in [
            ".claude",
            "sub/.claude",
            ".github",
            ".config",
            ".codex",
            ".husky",
            ".githooks",
            ".CLAUDE/foo",
        ] {
            assert!(eh_ancestral_regra_contextual(anc), "{anc}");
        }
        assert!(!eh_ancestral_regra_contextual("docs/guia.md"));
        assert!(!eh_ancestral_regra_contextual(""));

        let log_raw = b"\x1eaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x1faaaaaaa\x1fAna\x1f2026-12-02T00:00:00Z\x1fc3\x00\nM\x00publico.txt\x00\x1ebbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\x1fbbbbbbb\x1fAna\x1f2026-12-02T00:00:00Z\x1fc2\x00\nR100\x00.secrets/x\x00publico.txt\x00";
        let entradas = analisar_log_follow_z(log_raw);
        assert_eq!(entradas.len(), 2);
        assert!(!entradas[0].toca_sensivel);
        assert!(entradas[1].toca_sensivel);

        assert_eq!(validar_caminhos_name_status_z(b"A\x00*\x00"), Ok(1));
        assert_eq!(
            validar_caminhos_name_status_z(b"A\x00README.md\x00M\x00.secrets/x\x00"),
            Err(())
        );
        assert_eq!(
            validar_caminhos_name_status_z(b"R100\x00.secrets/x\x00publico.txt\x00"),
            Err(())
        );
        assert_eq!(
            validar_caminhos_name_status_z(b"A\x00\xff\xfe\x00"),
            Err(())
        );
    }
}
