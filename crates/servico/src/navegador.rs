//! Rotas HTTP/SSE do Navegador Interno da VPS sob `/api/v1/areas/{area}/navegador/*`
//! (Onda 3 · `PS-N1..N5`, `C-13`, `PS-C1`, `S-23`, `R12`/`D6`).
//!
//! - Toda comunicação com o navegador passa exclusivamente pelo cliente tipado UDS
//!   [`ClienteDaemonNavegador`] (`18` comandos fechados; zero exposição de CDP cru, `PS-N1`).
//! - Sessão humana obrigatória (`tipo_ator == pessoa`, `escopo_acesso == completo`), área ativa
//!   autorizada (`PS-C1`), cabeçalho explícito `X-Nucleo-Acao: 1` nas mutações, e isolamento
//!   estrito por titular (`S-23`: nem outro administrador acessa perfil/aba alheia).
//! - Guarda anti-SSRF `R12`/`D6` aplicada na entrada HTTP e reforçada no daemon/proxy.
//! - Screencast SSE adaptativo (`12 → 2 → 0 FPS`, `<= 512 KiB`), encerrado imediatamente em
//!   `POST /api/v1/sessao-web/sair` (`C-13`) ou remoção/arquivamento da área (`PS-C1`).
//! - Upload a partir da área e salvamento de captura usam `openat2` (`RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`) com política `PS-A6`/`PS-A7`,
//!   e arquivos temporários de upload (`0700`/`0600`) são removidos no fechamento da aba/perfil.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use nucleo_fundacao::confinado::openat2_confinado;
use nucleo_navegadores::c7::ErroC7;
use nucleo_navegadores::c7::politica_cdp::{
    ConfigPerfilNavegador, ContextoValidacaoR12, EventoEntradaCdp, FormatoScreencast,
    MAX_QUADRO_BYTES, MAX_UPLOAD_BYTES, ModoControle, MotorNavegador, ParametrosScreencast,
    PoliticaSsrfNavegador, PontoToque, SuperficieSessao, TipoEventoMouse, TipoEventoTecla,
    TipoEventoToque, TipoPerfil, auditoria_url_sem_vazamento, eh_metodo_cdp_cru,
    exigir_modo_assumido, validar_lote_entrada, validar_parametros_screencast,
    validar_tamanho_copiar, validar_tamanho_upload, validar_url_navegador_r12,
};
use nucleo_navegadores::cdp_pipe::{EventoAbaCdp, InfoAbaCdp};
use nucleo_navegadores::cliente_unico::EventoClienteUnico;
use nucleo_navegadores::daemon::ClienteDaemonNavegador;
use nucleo_redesenho::computadores::SiteNavegador;
#[cfg(unix)]
use rustix::fs::{
    CWD, FileType, Mode, OFlags, ResolveFlags, fchmod, fstat, openat, renameat, unlinkat,
};
#[cfg(unix)]
use rustix::io::Errno;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ErroApi;
use crate::areas::AreaRegistro;
use crate::arquivos::{
    NivelSensivel, classificar_sensivel, eh_execucao_automatica, validar_caminho_relativo,
};
use crate::autenticacao::Ator;
use crate::comandos;
use crate::nucleo::NucleoDominio;
use crate::nucleo::estado::perfil_daemon_do_site;
use crate::nucleo::recusa_para_erro;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Cabeçalho anti-CSRF explícito exigido em toda mutação do navegador interno.
pub const CABECALHO_ACAO: &str = "x-nucleo-acao";

/// Lista fechada de rotas do navegador interno (pronta para `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/areas/{area}/navegador/estado"),
    ("GET", "/api/v1/areas/{area}/navegador/abas"),
    ("POST", "/api/v1/areas/{area}/navegador/abas"),
    ("DELETE", "/api/v1/areas/{area}/navegador/abas/{aba_id}"),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/ativar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/navegar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/voltar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/avancar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/recarregar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/redimensionar",
    ),
    ("POST", "/api/v1/areas/{area}/navegador/abas/{aba_id}/modo"),
    ("GET", "/api/v1/areas/{area}/navegador/abas/{aba_id}/fluxo"),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/entrada",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/copiar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/captura",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/upload",
    ),
    ("POST", "/api/v1/areas/{area}/navegador/encerrar"),
];

#[cfg(unix)]
const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Monta o sub-roteador `/api/v1/areas/{area}/navegador/*`, pronto para `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    let rota_upload = Router::new()
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/upload",
            post(upload),
        )
        .layer(DefaultBodyLimit::disable());

    Router::new()
        .route("/api/v1/areas/{area}/navegador/estado", get(estado))
        .route(
            "/api/v1/areas/{area}/navegador/abas",
            get(listar_abas).post(abrir_aba),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}",
            delete(fechar_aba),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/ativar",
            post(ativar_aba),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/navegar",
            post(navegar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/voltar",
            post(voltar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/avancar",
            post(avancar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/recarregar",
            post(recarregar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/redimensionar",
            post(redimensionar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/modo",
            post(alterar_modo),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/fluxo",
            get(fluxo),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/entrada",
            post(enviar_entrada),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/copiar",
            post(copiar),
        )
        .route(
            "/api/v1/areas/{area}/navegador/abas/{aba_id}/captura",
            post(captura),
        )
        .route("/api/v1/areas/{area}/navegador/encerrar", post(encerrar))
        .merge(rota_upload)
}

// ------------------------------------------------------------ estado por instância `Srv`

#[derive(Debug, Clone)]
struct AbaRegistro {
    aba_id: String,
    daemon_perfil_id: String,
    dono_pessoa: String,
    area_id: String,
    modo_controle: ModoControle,
    aguardando_ajuda: bool,
}

#[derive(Debug, Clone)]
struct PerfilRegistro {
    perfil_logico: String,
    rotulo: String,
    tipo: TipoPerfil,
    dono_pessoa: String,
    area_id: String,
    ligado: bool,
    abas_qtd: usize,
}

#[derive(Default)]
struct EstadoNavegador {
    perfis: Mutex<HashMap<String, PerfilRegistro>>,
    abas: Mutex<HashMap<String, AbaRegistro>>,
    uploads_tmp_por_aba: Mutex<HashMap<String, Vec<PathBuf>>>,
}

impl EstadoNavegador {
    fn registrar_upload_tmp(&self, aba_id: &str, caminho: PathBuf) {
        let mut m = travar(&self.uploads_tmp_por_aba);
        m.entry(aba_id.to_owned()).or_default().push(caminho);
    }

    fn limpar_uploads_aba(&self, aba_id: &str) {
        let arquivos = travar(&self.uploads_tmp_por_aba).remove(aba_id);
        if let Some(lista) = arquivos {
            for p in lista {
                let _ = fs::remove_file(&p);
                if let Some(dir) = p.parent() {
                    let _ = fs::remove_dir(dir);
                }
            }
        }
    }

    fn limpar_uploads_perfil(&self, daemon_perfil_id: &str) {
        let abas_alvo: Vec<String> = travar(&self.abas)
            .values()
            .filter(|a| a.daemon_perfil_id == daemon_perfil_id)
            .map(|a| a.aba_id.clone())
            .collect();
        for aba_id in abas_alvo {
            self.limpar_uploads_aba(&aba_id);
        }
    }
}

impl Drop for EstadoNavegador {
    fn drop(&mut self) {
        let todos: Vec<PathBuf> = travar(&self.uploads_tmp_por_aba)
            .drain()
            .flat_map(|(_, v)| v)
            .collect();
        for p in todos {
            let _ = fs::remove_file(&p);
            if let Some(dir) = p.parent() {
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

fn estados_globais() -> &'static Mutex<HashMap<String, Arc<EstadoNavegador>>> {
    static ESTADOS: OnceLock<Mutex<HashMap<String, Arc<EstadoNavegador>>>> = OnceLock::new();
    ESTADOS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn estado_srv(srv: &Srv) -> Arc<EstadoNavegador> {
    let mut mapa = travar(estados_globais());
    mapa.entry(srv.servidor.clone())
        .or_insert_with(|| Arc::new(EstadoNavegador::default()))
        .clone()
}

// ------------------------------------------------------------ validação, erros e autorização

/// Exige `X-Nucleo-Acao: 1` nas mutações do navegador e terminal (defesa anti-CSRF em camada).
#[allow(clippy::result_large_err)]
pub(crate) fn validar_cabecalho_acao(cab: &HeaderMap) -> Result<(), ErroApi> {
    match cab.get(CABECALHO_ACAO).and_then(|v| v.to_str().ok()) {
        Some(v) if v.trim() == "1" => Ok(()),
        Some(_) => Err(ErroApi::novo(
            403,
            "acesso.cabecalho_acao_invalido",
            "Cabeçalho X-Nucleo-Acao deve ser \"1\".",
            false,
        )),
        None => Err(ErroApi::novo(
            403,
            "acesso.cabecalho_acao_obrigatorio",
            "Mutação exige cabeçalho X-Nucleo-Acao: 1.",
            false,
        )),
    }
}

fn erro_c7_para_api(e: ErroC7) -> ErroApi {
    let mut err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    if let Some(r) = e.regra {
        err.regra = Some(Box::new(Value::String(r)));
    }
    err
}

fn modo_para_str_ui(modo: ModoControle) -> &'static str {
    match modo {
        ModoControle::Observar => "observar",
        ModoControle::Assumido => "assumir",
    }
}

fn parsear_modo_ui(s: &str) -> Result<ModoControle, ErroApi> {
    match s.trim().to_ascii_lowercase().as_str() {
        "observar" => Ok(ModoControle::Observar),
        "assumir" | "assumido" => Ok(ModoControle::Assumido),
        _ => Err(ErroApi::novo(
            400,
            "navegador.modo_invalido",
            "Campo modo deve ser \"observar\" ou \"assumir\".",
            false,
        )),
    }
}

fn parsear_perfil_logico(
    perfil_raw: Option<&str>,
    tipo_raw: Option<&str>,
) -> Result<(String, String, TipoPerfil), ErroApi> {
    let p = perfil_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("padrao");
    if eh_metodo_cdp_cru(p) {
        return Err(ErroApi::novo(
            403,
            "navegador.cdp_cru_proibido",
            "Identificador CDP cru recusado (PS-N1).",
            false,
        ));
    }
    if p == "padrao" {
        let tipo = match tipo_raw.map(str::trim) {
            Some("efemero") => TipoPerfil::Efemero,
            Some("persistente_funcionario") => TipoPerfil::PersistenteFuncionario,
            Some("persistente_site") => TipoPerfil::PersistenteSite,
            Some("persistente_pessoa") | None | Some("") => TipoPerfil::PersistentePessoa,
            _ => {
                return Err(ErroApi::novo(
                    400,
                    "navegador.perfil_invalido",
                    "tipo_perfil inválido.",
                    false,
                ));
            }
        };
        return Ok(("padrao".to_owned(), "Padrão".to_owned(), tipo));
    }
    if p == "efemero" {
        return Ok((
            "efemero".to_owned(),
            "Efêmero".to_owned(),
            TipoPerfil::Efemero,
        ));
    }
    if let Some(slug) = p.strip_prefix("site:") {
        let valido = !slug.is_empty()
            && slug.len() <= 32
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valido {
            return Err(ErroApi::novo(
                400,
                "navegador.perfil_invalido",
                "Perfil de site inválido.",
                false,
            ));
        }
        return Ok((
            format!("site:{slug}"),
            format!("Site {slug}"),
            TipoPerfil::PersistenteSite,
        ));
    }
    Err(ErroApi::novo(
        400,
        "navegador.perfil_invalido",
        "Perfil de navegador desconhecido (use \"padrao\", \"efemero\" ou \"site:<slug>\").",
        false,
    ))
}

fn daemon_perfil_id_para(pessoa: &str, area_id: &str, perfil_logico: &str) -> String {
    let p_norm = pessoa.trim().to_ascii_lowercase();
    let chave = format!("{p_norm}\0{area_id}\0{perfil_logico}");
    let h = util::sha256_hex(chave.as_bytes());
    let sufixo: String = perfil_logico
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    format!("nav_{}_{}", &h[..16], sufixo)
}

fn validar_aba_id(aba_id: &str) -> Result<(), ErroApi> {
    if eh_metodo_cdp_cru(aba_id) {
        return Err(ErroApi::novo(
            403,
            "navegador.cdp_cru_proibido",
            "Identificador CDP cru proibido (PS-N1).",
            false,
        ));
    }
    if aba_id.is_empty()
        || aba_id.len() > 128
        || !aba_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    {
        return Err(ErroApi::novo(
            400,
            "navegador.aba_invalida",
            "Identificador de aba inválido.",
            false,
        ));
    }
    Ok(())
}

struct CtxNav {
    ator: Ator,
    pessoa_norm: String,
    area: AreaRegistro,
    papel_area: String,
    cliente: Option<Arc<ClienteDaemonNavegador>>,
    estado: Arc<EstadoNavegador>,
    nucleo: Arc<NucleoDominio>,
}

/// Perfil pedido pela tela, já com o id dele no daemon.
struct PerfilAlvo {
    logico: String,
    rotulo: String,
    tipo: TipoPerfil,
    daemon_id: String,
    /// Endereço inicial do navegador de site cadastrado (aba nova sem `url` abre nele).
    url_inicial: Option<String>,
}

/// Slug de `navegadores_site` que cabe no perfil lógico `site:<slug>` (`parsear_perfil_logico`).
fn slug_de_site_valido(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 32
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn rotulo_site(site: &SiteNavegador) -> String {
    let nome = site.nome.trim();
    if nome.is_empty() {
        format!("Site {}", site.slug)
    } else {
        format!("Site {nome}")
    }
}

impl CtxNav {
    /// E-mail da pessoa no formato de `navegadores_site`: o mesmo das rotas
    /// `/api/orq/computadores/*` e do `orq_computador` (`resolver_identidade_sync`, C-B1).
    fn email_pessoa(&self) -> Option<String> {
        self.nucleo
            .areas_srv
            .resolver_identidade_sync(&self.ator.pessoa)
            .ok()
            .map(|i| i.email)
            .filter(|e| !e.trim().is_empty())
    }

    /// Navegadores de site cadastrados pela própria pessoa (dono por e-mail, `S-23`).
    async fn sites_da_pessoa(&self) -> Vec<SiteNavegador> {
        let Some(email) = self.email_pessoa() else {
            return Vec::new();
        };
        match self.nucleo.computadores.listar_sites(&email).await {
            Ok(sites) => sites
                .into_iter()
                .filter(|s| slug_de_site_valido(&s.slug))
                .collect(),
            Err(r) => {
                util::registrar(&format!(
                    "navegador: listar navegadores de site falhou ({})",
                    r.status
                ));
                Vec::new()
            }
        }
    }

    /// Resolve o perfil do pedido. `site:<slug>` de um navegador de site cadastrado pela pessoa
    /// usa o perfil do daemon desse site ([`perfil_daemon_do_site`], o mesmo do
    /// `orq_computador`): o login que a pessoa faz nesta tela fica para o agente. Sem cadastro
    /// com esse slug, o perfil é o da área, como antes.
    async fn resolver_perfil(
        &self,
        perfil_raw: Option<&str>,
        tipo_raw: Option<&str>,
    ) -> Result<PerfilAlvo, ErroApi> {
        let (logico, rotulo, tipo) = parsear_perfil_logico(perfil_raw, tipo_raw)?;
        if let Some(slug) = logico.strip_prefix("site:")
            && let Some(email) = self.email_pessoa()
        {
            match self
                .nucleo
                .computadores
                .obter_site_por_slug(&email, slug)
                .await
            {
                Ok(site) => {
                    let url_inicial =
                        Some(site.url_inicial.trim().to_owned()).filter(|u| !u.is_empty());
                    return Ok(PerfilAlvo {
                        daemon_id: perfil_daemon_do_site(&email, site.id, &site.slug),
                        rotulo: rotulo_site(&site),
                        tipo: TipoPerfil::PersistenteSite,
                        url_inicial,
                        logico,
                    });
                }
                Err(r) if r.status == 404 => {}
                Err(r) => return Err(recusa_para_erro(r)),
            }
        }
        let daemon_id = daemon_perfil_id_para(&self.pessoa_norm, &self.area.id, &logico);
        Ok(PerfilAlvo {
            logico,
            rotulo,
            tipo,
            daemon_id,
            url_inicial: None,
        })
    }

    #[allow(clippy::result_large_err)]
    fn exigir_cliente(&self) -> Result<&Arc<ClienteDaemonNavegador>, ErroApi> {
        self.cliente.as_ref().ok_or_else(|| {
            ErroApi::novo(
                503,
                "navegador.indisponivel",
                "Daemon do navegador interno (socket UDS) não está configurado ou disponível.",
                true,
            )
        })
    }

    #[allow(clippy::result_large_err)]
    fn exigir_aba_minha(&self, aba_id: &str) -> Result<AbaRegistro, ErroApi> {
        validar_aba_id(aba_id)?;
        let abas = travar(&self.estado.abas);
        let Some(reg) = abas.get(aba_id) else {
            return Err(ErroApi::novo(
                404,
                "navegador.aba_nao_encontrada",
                "Aba de navegador não encontrada.",
                false,
            ));
        };
        if reg.dono_pessoa != self.pessoa_norm || reg.area_id != self.area.id {
            return Err(ErroApi::novo(
                403,
                "navegador.acesso_negado",
                "Aba pertence a outra pessoa ou área (S-23).",
                false,
            ));
        }
        Ok(reg.clone())
    }
}

async fn autorizar_navegador(
    srv: &Srv,
    ident: &Identidade,
    area_id: &str,
    cab: Option<&HeaderMap>,
) -> Result<CtxNav, ErroApi> {
    let ator = ident.ator()?;
    if let Some(h) = cab {
        validar_cabecalho_acao(h)?;
    }
    if !ator.humano() {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Navegador interno exige sessão humana.",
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
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Contas com escopo so_apps não acessam o navegador interno.",
                false,
            ));
        }
        None if srv.cfg.token_pessoa_teste_permitido() => {}
        None | Some(_) => {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Conta sem escopo autorizado para o navegador interno.",
                false,
            ));
        }
    }
    if !srv.cfg.navegador.ativo() {
        return Err(ErroApi::novo(
            503,
            "navegador.desabilitado",
            "Navegador interno desabilitado nesta instalação.",
            false,
        ));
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
    Ok(CtxNav {
        ator,
        pessoa_norm,
        area,
        papel_area,
        cliente: nucleo.cliente_daemon_navegador.clone(),
        estado: estado_srv(srv),
        nucleo: Arc::clone(nucleo),
    })
}

fn parsear_json_corpo<T: serde::de::DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    if corpo.is_empty() {
        return serde_json::from_slice(b"{}")
            .map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")));
    }
    serde_json::from_slice(corpo).map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")))
}

fn formatar_aba_ui(info: &InfoAbaCdp, reg: Option<&AbaRegistro>) -> Value {
    let modo = reg.map_or(info.modo_controle, |r| r.modo_controle);
    let aguardando_ajuda = reg.is_some_and(|r| r.aguardando_ajuda);
    json!({
        "aba_id": info.aba_id,
        "titulo": info.titulo,
        "url": info.url,
        "ativa": info.ativa,
        "carregando": info.carregando,
        "pode_voltar": info.pode_voltar,
        "pode_avancar": info.pode_avancar,
        "largura": info.largura,
        "altura": info.altura,
        "dpr": info.dpr,
        "modo_controle": modo_para_str_ui(modo),
        "aguardando_ajuda": aguardando_ajuda,
    })
}

fn auditar_navegador(srv: &Srv, pessoa: &str, area_id: &str, acao: &str, url: Option<&str>) {
    let destino = url
        .and_then(|u| auditoria_url_sem_vazamento(u).ok())
        .map(|a| {
            json!({
                "host": a.host,
                "dominio_registravel": a.dominio_registravel,
            })
        });
    srv.banco.auditar(json!({
        "tipo": format!("navegador.{acao}"),
        "pessoa": pessoa,
        "area": area_id,
        "destino": destino,
    }));
}

// ------------------------------------------------------------ cliente único (R1)

/// Intervalo da conferência do registro no daemon. É o teto da janela em que um daemon que
/// reiniciou fica sem dono antes de o servico registrar de novo.
pub const INTERVALO_VIGIA_CLIENTE_UNICO: Duration = Duration::from_secs(1);

/// Registro de auditoria de um evento do cliente único (nunca leva o segredo).
pub(crate) fn registro_auditoria_cliente_unico(ev: &EventoClienteUnico) -> serde_json::Value {
    let (tipo, instancia, anterior) = match ev {
        EventoClienteUnico::Registrado { instancia } => (
            "navegador.cliente_unico.registrado",
            Some(instancia.as_str()),
            None,
        ),
        EventoClienteUnico::DaemonReiniciado {
            anterior,
            instancia,
        } => (
            "navegador.cliente_unico.daemon_reiniciado",
            Some(instancia.as_str()),
            Some(anterior.as_str()),
        ),
        EventoClienteUnico::Tomado { instancia } => {
            ("navegador.cliente_unico.tomado", instancia.as_deref(), None)
        }
    };
    json!({
        "tipo": tipo,
        "pessoa": "sistema",
        "instancia_daemon": instancia,
        "instancia_anterior": anterior,
    })
}

fn auditar_eventos_cliente_unico(srv: &Srv, cli: &ClienteDaemonNavegador) {
    for ev in cli.drenar_eventos_registro() {
        if matches!(ev, EventoClienteUnico::Tomado { .. }) {
            crate::util::registrar(
                "navegador: ALERTA outro processo registrou-se no daemon antes do servico; navegador desligado até reiniciar o daemon e o servico",
            );
        } else if matches!(ev, EventoClienteUnico::DaemonReiniciado { .. }) {
            crate::util::registrar(
                "navegador: o daemon reiniciou; cliente único registrado de novo",
            );
        }
        srv.banco.auditar(registro_auditoria_cliente_unico(&ev));
    }
}

/// Uma conferência: aperto de mão (registrando de novo se o daemon reiniciou) e auditoria do
/// que mudou. Erro de transporte (daemon fora) só vai ao log uma vez por mudança de estado.
pub async fn conferir_cliente_unico(srv: &Arc<Srv>) -> Result<(), ErroC7> {
    let Some(cli) = srv
        .nucleo()
        .and_then(|n| n.cliente_daemon_navegador.clone())
        .filter(|c| c.cliente_unico())
    else {
        return Ok(());
    };
    let r = cli.conferir_registro().await;
    let s2 = Arc::clone(srv);
    let c2 = Arc::clone(&cli);
    let _ = tokio::task::spawn_blocking(move || auditar_eventos_cliente_unico(&s2, &c2)).await;
    r
}

/// Laço da conferência (T3): a cada [`INTERVALO_VIGIA_CLIENTE_UNICO`] até `parar`. Para sozinho
/// quando o cliente fica tomado (não há como recuperar sem reiniciar daemon e servico).
pub fn iniciar_vigia_cliente_unico(
    srv: Arc<Srv>,
    mut parar: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let cli = srv
        .nucleo()
        .and_then(|n| n.cliente_daemon_navegador.clone())
        .filter(|c| c.cliente_unico())?;
    Some(tokio::spawn(async move {
        let mut fora = false;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(INTERVALO_VIGIA_CLIENTE_UNICO) => {}
                _ = parar.changed() => break,
            }
            match conferir_cliente_unico(&srv).await {
                Ok(()) => fora = false,
                Err(e) if e.codigo == nucleo_navegadores::cliente_unico::ERRO_CLIENTE_TOMADO => {
                    break;
                }
                Err(e) => {
                    if !fora {
                        crate::util::registrar(&format!(
                            "navegador: daemon do cliente único sem resposta ({})",
                            e.codigo
                        ));
                    }
                    fora = true;
                }
            }
            if cli.tomado() {
                break;
            }
        }
    }))
}

fn decodificar_base64_flex(s: &str) -> Result<Vec<u8>, ErroApi> {
    let limpo = s.trim();
    if limpo.is_empty() {
        return Err(ErroApi::invalido("dados_b64 vazio."));
    }
    STANDARD
        .decode(limpo)
        .or_else(|_| STANDARD_NO_PAD.decode(limpo))
        .or_else(|_| URL_SAFE.decode(limpo))
        .or_else(|_| URL_SAFE_NO_PAD.decode(limpo))
        .map_err(|_| ErroApi::invalido("dados_b64 inválido."))
}

// ------------------------------------------------------------ tradução de entrada interativa

fn botao_mouse_para_cdp(b: Option<&str>) -> Option<String> {
    let norm = b?.trim().to_ascii_lowercase();
    match norm.as_str() {
        "esquerdo" | "left" => Some("left".to_owned()),
        "direito" | "right" => Some("right".to_owned()),
        "meio" | "middle" => Some("middle".to_owned()),
        "nenhum" | "none" => Some("none".to_owned()),
        _ => None,
    }
}

fn modificadores_de_obj(obj: &serde_json::Map<String, Value>) -> u8 {
    if let Some(m) = obj
        .get("modificadores")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
    {
        return m;
    }
    let mut mask = 0u8;
    if obj.get("alt").and_then(Value::as_bool).unwrap_or(false) {
        mask |= 1;
    }
    if obj.get("ctrl").and_then(Value::as_bool).unwrap_or(false) {
        mask |= 2;
    }
    if obj.get("meta").and_then(Value::as_bool).unwrap_or(false) {
        mask |= 4;
    }
    if obj.get("shift").and_then(Value::as_bool).unwrap_or(false) {
        mask |= 8;
    }
    mask
}

#[allow(clippy::result_large_err)]
fn traduzir_evento_entrada(val: &Value) -> Result<EventoEntradaCdp, ErroApi> {
    let Some(obj) = val.as_object() else {
        return Err(ErroApi::novo(
            400,
            "navegador.entrada_invalida",
            "Cada evento de entrada deve ser um objeto JSON.",
            false,
        ));
    };
    // Recusa qualquer tentativa de embutir método CDP cru no payload.
    if let Some(m) = obj
        .get("method")
        .or_else(|| obj.get("comando"))
        .and_then(Value::as_str)
        && eh_metodo_cdp_cru(m)
    {
        return Err(ErroApi::novo(
            403,
            "navegador.cdp_cru_proibido",
            "Evento com método CDP cru proibido (PS-N1).",
            false,
        ));
    }
    if obj.contains_key("categoria") {
        return serde_json::from_value::<EventoEntradaCdp>(val.clone()).map_err(|e| {
            ErroApi::novo(
                400,
                "navegador.entrada_invalida",
                &format!("Evento de entrada inválido: {e}"),
                false,
            )
        });
    }
    let tipo = obj
        .get("tipo")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let modificadores = modificadores_de_obj(obj);
    match tipo {
        "mouse" => {
            let acao = obj.get("acao").and_then(Value::as_str).unwrap_or("");
            let tipo_m = match acao {
                "mover" | "move" => TipoEventoMouse::Move,
                "pressionar" | "down" => TipoEventoMouse::Down,
                "soltar" | "up" => TipoEventoMouse::Up,
                _ => {
                    return Err(ErroApi::novo(
                        400,
                        "navegador.entrada_invalida",
                        "Ação de mouse inválida.",
                        false,
                    ));
                }
            };
            let x = obj.get("x").and_then(Value::as_f64).unwrap_or(f64::NAN);
            let y = obj.get("y").and_then(Value::as_f64).unwrap_or(f64::NAN);
            let botao = botao_mouse_para_cdp(obj.get("botao").and_then(Value::as_str));
            let cliques = obj
                .get("cliques")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok());
            Ok(EventoEntradaCdp::Mouse {
                tipo: tipo_m,
                x,
                y,
                botao,
                cliques,
                modificadores,
            })
        }
        "roda" => {
            let x = obj.get("x").and_then(Value::as_f64).unwrap_or(f64::NAN);
            let y = obj.get("y").and_then(Value::as_f64).unwrap_or(f64::NAN);
            let dx = obj
                .get("delta_x")
                .or_else(|| obj.get("dx"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let dy = obj
                .get("delta_y")
                .or_else(|| obj.get("dy"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            Ok(EventoEntradaCdp::Roda {
                x,
                y,
                dx,
                dy,
                modificadores,
            })
        }
        "tecla" => {
            let acao = obj.get("acao").and_then(Value::as_str).unwrap_or("");
            let tipo_t = match acao {
                "pressionar" | "down" => TipoEventoTecla::Down,
                "soltar" | "up" => TipoEventoTecla::Up,
                "caractere" | "char" => TipoEventoTecla::Char,
                _ => {
                    return Err(ErroApi::novo(
                        400,
                        "navegador.entrada_invalida",
                        "Ação de tecla inválida.",
                        false,
                    ));
                }
            };
            let key = obj
                .get("tecla")
                .or_else(|| obj.get("key"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let code = obj
                .get("codigo")
                .or_else(|| obj.get("code"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let text = obj
                .get("texto")
                .or_else(|| obj.get("text"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    if matches!(tipo_t, TipoEventoTecla::Down | TipoEventoTecla::Char)
                        && (modificadores & (1 | 2 | 4)) == 0
                        && key.chars().count() == 1
                    {
                        Some(key.clone())
                    } else {
                        None
                    }
                });
            Ok(EventoEntradaCdp::Tecla {
                tipo: tipo_t,
                key,
                code,
                text,
                modificadores,
            })
        }
        "toque" => {
            let acao = obj.get("acao").and_then(Value::as_str).unwrap_or("");
            let tipo_q = match acao {
                "inicio" | "start" => TipoEventoToque::Start,
                "mover" | "move" => TipoEventoToque::Move,
                "fim" | "end" => TipoEventoToque::End,
                "cancelar" | "cancel" => TipoEventoToque::Cancel,
                _ => {
                    return Err(ErroApi::novo(
                        400,
                        "navegador.entrada_invalida",
                        "Ação de toque inválida.",
                        false,
                    ));
                }
            };
            let pontos = if let Some(arr) = obj.get("pontos").and_then(Value::as_array) {
                serde_json::from_value::<Vec<PontoToque>>(Value::Array(arr.clone())).map_err(
                    |_| {
                        ErroApi::novo(
                            400,
                            "navegador.entrada_invalida",
                            "Lista de pontos de toque inválida.",
                            false,
                        )
                    },
                )?
            } else if let (Some(x), Some(y)) = (
                obj.get("x").and_then(Value::as_f64),
                obj.get("y").and_then(Value::as_f64),
            ) {
                if matches!(tipo_q, TipoEventoToque::End | TipoEventoToque::Cancel) {
                    Vec::new()
                } else {
                    vec![PontoToque {
                        id: 0,
                        x,
                        y,
                        raio_x: None,
                        raio_y: None,
                        forca: None,
                    }]
                }
            } else {
                Vec::new()
            };
            Ok(EventoEntradaCdp::Toque {
                tipo: tipo_q,
                pontos,
                modificadores,
            })
        }
        "colar" => {
            let texto = obj
                .get("texto")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErroApi::novo(
                        400,
                        "navegador.entrada_invalida",
                        "Evento colar exige campo texto.",
                        false,
                    )
                })?
                .to_owned();
            Ok(EventoEntradaCdp::Colar { texto })
        }
        _ => Err(ErroApi::novo(
            400,
            "navegador.entrada_invalida",
            "Tipo de evento de entrada desconhecido.",
            false,
        )),
    }
}

// ------------------------------------------------------------ helpers FS confinados (openat2)

fn pasta_uploads_base(srv: &Srv) -> PathBuf {
    srv.cfg
        .navegador
        .pasta_uploads_tmp
        .clone()
        .unwrap_or_else(|| srv.cfg.pasta_dados.join("nav-uploads"))
}

/// Pasta de upload: `0700` só do servico, ou `0750` com o grupo `grupo` (U1: o navegador do
/// contêiner irmão lê pelo grupo, ninguém mais). Modo e grupo são reafirmados a cada chamada
/// (o umask do processo não decide nada).
fn garantir_dir_upload(dir: &Path, grupo: Option<u32>) -> Result<(), ErroApi> {
    if let Ok(m) = fs::symlink_metadata(dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(ErroApi::interno("pasta temporária de upload inválida"));
        }
    } else {
        #[cfg(unix)]
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| ErroApi::interno(&format!("criar pasta upload tmp: {e}")))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)
                .map_err(|e| ErroApi::interno(&format!("criar pasta upload tmp: {e}")))?;
        }
    }
    #[cfg(unix)]
    {
        let modo = match grupo {
            Some(gid) => {
                // lchown: não segue link (o tipo foi conferido acima e a pasta é do servico).
                std::os::unix::fs::lchown(dir, None, Some(gid))
                    .map_err(|e| ErroApi::interno(&format!("grupo da pasta upload: {e}")))?;
                0o750
            }
            None => 0o700,
        };
        fs::set_permissions(dir, fs::Permissions::from_mode(modo))
            .map_err(|e| ErroApi::interno(&format!("permissão da pasta upload: {e}")))?;
    }
    #[cfg(not(unix))]
    let _ = grupo;
    Ok(())
}

fn sanitizar_nome_upload(nome: &str) -> String {
    let base = nome.rsplit(['/', '\\']).next().unwrap_or("arquivo");
    let limpo: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '/' | '\\' | '\0')
                && (c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
        .take(120)
        .collect();
    if limpo.is_empty() || limpo == "." || limpo == ".." || limpo.starts_with('.') {
        "upload.bin".to_owned()
    } else {
        limpo
    }
}

fn gravar_staging_upload(
    srv: &Srv,
    aba_id: &str,
    nome: &str,
    bytes: &[u8],
) -> Result<PathBuf, ErroApi> {
    gravar_staging_em(
        &pasta_uploads_base(srv),
        aba_id,
        nome,
        bytes,
        srv.cfg.navegador.uploads_grupo,
    )
}

/// Grava o upload em `<base>/<sha256(aba)>/<nonce>-<nome>`: `0600`, ou `0640` com o grupo
/// `grupo` (U1). Grupo e modo vão pelo descritor (fchown/fchmod) logo depois do `create_new`
/// com `O_NOFOLLOW`, antes de escrever o conteúdo.
fn gravar_staging_em(
    base: &Path,
    aba_id: &str,
    nome: &str,
    bytes: &[u8],
    grupo: Option<u32>,
) -> Result<PathBuf, ErroApi> {
    gravar_staging_com(base, aba_id, nome, grupo, |arq| {
        arq.write_all(bytes)?;
        arq.sync_data()
    })
}

/// Corpo de [`gravar_staging_em`] com a escrita do conteúdo injetável (o teste simula disco
/// cheio). Se a escrita falha, o arquivo recém-criado é apagado: ele ainda não foi registrado
/// em `uploads_tmp_por_aba`, e nenhuma limpeza (`limpar_uploads_aba`, `Drop`) o acharia depois.
fn gravar_staging_com(
    base: &Path,
    aba_id: &str,
    nome: &str,
    grupo: Option<u32>,
    escrever: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<PathBuf, ErroApi> {
    garantir_dir_upload(base, grupo)?;
    let dir_aba = base.join(util::sha256_hex(aba_id.as_bytes()));
    garantir_dir_upload(&dir_aba, grupo)?;
    let nonce = util::aleatorio::<8>()
        .map(|b| util::b64(&b))
        .map_err(|e| ErroApi::interno(&e))?;
    let nome_seg = sanitizar_nome_upload(nome);
    let destino = dir_aba.join(format!("{nonce}-{nome_seg}"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut arq = opts
        .open(&destino)
        .map_err(|e| ErroApi::interno(&format!("gravar staging upload: {e}")))?;
    #[cfg(unix)]
    if let Some(gid) = grupo {
        let ajuste = std::os::unix::fs::fchown(&arq, None, Some(gid))
            .and_then(|()| arq.set_permissions(fs::Permissions::from_mode(0o640)));
        if let Err(e) = ajuste {
            drop(arq);
            let _ = fs::remove_file(&destino);
            return Err(ErroApi::interno(&format!("grupo do staging upload: {e}")));
        }
    }
    if let Err(e) = escrever(&mut arq) {
        drop(arq);
        let _ = fs::remove_file(&destino);
        return Err(ErroApi::interno(&format!("escrever staging upload: {e}")));
    }
    Ok(destino)
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn mapear_errno_area(e: Errno) -> ErroApi {
    match e {
        Errno::LOOP => ErroApi::novo(
            403,
            "arquivo.link_nao_seguido",
            "Links simbólicos não são seguidos (PS-A3).",
            false,
        ),
        Errno::XDEV => ErroApi::novo(
            403,
            "arquivo.fora_da_area",
            "Caminho fora dos limites da área (PS-A3).",
            false,
        ),
        Errno::NOENT | Errno::NOTDIR | Errno::ISDIR => ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Arquivo não encontrado na área.",
            false,
        ),
        Errno::ROFS | Errno::ACCESS | Errno::PERM => ErroApi::novo(
            403,
            "area.somente_leitura",
            "Sem permissão no sistema de arquivos da área.",
            false,
        ),
        _ => ErroApi::interno(&format!("operação openat2 na área: {e}")),
    }
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn ler_arquivo_area_confinado(raiz: &Path, rel: &str, limite: usize) -> Result<Vec<u8>, ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(mapear_errno_area)?;
    let fd = openat2_confinado(
        &raiz_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(mapear_errno_area)?;
    let st = fstat(&fd).map_err(|e| ErroApi::interno(&format!("fstat upload área: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Arquivo regular não encontrado.",
            false,
        ));
    }
    let tam = usize::try_from(st.st_size).unwrap_or(usize::MAX);
    if tam > limite {
        return Err(ErroApi::novo(
            413,
            "navegador.payload_excedido",
            "Arquivo selecionado excede o limite de 50 MiB.",
            false,
        ));
    }
    let mut arq = File::from(fd);
    let mut buf = Vec::with_capacity(tam.min(1024 * 1024));
    let mut pedaco = [0u8; 64 * 1024];
    loop {
        let n = arq
            .read(&mut pedaco)
            .map_err(|e| ErroApi::interno(&format!("ler arquivo área: {e}")))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > limite {
            return Err(ErroApi::novo(
                413,
                "navegador.payload_excedido",
                "Arquivo selecionado excede o limite de 50 MiB.",
                false,
            ));
        }
        buf.extend_from_slice(&pedaco[..n]);
    }
    Ok(buf)
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn salvar_captura_na_area(raiz: &Path, rel: &str, dados: &[u8]) -> Result<(), ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(mapear_errno_area)?;
    let (pai_rel, nome_final) = match rel.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rel),
    };
    let dir_alvo = if pai_rel.is_empty() { "." } else { pai_rel };
    let dir_fd = openat2_confinado(
        &raiz_fd,
        dir_alvo,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(mapear_errno_area)?;
    let nonce = util::aleatorio::<6>()
        .map(|b| util::b64(&b))
        .map_err(|e| ErroApi::interno(&e))?;
    let tmp_nome = format!(".captura-tmp-{nonce}");
    let tmp_fd = openat2_confinado(
        &dir_fd,
        &tmp_nome,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::from_raw_mode(0o660),
        RESOLVE_CONFINADO,
    )
    .map_err(mapear_errno_area)?;
    let _ = fchmod(&tmp_fd, Mode::from_raw_mode(0o660));
    let mut arq = File::from(tmp_fd);
    if let Err(e) = arq.write_all(dados).and_then(|()| arq.sync_data()) {
        drop(arq);
        let _ = unlinkat(&dir_fd, &tmp_nome, rustix::fs::AtFlags::empty());
        return Err(ErroApi::interno(&format!("gravar captura na área: {e}")));
    }
    drop(arq);
    if let Err(e) = renameat(&dir_fd, &tmp_nome, &dir_fd, nome_final) {
        let _ = unlinkat(&dir_fd, &tmp_nome, rustix::fs::AtFlags::empty());
        return Err(mapear_errno_area(e));
    }
    Ok(())
}

// ------------------------------------------------------------ handlers HTTP/SSE

async fn estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(area_id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, None).await?;
    let disponivel = ctx.cliente.is_some();

    let perfis_ativos: HashMap<String, PerfilRegistro> = travar(&ctx.estado.perfis)
        .values()
        .filter(|p| p.dono_pessoa == ctx.pessoa_norm && p.area_id == ctx.area.id)
        .map(|p| (p.perfil_logico.clone(), p.clone()))
        .collect();

    let mut perfis = Vec::new();
    for (id, rotulo, tipo) in [
        ("padrao", "Padrão", TipoPerfil::PersistentePessoa),
        ("efemero", "Efêmero", TipoPerfil::Efemero),
    ] {
        if let Some(reg) = perfis_ativos.get(id) {
            perfis.push(json!({
                "id": reg.perfil_logico,
                "tipo": reg.tipo.as_str(),
                "rotulo": reg.rotulo,
                "ligado": reg.ligado,
                "abas_qtd": reg.abas_qtd,
            }));
        } else {
            perfis.push(json!({
                "id": id,
                "tipo": tipo.as_str(),
                "rotulo": rotulo,
                "ligado": false,
                "abas_qtd": 0,
            }));
        }
    }
    let mut extras: Vec<&PerfilRegistro> = perfis_ativos
        .values()
        .filter(|p| p.perfil_logico != "padrao" && p.perfil_logico != "efemero")
        .collect();
    extras.sort_by(|a, b| a.perfil_logico.cmp(&b.perfil_logico));
    for reg in extras {
        perfis.push(json!({
            "id": reg.perfil_logico,
            "tipo": reg.tipo.as_str(),
            "rotulo": reg.rotulo,
            "ligado": reg.ligado,
            "abas_qtd": reg.abas_qtd,
        }));
    }
    // Navegadores de site cadastrados pela pessoa (os do `orq_computador`), ainda não abertos
    // nesta área: escolher um abre a tela no perfil do site, onde ficam os logins dele.
    for site in ctx.sites_da_pessoa().await {
        let id = format!("site:{}", site.slug);
        if perfis_ativos.contains_key(&id) {
            continue;
        }
        perfis.push(json!({
            "id": id,
            "tipo": TipoPerfil::PersistenteSite.as_str(),
            "rotulo": rotulo_site(&site),
            "ligado": false,
            "abas_qtd": 0,
        }));
    }

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "disponivel": disponivel,
            "perfis": perfis,
            "teto_abas": srv.cfg.navegador.teto_abas,
            "teto_perfis": srv.cfg.navegador.teto_perfis,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct QueryAbas {
    #[serde(default)]
    perfil: Option<String>,
}

async fn listar_abas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(area_id): AxumPath<String>,
    Query(q): Query<QueryAbas>,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, None).await?;
    let alvo = ctx.resolver_perfil(q.perfil.as_deref(), None).await?;
    let perfil_logico = alvo.logico;
    let daemon_perfil_id = alvo.daemon_id;

    let ligado = travar(&ctx.estado.perfis)
        .get(&daemon_perfil_id)
        .is_some_and(|p| p.ligado);
    if !ligado {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "perfil": perfil_logico,
                "abas": [],
            })),
        )
            .into_response());
    }

    let cliente = ctx.exigir_cliente()?;
    let abas_cdp = match cliente.listar_abas(&daemon_perfil_id).await {
        Ok(lista) => lista,
        Err(e) if e.status == 404 => Vec::new(),
        Err(e) => return Err(erro_c7_para_api(e)),
    };

    let mut abas_json = Vec::with_capacity(abas_cdp.len());
    {
        let mut reg_abas = travar(&ctx.estado.abas);
        for info in &abas_cdp {
            let reg = reg_abas
                .entry(info.aba_id.clone())
                .or_insert_with(|| AbaRegistro {
                    aba_id: info.aba_id.clone(),
                    daemon_perfil_id: daemon_perfil_id.clone(),
                    dono_pessoa: ctx.pessoa_norm.clone(),
                    area_id: ctx.area.id.clone(),
                    modo_controle: info.modo_controle,
                    aguardando_ajuda: false,
                });
            abas_json.push(formatar_aba_ui(info, Some(reg)));
        }
    }
    if let Some(p) = travar(&ctx.estado.perfis).get_mut(&daemon_perfil_id) {
        p.abas_qtd = abas_json.len();
    }

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "perfil": perfil_logico,
            "abas": abas_json,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAbrirAba {
    #[serde(default)]
    perfil: Option<String>,
    #[serde(default)]
    tipo_perfil: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    largura: Option<u32>,
    #[serde(default)]
    altura: Option<u32>,
    #[serde(default)]
    dpr: Option<f64>,
}

async fn abrir_aba(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(area_id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let rota_idem = format!("/api/v1/areas/{}/navegador/abas", ctx.area.id);
    let chave_idem = cab
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let corpo_sha256 = util::sha256_hex(&corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) = comandos::verificar_idempotencia_http(
            &srv,
            &ctx.ator.pessoa,
            "POST",
            &rota_idem,
            k,
            &corpo_sha256,
        )?
        && let Ok(val) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::CREATED);
        return Ok((status, axum::Json(val)).into_response());
    }

    let req: CorpoAbrirAba = parsear_json_corpo(&corpo)?;
    let alvo = ctx
        .resolver_perfil(req.perfil.as_deref(), req.tipo_perfil.as_deref())
        .await?;
    let tipo_perfil = alvo.tipo;
    let rotulo = alvo.rotulo;
    let perfil_logico = alvo.logico;

    // Sem `url`, a aba de um navegador de site abre no endereço inicial dele (a tela de login,
    // em geral). Passa pela mesma guarda `R12` que o endereço digitado.
    let url_pedida = req
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(alvo.url_inicial);
    let url_validada = match url_pedida.as_deref() {
        Some(u) => {
            let destino = validar_url_navegador_r12(
                u,
                ContextoValidacaoR12 {
                    tipo_perfil,
                    permitir_about_blank: true,
                },
                &PoliticaSsrfNavegador::default(),
            )
            .map_err(erro_c7_para_api)?;
            Some(destino.url_normalizada)
        }
        None => None,
    };

    let daemon_perfil_id = alvo.daemon_id;
    let cliente = ctx.exigir_cliente()?;

    // Verifica tetos locais antes de abrir perfil novo.
    {
        let perfis = travar(&ctx.estado.perfis);
        let ja_ligado = perfis.get(&daemon_perfil_id).is_some_and(|p| p.ligado);
        if !ja_ligado {
            let ligados_total = perfis.values().filter(|p| p.ligado).count();
            if ligados_total >= srv.cfg.navegador.teto_perfis {
                return Err(ErroApi::novo(
                    429,
                    "navegador.limite_perfis",
                    &format!(
                        "Limite de {} perfis ligados atingido.",
                        srv.cfg.navegador.teto_perfis
                    ),
                    true,
                ));
            }
        }
        if let Some(p) = perfis.get(&daemon_perfil_id)
            && p.abas_qtd >= srv.cfg.navegador.teto_abas
        {
            return Err(ErroApi::novo(
                429,
                "navegador.limite_abas",
                &format!(
                    "Limite de {} abas por perfil atingido.",
                    srv.cfg.navegador.teto_abas
                ),
                true,
            ));
        }
    }

    let cfg_perfil = ConfigPerfilNavegador {
        tipo: tipo_perfil,
        motor: MotorNavegador::Chrome,
        ocioso_min: Some(if tipo_perfil.eh_efemero() {
            srv.cfg.navegador.ocioso_min.min(10)
        } else {
            srv.cfg.navegador.ocioso_min
        }),
        max_ligados: Some(srv.cfg.navegador.teto_perfis),
        max_abas: Some(srv.cfg.navegador.teto_abas),
        semente_fp_sha256: None,
    };
    let resumo = cliente
        .abrir_perfil(&daemon_perfil_id, &cfg_perfil)
        .await
        .map_err(erro_c7_para_api)?;
    let info = cliente
        .abrir_aba(
            &daemon_perfil_id,
            url_validada.as_deref(),
            req.largura,
            req.altura,
            req.dpr,
        )
        .await
        .map_err(erro_c7_para_api)?;

    let reg = AbaRegistro {
        aba_id: info.aba_id.clone(),
        daemon_perfil_id: daemon_perfil_id.clone(),
        dono_pessoa: ctx.pessoa_norm.clone(),
        area_id: ctx.area.id.clone(),
        modo_controle: ModoControle::Observar,
        aguardando_ajuda: false,
    };
    {
        travar(&ctx.estado.abas).insert(info.aba_id.clone(), reg.clone());
        let mut perfis = travar(&ctx.estado.perfis);
        let ent = perfis
            .entry(daemon_perfil_id.clone())
            .or_insert_with(|| PerfilRegistro {
                perfil_logico: perfil_logico.clone(),
                rotulo,
                tipo: tipo_perfil,
                dono_pessoa: ctx.pessoa_norm.clone(),
                area_id: ctx.area.id.clone(),
                ligado: true,
                abas_qtd: 0,
            });
        ent.ligado = resumo.ligado;
        ent.abas_qtd = ent.abas_qtd.saturating_add(1);
    }

    auditar_navegador(
        &srv,
        &ctx.ator.pessoa,
        &ctx.area.id,
        "aba.abrir",
        url_validada.as_deref(),
    );

    let resp_val = json!({
        "ok": true,
        "perfil": perfil_logico,
        "aba": formatar_aba_ui(&info, Some(&reg)),
    });
    if let Some(k) = chave_idem {
        comandos::salvar_idempotencia_http(
            &srv,
            &ctx.ator.pessoa,
            "POST",
            &rota_idem,
            k,
            &corpo_sha256,
            201,
            &resp_val.to_string(),
        );
    }
    Ok((StatusCode::CREATED, axum::Json(resp_val)).into_response())
}

async fn fechar_aba(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = ctx.exigir_cliente()?;

    cliente
        .fechar_aba(&reg.daemon_perfil_id, &aba_id)
        .await
        .map_err(erro_c7_para_api)?;

    ctx.estado.limpar_uploads_aba(&aba_id);
    travar(&ctx.estado.abas).remove(&aba_id);
    if let Some(p) = travar(&ctx.estado.perfis).get_mut(&reg.daemon_perfil_id) {
        p.abas_qtd = p.abas_qtd.saturating_sub(1);
    }
    auditar_navegador(&srv, &ctx.ator.pessoa, &ctx.area.id, "aba.fechar", None);
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

async fn ativar_aba(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = ctx.exigir_cliente()?;
    cliente
        .ativar_aba(&reg.daemon_perfil_id, &aba_id)
        .await
        .map_err(erro_c7_para_api)?;
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoNavegar {
    url: String,
}

async fn navegar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoNavegar = parsear_json_corpo(&corpo)?;
    let tipo_perfil = travar(&ctx.estado.perfis)
        .get(&reg.daemon_perfil_id)
        .map_or(TipoPerfil::PersistentePessoa, |p| p.tipo);

    let destino = validar_url_navegador_r12(
        &req.url,
        ContextoValidacaoR12 {
            tipo_perfil,
            permitir_about_blank: true,
        },
        &PoliticaSsrfNavegador::default(),
    )
    .map_err(erro_c7_para_api)?;

    let cliente = ctx.exigir_cliente()?;
    let url_final = cliente
        .navegar(&reg.daemon_perfil_id, &aba_id, &destino.url_normalizada)
        .await
        .map_err(erro_c7_para_api)?;

    auditar_navegador(
        &srv,
        &ctx.ator.pessoa,
        &ctx.area.id,
        "navegar",
        Some(&destino.url_normalizada),
    );
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "url": url_final })),
    )
        .into_response())
}

async fn voltar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = ctx.exigir_cliente()?;
    let mudou = cliente
        .voltar(&reg.daemon_perfil_id, &aba_id)
        .await
        .map_err(erro_c7_para_api)?;
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "mudou": mudou })),
    )
        .into_response())
}

async fn avancar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = ctx.exigir_cliente()?;
    let mudou = cliente
        .avancar(&reg.daemon_perfil_id, &aba_id)
        .await
        .map_err(erro_c7_para_api)?;
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "mudou": mudou })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRecarregar {
    #[serde(default)]
    ignorar_cache: bool,
}

async fn recarregar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoRecarregar = parsear_json_corpo(&corpo)?;
    let cliente = ctx.exigir_cliente()?;
    cliente
        .recarregar(&reg.daemon_perfil_id, &aba_id, req.ignorar_cache)
        .await
        .map_err(erro_c7_para_api)?;
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRedimensionar {
    largura: u32,
    altura: u32,
    #[serde(default)]
    dpr: Option<f64>,
}

async fn redimensionar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoRedimensionar = parsear_json_corpo(&corpo)?;
    let cliente = ctx.exigir_cliente()?;
    let (largura, altura, dpr) = cliente
        .redimensionar(
            &reg.daemon_perfil_id,
            &aba_id,
            req.largura,
            req.altura,
            req.dpr,
        )
        .await
        .map_err(erro_c7_para_api)?;
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "largura": largura,
            "altura": altura,
            "dpr": dpr,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoModo {
    modo: String,
    #[serde(default)]
    aguardando_ajuda: Option<bool>,
}

async fn alterar_modo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let _reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoModo = parsear_json_corpo(&corpo)?;
    let novo_modo = parsear_modo_ui(&req.modo)?;
    {
        let mut abas = travar(&ctx.estado.abas);
        if let Some(a) = abas.get_mut(&aba_id) {
            a.modo_controle = novo_modo;
            if let Some(aj) = req.aguardando_ajuda {
                a.aguardando_ajuda = aj;
            } else if novo_modo == ModoControle::Assumido {
                a.aguardando_ajuda = false;
            }
        }
    }
    auditar_navegador(&srv, &ctx.ator.pessoa, &ctx.area.id, "modo", None);
    let modo_txt = modo_para_str_ui(novo_modo);
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "modo": modo_txt,
            "modo_controle": modo_txt,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct QueryFluxo {
    #[serde(default)]
    formato: Option<String>,
    #[serde(default)]
    qualidade: Option<u8>,
    #[serde(default)]
    largura: Option<u32>,
    #[serde(default)]
    altura: Option<u32>,
    #[serde(default)]
    superficie: Option<String>,
}

async fn fluxo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    Query(q): Query<QueryFluxo>,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, None).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = Arc::clone(ctx.exigir_cliente()?);

    let Some(vaga) = srv
        .fluxos
        .pegar(&ctx.ator.pessoa, srv.cfg.limites.fluxos_por_pessoa)
    else {
        return Err(crate::seguranca::muitos(
            "Limite de fluxos simultâneos atingido.",
        ));
    };

    let formato = match q.formato.as_deref().map(str::trim) {
        None | Some("") | Some("jpeg") => FormatoScreencast::Jpeg,
        Some("webp") => FormatoScreencast::Webp,
        Some(_) => {
            return Err(ErroApi::novo(
                400,
                "navegador.screencast_invalido",
                "Formato de screencast deve ser \"jpeg\" ou \"webp\".",
                false,
            ));
        }
    };
    let superficie = match q.superficie.as_deref().map(str::trim) {
        Some("mobile") => SuperficieSessao::Mobile,
        Some("desktop") => SuperficieSessao::Desktop,
        _ => SuperficieSessao::Web,
    };
    let mut params = ParametrosScreencast {
        format: formato,
        quality: q.qualidade.unwrap_or(68),
        ..ParametrosScreencast::default()
    };
    if let Some(w) = q.largura {
        params.max_width = w;
        params.viewport_largura = w;
    }
    if let Some(h) = q.altura {
        params.max_height = h;
        params.viewport_altura = h;
    }
    validar_parametros_screencast(&params).map_err(erro_c7_para_api)?;

    let mut assinatura = cliente
        .assinar_screencast(&reg.daemon_perfil_id, &aba_id, params, superficie)
        .await
        .map_err(erro_c7_para_api)?;

    let mut derrubar_sessao = cred
        .sessao_web
        .as_deref()
        .map(|r| srv.web.assinar_derrubada(r));
    let mut derrubar_area = srv.assinar_derrubada_area(&ctx.ator.pessoa, &ctx.area.id);

    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(16);
    let estado_nav = Arc::clone(&ctx.estado);
    let aba_id_task = aba_id.clone();
    let modo_inicial = modo_para_str_ui(reg.modo_controle);
    let daemon_perfil_id = reg.daemon_perfil_id.clone();

    tokio::spawn(async move {
        let _vaga = vaga;
        // Envia snapshot inicial do estado da aba se disponível.
        if let Ok(abas_lista) = cliente.listar_abas(&daemon_perfil_id).await {
            if let Some(atual) = abas_lista.iter().find(|a| a.aba_id == aba_id_task) {
                let ev_est = Event::default().event("estado").data(
                    json!({
                        "aba_id": atual.aba_id,
                        "url": atual.url,
                        "titulo": atual.titulo,
                        "carregando": atual.carregando,
                        "pode_voltar": atual.pode_voltar,
                        "pode_avancar": atual.pode_avancar,
                        "fps_atual": atual.fps_atual,
                        "modo_controle": modo_inicial,
                    })
                    .to_string(),
                );
                if tx.send(ev_est).await.is_err() {
                    return;
                }
            }
            let abas_ui: Vec<Value> = {
                let mapa = travar(&estado_nav.abas);
                abas_lista
                    .iter()
                    .map(|a| formatar_aba_ui(a, mapa.get(&a.aba_id)))
                    .collect()
            };
            let ev_abas = Event::default()
                .event("abas")
                .data(json!({ "abas": abas_ui }).to_string());
            if tx.send(ev_abas).await.is_err() {
                return;
            }
        }

        loop {
            let proximo = match derrubar_sessao.as_mut() {
                Some(ds) => tokio::select! {
                    ev = assinatura.receptor.recv() => Some(ev),
                    _ = ds.changed() => {
                        if *ds.borrow() {
                            None
                        } else {
                            continue;
                        }
                    }
                    _ = derrubar_area.changed() => {
                        if *derrubar_area.borrow() {
                            None
                        } else {
                            continue;
                        }
                    }
                    _ = tx.closed() => None,
                },
                None => tokio::select! {
                    ev = assinatura.receptor.recv() => Some(ev),
                    _ = derrubar_area.changed() => {
                        if *derrubar_area.borrow() {
                            None
                        } else {
                            continue;
                        }
                    }
                    _ = tx.closed() => None,
                },
            };
            let Some(Some(ev)) = proximo else {
                break;
            };
            let sse_ev = match ev {
                EventoAbaCdp::Quadro(q) => {
                    if q.tamanho_bytes > MAX_QUADRO_BYTES {
                        continue;
                    }
                    let mime = match q.formato {
                        FormatoScreencast::Jpeg => "image/jpeg",
                        FormatoScreencast::Webp => "image/webp",
                    };
                    Event::default().event("quadro").data(
                        json!({
                            "seq": q.seq,
                            "aba_id": q.aba_id,
                            "formato": q.formato.as_str(),
                            "mime": mime,
                            "largura": q.largura,
                            "altura": q.altura,
                            "dados_b64": q.dados_b64,
                            "tamanho_bytes": q.tamanho_bytes,
                            "fps_efetivo": q.fps_efetivo,
                            "ts_ms": q.ts_ms,
                        })
                        .to_string(),
                    )
                }
                EventoAbaCdp::Estado {
                    aba_id,
                    url,
                    titulo,
                    carregando,
                    fps_atual,
                } => {
                    let modo_txt = travar(&estado_nav.abas)
                        .get(&aba_id)
                        .map_or("observar", |r| modo_para_str_ui(r.modo_controle));
                    Event::default().event("estado").data(
                        json!({
                            "aba_id": aba_id,
                            "url": url,
                            "titulo": titulo,
                            "carregando": carregando,
                            "fps_atual": fps_atual,
                            "modo_controle": modo_txt,
                        })
                        .to_string(),
                    )
                }
                EventoAbaCdp::UploadPedido(p) => Event::default().event("upload_pedido").data(
                    json!({
                        "pedido_id": p.pedido_id,
                        "aba_id": p.aba_id,
                        "multiplo": p.multiplo,
                    })
                    .to_string(),
                ),
                EventoAbaCdp::Encerrado { aba_id, motivo } => {
                    let _ = tx
                        .send(
                            Event::default().event("encerrado").data(
                                json!({
                                    "aba_id": aba_id,
                                    "motivo": motivo,
                                })
                                .to_string(),
                            ),
                        )
                        .await;
                    break;
                }
            };
            if tx.send(sse_ev).await.is_err() {
                break;
            }
        }
        assinatura.encerrar();
    });

    let stream = futures_util::stream::unfold(rx, |mut r| async move {
        r.recv().await.map(|ev| (Ok::<Event, Infallible>(ev), r))
    });
    Ok(Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("pulso"),
        )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEntrada {
    eventos: Vec<Value>,
}

async fn enviar_entrada(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    exigir_modo_assumido(reg.modo_controle).map_err(erro_c7_para_api)?;

    let req: CorpoEntrada = parsear_json_corpo(&corpo)?;
    let mut convertidos = Vec::with_capacity(req.eventos.len());
    for raw in &req.eventos {
        convertidos.push(traduzir_evento_entrada(raw)?);
    }
    validar_lote_entrada(reg.modo_controle, &convertidos).map_err(erro_c7_para_api)?;

    let cliente = ctx.exigir_cliente()?;
    let qtd = cliente
        .enviar_entrada(
            &reg.daemon_perfil_id,
            &aba_id,
            &convertidos,
            Some(reg.modo_controle),
        )
        .await
        .map_err(erro_c7_para_api)?;

    // PS-N4: jamais registra teclas, coordenadas ou texto colado.
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "aceitos": qtd,
            "processados": qtd,
        })),
    )
        .into_response())
}

async fn copiar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let cliente = ctx.exigir_cliente()?;
    let texto = cliente
        .copiar_selecao(&reg.daemon_perfil_id, &aba_id)
        .await
        .map_err(erro_c7_para_api)?;
    validar_tamanho_copiar(texto.len()).map_err(erro_c7_para_api)?;
    // PS-N4: conteúdo copiado nunca vai para log nem auditoria.
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "texto": texto })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SalvarCapturaNaArea {
    caminho: String,
    #[serde(default)]
    confirmacao_execucao: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCaptura {
    #[serde(default)]
    formato: Option<String>,
    #[serde(default)]
    pagina_inteira: bool,
    #[serde(default)]
    salvar_na_area: Option<SalvarCapturaNaArea>,
}

async fn captura(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoCaptura = parsear_json_corpo(&corpo)?;
    let formato = match req.formato.as_deref().map(str::trim) {
        None | Some("") | Some("png") => "png",
        Some("jpeg") => "jpeg",
        Some("webp") => "webp",
        Some(_) => {
            return Err(ErroApi::invalido(
                "Formato de captura deve ser \"png\", \"jpeg\" ou \"webp\".",
            ));
        }
    };

    if let Some(ref salvar) = req.salvar_na_area {
        if ctx.papel_area == "somente_leitura" {
            return Err(ErroApi::novo(
                403,
                "area.somente_leitura",
                "Área em modo somente leitura para esta conta.",
                false,
            ));
        }
        let rel = validar_caminho_relativo(&salvar.caminho, false)?;
        if classificar_sensivel(&rel) != NivelSensivel::Normal {
            return Err(ErroApi::novo(
                403,
                "arquivo.trancado",
                "Escrita proibida em item protegido ou .git (PS-A6).",
                false,
            ));
        }
        if eh_execucao_automatica(&rel) && (!ctx.ator.admin() || !salvar.confirmacao_execucao) {
            return Err(ErroApi::novo(
                403,
                "arquivo.execucao_automatica",
                "Escrita em arquivo de execução automática exige administrador e confirmação explícita (PS-A7).",
                false,
            ));
        }
    }

    let cliente = ctx.exigir_cliente()?;
    let (mime, dados_b64) = cliente
        .capturar(&reg.daemon_perfil_id, &aba_id, formato, req.pagina_inteira)
        .await
        .map_err(erro_c7_para_api)?;

    let mut caminho_salvo: Option<String> = None;
    if let Some(ref salvar) = req.salvar_na_area {
        let rel = validar_caminho_relativo(&salvar.caminho, false)?;
        let bytes = decodificar_base64_flex(&dados_b64)?;
        #[cfg(unix)]
        {
            let raiz = PathBuf::from(&ctx.area.caminho);
            salvar_captura_na_area(&raiz, &rel, &bytes)?;
        }
        caminho_salvo = Some(rel);
    }

    auditar_navegador(&srv, &ctx.ator.pessoa, &ctx.area.id, "captura", None);
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "mime": mime,
            "dados_b64": dados_b64,
            "caminho_salvo": caminho_salvo,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoUpload {
    pedido_id: String,
    origem: String,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    mime: Option<String>,
    #[serde(default)]
    dados_b64: Option<String>,
}

async fn upload(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath((area_id, aba_id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let reg = ctx.exigir_aba_minha(&aba_id)?;
    let req: CorpoUpload = parsear_json_corpo(&corpo)?;
    if !util::id_valido(&req.pedido_id) {
        return Err(ErroApi::invalido("pedido_id de upload inválido."));
    }

    let caminho_staged = match req.origem.trim() {
        "area" => {
            let cam_cru = req.caminho.as_deref().ok_or_else(|| {
                ErroApi::invalido("Campo caminho é obrigatório para origem=area.")
            })?;
            let rel = validar_caminho_relativo(cam_cru, false)?;
            match classificar_sensivel(&rel) {
                NivelSensivel::Normal => {}
                NivelSensivel::OcultoGit => {
                    return Err(ErroApi::novo(
                        404,
                        "arquivo.nao_encontrado",
                        "Arquivo não encontrado.",
                        false,
                    ));
                }
                NivelSensivel::Trancado => {
                    return Err(ErroApi::novo(
                        403,
                        "arquivo.trancado",
                        "Item protegido pela política de segurança (PS-A6/PS-N4).",
                        false,
                    ));
                }
            }
            let raiz = PathBuf::from(&ctx.area.caminho);
            if crate::config::caminho_raiz_proibido(&raiz) {
                return Err(ErroApi::proibido(
                    "Raiz da área recusada pela política de segurança (PS-A1).",
                ));
            }
            #[cfg(unix)]
            let bytes = ler_arquivo_area_confinado(&raiz, &rel, MAX_UPLOAD_BYTES)?;
            #[cfg(not(unix))]
            let bytes: Vec<u8> = return Err(ErroApi::interno("upload confinado requer unix"));
            let nome = rel.rsplit('/').next().unwrap_or("arquivo.bin");
            gravar_staging_upload(&srv, &aba_id, nome, &bytes)?
        }
        "aparelho" => {
            let b64 = req.dados_b64.as_deref().ok_or_else(|| {
                ErroApi::invalido("Campo dados_b64 é obrigatório para origem=aparelho.")
            })?;
            let bytes = decodificar_base64_flex(b64)?;
            validar_tamanho_upload(bytes.len()).map_err(erro_c7_para_api)?;
            let nome = req.nome.as_deref().unwrap_or("upload.bin");
            gravar_staging_upload(&srv, &aba_id, nome, &bytes)?
        }
        _ => {
            return Err(ErroApi::invalido(
                "Campo origem deve ser \"area\" ou \"aparelho\".",
            ));
        }
    };

    ctx.estado
        .registrar_upload_tmp(&aba_id, caminho_staged.clone());

    let cliente = ctx.exigir_cliente()?;
    let qtd = cliente
        .fornecer_upload(
            &reg.daemon_perfil_id,
            &aba_id,
            &req.pedido_id,
            std::slice::from_ref(&caminho_staged),
        )
        .await
        .map_err(erro_c7_para_api)?;

    auditar_navegador(&srv, &ctx.ator.pessoa, &ctx.area.id, "upload", None);
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "arquivos_enviados": qtd })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEncerrar {
    #[serde(default)]
    perfil: Option<String>,
}

async fn encerrar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(area_id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_navegador(&srv, &ident, &area_id, Some(&cab)).await?;
    let req: CorpoEncerrar = parsear_json_corpo(&corpo)?;
    let daemon_perfil_id = ctx
        .resolver_perfil(req.perfil.as_deref(), None)
        .await?
        .daemon_id;

    let cliente = ctx.exigir_cliente()?;
    match cliente.encerrar_perfil(&daemon_perfil_id).await {
        Ok(()) => {}
        Err(e) if e.status == 404 => {}
        Err(e) => return Err(erro_c7_para_api(e)),
    }

    ctx.estado.limpar_uploads_perfil(&daemon_perfil_id);
    travar(&ctx.estado.abas).retain(|_, a| a.daemon_perfil_id != daemon_perfil_id);
    if let Some(p) = travar(&ctx.estado.perfis).get_mut(&daemon_perfil_id) {
        p.ligado = false;
        p.abas_qtd = 0;
    }

    auditar_navegador(
        &srv,
        &ctx.ator.pessoa,
        &ctx.area.id,
        "perfil.encerrar",
        None,
    );
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

#[cfg(test)]
mod testes {
    use super::*;
    use axum::http::HeaderValue;

    #[cfg(unix)]
    #[allow(clippy::unwrap_used)]
    fn modo_e_grupo(p: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(p).unwrap();
        (m.mode() & 0o7777, m.gid())
    }

    /// U1 com o grupo do próprio processo (o único que um teste sem root pode dar).
    #[cfg(unix)]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn upload_com_grupo_fica_0750_0640_do_grupo_e_sem_grupo_0700_0600() {
        let gid = rustix::process::getegid().as_raw();
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().join("nav-uploads");

        let p = gravar_staging_em(&base, "aba-1", "foto.png", b"abc", Some(gid)).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"abc");
        assert_eq!(modo_e_grupo(&p), (0o640, gid));
        assert_eq!(modo_e_grupo(p.parent().unwrap()), (0o750, gid));
        assert_eq!(modo_e_grupo(&base), (0o750, gid));

        // Sem grupo: volta a ser só do servico, inclusive a base que já existia em 0750.
        let q = gravar_staging_em(&base, "aba-2", "doc.pdf", b"x", None).unwrap();
        assert_eq!(modo_e_grupo(&q).0, 0o600);
        assert_eq!(modo_e_grupo(q.parent().unwrap()).0, 0o700);
        assert_eq!(modo_e_grupo(&base).0, 0o700);

        // E com grupo de novo, a base existente é reaberta para o grupo.
        let r = gravar_staging_em(&base, "aba-2", "doc.pdf", b"y", Some(gid)).unwrap();
        assert_ne!(q, r);
        assert_eq!(modo_e_grupo(&r), (0o640, gid));
        assert_eq!(modo_e_grupo(r.parent().unwrap()), (0o750, gid));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn upload_recusa_pasta_que_e_link() {
        let tmp = tempfile::TempDir::new().unwrap();
        let alvo = tmp.path().join("alvo");
        fs::create_dir(&alvo).unwrap();
        let base = tmp.path().join("nav-uploads");
        std::os::unix::fs::symlink(&alvo, &base).unwrap();
        let gid = rustix::process::getegid().as_raw();
        assert!(gravar_staging_em(&base, "aba", "a.txt", b"z", Some(gid)).is_err());
        assert!(gravar_staging_em(&base, "aba", "a.txt", b"z", None).is_err());
        assert_eq!(fs::read_dir(&alvo).unwrap().count(), 0);
    }

    /// DeepSeek 1214 #7: falha de escrita (disco cheio, cota) não deixa o staging órfão.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn upload_que_falha_ao_escrever_nao_deixa_staging_orfao() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().join("nav-uploads");
        let r = gravar_staging_com(&base, "aba-1", "foto.png", None, |arq| {
            arq.write_all(b"meio")?;
            Err(std::io::Error::other("disco cheio simulado"))
        });
        assert!(r.is_err());
        let dir_aba = base.join(util::sha256_hex(b"aba-1"));
        assert_eq!(fs::read_dir(&dir_aba).unwrap().count(), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn config_uploads_grupo_nasce_vazio_e_recusa_root() {
        let c: crate::config::NavegadorConfig = toml::from_str("uploads_grupo = 2212\n").unwrap();
        assert_eq!(c.uploads_grupo, Some(2212));
        let padrao: crate::config::NavegadorConfig = toml::from_str("").unwrap();
        assert_eq!(padrao.uploads_grupo, None);
        assert!(padrao.conferir_uploads_grupo().is_ok());
        assert!(c.conferir_uploads_grupo().is_ok());
        let root: crate::config::NavegadorConfig = toml::from_str("uploads_grupo = 0\n").unwrap();
        assert!(root.conferir_uploads_grupo().is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn auditoria_do_cliente_unico_tem_tipo_e_instancia_sem_segredo() {
        let r = registro_auditoria_cliente_unico(&EventoClienteUnico::Registrado {
            instancia: "0011223344556677".into(),
        });
        assert_eq!(r["tipo"], "navegador.cliente_unico.registrado");
        assert_eq!(r["instancia_daemon"], "0011223344556677");
        assert!(r["instancia_anterior"].is_null());
        let r = registro_auditoria_cliente_unico(&EventoClienteUnico::DaemonReiniciado {
            anterior: "aa".into(),
            instancia: "bb".into(),
        });
        assert_eq!(r["tipo"], "navegador.cliente_unico.daemon_reiniciado");
        assert_eq!(r["instancia_anterior"], "aa");
        let r = registro_auditoria_cliente_unico(&EventoClienteUnico::Tomado { instancia: None });
        assert_eq!(r["tipo"], "navegador.cliente_unico.tomado");
        assert!(r["instancia_daemon"].is_null());
        let chaves: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
        assert!(!chaves.iter().any(|k| k.contains("segredo")));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn config_navegador_aceita_cliente_unico_e_nasce_desligado() {
        let padrao: crate::config::NavegadorConfig = toml::from_str("").unwrap();
        assert!(!padrao.cliente_unico);
        let c: crate::config::NavegadorConfig =
            toml::from_str("socket_daemon = \"/nav-sock/daemon.sock\"\ncliente_unico = true\n")
                .unwrap();
        assert!(c.cliente_unico);
        assert!(c.ativo());
    }

    #[test]
    fn cabecalho_acao_estrito() {
        let mut h = HeaderMap::new();
        assert!(validar_cabecalho_acao(&h).is_err());
        h.insert(CABECALHO_ACAO, HeaderValue::from_static("0"));
        assert!(validar_cabecalho_acao(&h).is_err());
        h.insert(CABECALHO_ACAO, HeaderValue::from_static("1"));
        assert!(validar_cabecalho_acao(&h).is_ok());
    }

    #[test]
    fn traduz_eventos_frontend_e_canonico() {
        let m = traduzir_evento_entrada(&json!({
            "tipo": "mouse",
            "acao": "pressionar",
            "botao": "esquerdo",
            "x": 120.0,
            "y": 40.0
        }));
        assert!(matches!(
            m,
            Ok(EventoEntradaCdp::Mouse {
                tipo: TipoEventoMouse::Down,
                ..
            })
        ));
        let t = traduzir_evento_entrada(&json!({
            "tipo": "tecla",
            "acao": "pressionar",
            "tecla": "a",
            "codigo": "KeyA",
            "ctrl": false
        }));
        assert!(matches!(
            t,
            Ok(EventoEntradaCdp::Tecla {
                tipo: TipoEventoTecla::Down,
                text: Some(_),
                ..
            })
        ));
        let cdp_cru = traduzir_evento_entrada(&json!({
            "method": "Network.getAllCookies"
        }));
        assert!(cdp_cru.is_err());
    }

    #[test]
    fn sanitiza_nome_upload_sem_travessia() {
        assert_eq!(sanitizar_nome_upload("../../etc/passwd"), "passwd");
        assert_eq!(sanitizar_nome_upload(".env"), "upload.bin");
        assert_eq!(sanitizar_nome_upload("foto_1.png"), "foto_1.png");
    }
}
