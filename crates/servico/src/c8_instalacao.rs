//! B3 (onda das ações): leitura de instalação e de atualização do CADERNO-8 (P11), sem o ajudante.
//!
//! Três rotas, todas só de administrador (`papel == administrador`, `escopo_acesso == completo`,
//! `tipo_ator == pessoa`; `so_apps` → `403 acesso.somente_apps`, W-98):
//!
//! | Método | Caminho | Entrada → saída | Fonte |
//! |---|---|---|---|
//! | GET | `/api/v1/config/instalacao` | → `{ ok, registrada, instalacao_id, instancia, modo, plataforma_so, arquitetura, sac_windows_estado, webview2_versao, dominios, troca_endereco_ativa, receitas_resumo, versao_binario, build_sha, etag }` | C8:353 |
//! | GET | `/api/v1/config/atualizacoes` | → `{ ok, estado, versao_binario, build_sha, versao_seq_binario, verificacao_configurada, disponivel, quarentena, componentes_drenando, nos_versoes, ultimas_trocas, etag }` | C8:277 |
//! | POST | `/api/v1/config/atualizacoes/verificar` | `{}` (`X-Nucleo-Acao`, `Idempotency-Key`) → `{ ok, ha_atualizacao, disponivel, verificado_em }` | C8:278 |
//!
//! Horários em segundos Unix, como as tabelas do P11 (059).
//!
//! ## Verificar (C8-08 etapas 1 a 5, sem baixar pacote)
//!
//! 1. Sem `feed_url` e sem as **duas** chaves públicas Minisign em `[cadernos.c8_instalacao]`:
//!    `503 atualizacao.nao_configurada` (`detalhes.faltando`), sem ir à rede.
//! 2. Teto: 6 verificações por hora por instalação, contando só as que terminaram a busca; uma busca
//!    que falhou devolve a vaga e impõe `intervalo_apos_falha_s` (padrão 30 s) até a próxima
//!    (`429 acesso.limite_excedido`, `detalhes.motivo` `cota_hora` ou `intervalo_apos_falha`,
//!    `Retry-After`).
//! 3. Busca `feed_url` (o `release-manifest.json`, até 256 KiB) e `feed_url + ".minisig"` pela guarda
//!    R12 (`nucleo_fundacao::ssrf::buscar_http_seguro_com`: só `https`, DNS resolvido uma vez e IP
//!    fixado no socket, redirecionamento revalidado, TLS com as CAs do sistema). Nada vai para disco.
//!    Esquema, host e porta finais das duas buscas têm de ser iguais, senão
//!    `422 atualizacao.feed_url_invalida` sem interpretar nada.
//! 4. **Nada grava antes da assinatura:** assinatura conferida offline contra as 2 chaves da
//!    configuração (nunca chave vinda do feed), comentário confiável, janela anti-freeze,
//!    alvo/canal/contrato/migração e chave assinante fora da lista de revogação. Recusa aqui não
//!    deixa linha em `atualizacao_estado`.
//! 5. Só então, numa transação: a linha `atualizacao_estado` (criada com a versão deste binário;
//!    sobe junto se o binário for mais novo). Versão diferente da instalada segue para
//!    `RepositorioAtualizacaoP11::validar_manifesto_com_banco` (revogações, anti-downgrade contra a
//!    instalada e a maior já vista, quarentena, `versao_disponivel`); a mesma versão grava as
//!    revogações do manifesto, recusa chave assinante revogada por ele e limpa
//!    `versao_disponivel`/`changelog_disponivel_sanitizado` antigos. A auditoria vai para
//!    `atualizacao_auditoria_ext` em todo resultado.
//!
//! Manifesto com a mesma `versao_seq` da instalada responde `200 { ha_atualizacao: false }`;
//! menor que a instalada (ou que a maior já vista) responde `409 atualizacao.downgrade_recusado`.
//!
//! **Assinatura:** só o formato Minisign legado `Ed` (Ed25519 sobre o arquivo; `minisign -S -l`),
//! verificado com `motor_contrato::identidade::conferir_bytes` (Ed25519 estrito, sem dependência
//! nova). O formato padrão `ED` (pré-hash BLAKE2b-512) pede a crate `blake2` direta no `servico` e
//! responde `422 atualizacao.assinatura_invalida` até essa decisão.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::{VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO};
use nucleo_fundacao::ssrf::{
    EsquemaHttp, OpcoesBuscaHttp, ResolvedorSistema, buscar_http_seguro_com, validar_url_sintaxe,
};
use nucleo_redesenho::atualizacao_p11::antidowngrade::{
    RegistroAuditoriaExt, RepositorioAtualizacaoP11,
};
use nucleo_redesenho::atualizacao_p11::detectar_sinais_m73;
use nucleo_redesenho::atualizacao_p11::manifesto::{
    AlvoRelease, AssinaturaMinisignVerificada, CanalAtualizacao, ChavePublicaMinisignPinada,
    ChavesPublicasPinadas, CompatibilidadeHost, MAX_MANIFESTO_BYTES, ManifestoRelease,
    VerificadorAssinaturaMinisign, selecionar_artefato_compativel,
    validar_feed_url_sintaxe_estrita, validar_janela_temporal,
    verificar_manifesto_assinado_offline,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config_sistema::{gravar_empresa_config_tx, ler_empresa_config};
use crate::c4_apps::{ModoHospedagemOperador, configurar_hospedagem_pelo_operador};
use crate::i2_comum::{
    com_idempotencia, exigir_acao, exigir_chave_idempotencia, exigir_nivel3, json_corpo,
};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na ordem do bloco B3 de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/instalacao"),
    ("PUT", "/api/v1/config/instalacao/modo"),
    ("PUT", "/api/v1/config/instalacao/endereco"),
    ("GET", "/api/v1/config/atualizacoes"),
    ("POST", "/api/v1/config/atualizacoes/verificar"),
    ("POST", "/api/v1/config/atualizacoes/aplicar"),
];

const ROTA_VERIFICAR: &str = "/api/v1/config/atualizacoes/verificar";
const ROTA_APLICAR: &str = "/api/v1/config/atualizacoes/aplicar";
const ROTA_MODO: &str = "/api/v1/config/instalacao/modo";
const ROTA_ENDERECO: &str = "/api/v1/config/instalacao/endereco";

/// Versão deste binário (a "instalada" enquanto o instalador não grava `atualizacao_estado`).
pub const VERSAO_BINARIO: &str = env!("CARGO_PKG_VERSION");

/// Hash curto do commit em que este binário foi compilado (`"dev"` sem repositório Git).
pub const BUILD_SHA: &str = match option_env!("CORPPANE_BUILD_SHA") {
    Some(s) => s,
    None => "dev",
};

const fn decimal(s: &str) -> i64 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut n: i64 = 0;
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as i64;
        i += 1;
    }
    n
}

const MAIOR: i64 = decimal(env!("CARGO_PKG_VERSION_MAJOR"));
const MENOR: i64 = decimal(env!("CARGO_PKG_VERSION_MINOR"));
const CORRECAO: i64 = decimal(env!("CARGO_PKG_VERSION_PATCH"));
const _: () = assert!(MENOR < 100 && CORRECAO < 100);

/// `versao_seq` deste binário pela regra do exemplo do manifesto no C8-06 (`1.4.2` → `10402`):
/// `maior * 10000 + menor * 100 + correção`. **A confirmar com o Leo** junto com o pipeline de
/// release (é quem publica que define `versao_seq`).
pub const VERSAO_SEQ_BINARIO: i64 = MAIOR * 10_000 + MENOR * 100 + CORRECAO;

/// Teto do `.minisig` baixado (uma assinatura Minisign tem menos de 1 KiB).
const MAX_MINISIG_BYTES: usize = 4 * 1024;
/// Teto de verificações por hora por instalação (C8:278, `6/h`).
const VERIFICACOES_POR_HORA: usize = 6;
const PRAZO_FEED_MS: u64 = 15_000;
const PRAZO_GIT_S: u64 = 30;
const MAX_REDIRECIONAMENTOS_FEED: usize = 3;
const CHAVE_HIST_FONTE: &str = "atualizacao_fonte_historico_v1_json";
const TTL_TRAVA_APLICACAO_S: i64 = 600;
const URL_FEED_FONTE_PADRAO: &str = "https://fonte.local/corppane";

/// As 6 receitas do catálogo fechado (C8-17), na ordem do caderno.
const RECEITAS: [&str; 6] = [
    "playwright_chrome_compartilhado",
    "proxy_warp_local",
    "borda_tls_tunel",
    "systemd_hardening",
    "ditado_local_modelo",
    "firewall_base",
];

// ------------------------------------------------------------ configuração

/// Um arquivo do feed: o corpo e a URL final, depois dos redirecionamentos.
#[derive(Debug, Clone)]
pub struct ArquivoFeed {
    pub url_final: String,
    pub corpo: Vec<u8>,
}

/// Futuro de [`TransporteFeedAtualizacao::buscar`].
pub type FutFeed<'a> = Pin<Box<dyn Future<Output = Result<ArquivoFeed, Recusa>> + Send + 'a>>;

/// Busca de um arquivo do feed de atualização (`GET`, corpo inteiro até `max_bytes`). O padrão é a
/// guarda R12 com TLS pinado; os testes injetam um feed falso (molde de
/// `ConfigNucleoDominio.cliente_http_nuvem`). A URL chega já conferida (`https`, sem credencial,
/// query nem fragmento).
pub trait TransporteFeedAtualizacao: Send + Sync {
    fn buscar<'a>(&'a self, url: &'a str, max_bytes: usize) -> FutFeed<'a>;
}

/// Transporte injetado em [`ConfigC8Instalacao::transporte_feed`] (fora do TOML).
#[derive(Clone)]
pub struct TransporteFeedInjetado(pub Arc<dyn TransporteFeedAtualizacao>);

impl fmt::Debug for TransporteFeedInjetado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransporteFeedInjetado(..)")
    }
}

/// Resultado de uma verificação direta por Git (modo código-fonte, sem dependência de GitHub pago).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaFonte {
    pub sha_local: String,
    pub sha_remoto: String,
    pub url_remoto: Option<String>,
    pub notas: String,
    pub commits_a_frente: usize,
}

/// Futuro devolvido por [`VerificadorFonteGit::verificar`].
pub type FutFonte<'a> = Pin<Box<dyn Future<Output = Result<RespostaFonte, Recusa>> + Send + 'a>>;

/// Verificador de atualizações por Git (qualquer servidor Git: próprio, Codeberg, Forgejo, GitLab ou GitHub).
pub trait VerificadorFonteGit: Send + Sync {
    fn verificar<'a>(
        &'a self,
        repo_dir: &'a Path,
        remoto: &'a str,
        branch: &'a str,
    ) -> FutFonte<'a>;
}

/// Verificador injetado em [`ConfigC8Instalacao::verificador_fonte`] (testes).
#[derive(Clone)]
pub struct VerificadorFonteInjetado(pub Arc<dyn VerificadorFonteGit>);

impl fmt::Debug for VerificadorFonteInjetado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerificadorFonteInjetado(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModoVerificacao {
    FeedAssinado,
    CodigoFonte,
    NaoConfigurada,
}

impl ModoVerificacao {
    fn como_str(self) -> &'static str {
        match self {
            Self::FeedAssinado => "feed",
            Self::CodigoFonte => "fonte",
            Self::NaoConfigurada => "nao_configurada",
        }
    }
}

/// Configuração da fatia (`[cadernos.c8_instalacao]`).
///
/// Suporta dois modos sem depender de serviço pago do GitHub:
/// - **Feed assinado (Minisign):** `feed_url` (ex.: Cloudflare R2 ou servidor próprio HTTPS) +
///   `chave_primaria` + `chave_rotacao`;
/// - **Código-fonte (Git local, x86_64 e ARM64):** `repo_dir` (ou env `CORPPANE_REPO_DIR`) +
///   `repo_remoto` (qualquer servidor Git) + `repo_branch`, acionando `gatilho_atualizacao`
///   (`corppane-atualizar.path`) ou `script_atualizacao` (`scripts/atualizar-da-fonte.sh`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC8Instalacao {
    /// Modo mostrado enquanto `instalacao_estado` não tem linha (o instalador ainda não gravou):
    /// `sozinho`, `base` ou `no`.
    pub modo: String,
    /// Modo preferido de verificação de atualizações: `auto` (padrão), `fonte` (prioriza Git
    /// quando `repo_dir` existe mesmo se `feed_url` estiver preenchido) ou `feed`.
    pub modo_atualizacao: String,
    /// Canal das atualizações (`estavel` ou `previa`). A troca pela tela (`PUT .../canal`, Nível 3)
    /// é de outra fatia.
    pub canal: String,
    /// URL `https://` do `release-manifest.json`; a assinatura fica em `feed_url + ".minisig"`.
    pub feed_url: String,
    /// Chave pública Minisign primária: a linha base64 do `.pub` (`Ed` + id da chave + 32 bytes).
    pub chave_primaria: String,
    /// Chave pública Minisign de rotação (o P11 exige as duas, com ids diferentes).
    pub chave_rotacao: String,
    /// Intervalo mínimo, em segundos, entre uma busca do feed que falhou e a próxima tentativa
    /// (`429` com `Retry-After`). Falha de rede não gasta a cota de 6/h.
    pub intervalo_apos_falha_s: i64,
    /// Caminho do clone Git local para verificação/atualização compilada do código-fonte.
    pub repo_dir: String,
    /// Nome do remoto Git ou URL de qualquer servidor Git (padrão: `origin`).
    pub repo_remoto: String,
    /// Branch Git acompanhada (padrão: `main`).
    pub repo_branch: String,
    /// Caminho opcional do script atualizador (senão usa `CORPPANE_ATUALIZAR_SCRIPT`,
    /// `/opt/corppane/scripts/atualizar.sh` ou `<repo_dir>/scripts/atualizar-da-fonte.sh`).
    pub script_atualizacao: String,
    /// Caminho opcional de arquivo-gatilho vigiado por `corppane-atualizar.path` (systemd fora
    /// do cgroup do `servico`, sem precisar de `sudo` no usuário do servidor).
    pub gatilho_atualizacao: String,
    /// Transporte do feed injetado (testes); `None` = guarda R12 com TLS pinado.
    #[serde(skip)]
    pub transporte_feed: Option<TransporteFeedInjetado>,
    /// Verificador Git injetado (testes).
    #[serde(skip)]
    pub verificador_fonte: Option<VerificadorFonteInjetado>,
    /// Skills que a própria instalação mantém (não são da pessoa) e por isso ficam fora da
    /// sincronia de skills pessoais entre o servidor e o PC. Padrão: nenhuma.
    pub skills_gerenciadas: Vec<String>,
}

impl Default for ConfigC8Instalacao {
    fn default() -> Self {
        Self {
            modo: "base".to_owned(),
            modo_atualizacao: "auto".to_owned(),
            canal: "estavel".to_owned(),
            feed_url: String::new(),
            chave_primaria: String::new(),
            chave_rotacao: String::new(),
            intervalo_apos_falha_s: 30,
            repo_dir: String::new(),
            repo_remoto: "origin".to_owned(),
            repo_branch: "main".to_owned(),
            script_atualizacao: String::new(),
            gatilho_atualizacao: String::new(),
            transporte_feed: None,
            verificador_fonte: None,
            skills_gerenciadas: Vec::new(),
        }
    }
}

fn validar_caminho_config(nome: &str, v: &str) -> Result<(), String> {
    let t = v.trim();
    if t.is_empty() {
        return Ok(());
    }
    if t.len() > 512 || t.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("{nome}: caminho inválido"));
    }
    if Path::new(t)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{nome}: não pode conter '..'"));
    }
    Ok(())
}

impl ConfigC8Instalacao {
    /// Conferência na subida: modo e canal no catálogo; feed, chaves e campos de fonte na forma.
    pub fn conferir(&self) -> Result<(), String> {
        if !matches!(self.modo.as_str(), "sozinho" | "base" | "no") {
            return Err("modo: use sozinho, base ou no".to_owned());
        }
        if CanalAtualizacao::de_str(&self.canal).is_none() {
            return Err("canal: use estavel ou previa".to_owned());
        }
        if !(0..=3_600).contains(&self.intervalo_apos_falha_s) {
            return Err("intervalo_apos_falha_s: use de 0 a 3600".to_owned());
        }
        for s in &self.skills_gerenciadas {
            let ok = !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_'
                });
            if !ok {
                return Err(format!(
                    "skills_gerenciadas: {s:?} não é nome de skill (a-z, 0-9, - e _, até 64)"
                ));
            }
        }
        if !self.feed_url.is_empty() {
            validar_feed_url_sintaxe_estrita(&self.feed_url)
                .map_err(|e| format!("feed_url: {}", e.mensagem))?;
        }
        for (nome, valor) in [
            ("chave_primaria", &self.chave_primaria),
            ("chave_rotacao", &self.chave_rotacao),
        ] {
            if !valor.trim().is_empty() {
                chave_pinada(valor).map_err(|m| format!("{nome}: {m}"))?;
            }
        }
        if !self.chave_primaria.trim().is_empty() && !self.chave_rotacao.trim().is_empty() {
            chaves_pinadas(self).map_err(|e| format!("chaves: {}", e.mensagem))?;
        }
        validar_caminho_config("repo_dir", &self.repo_dir)?;
        validar_caminho_config("script_atualizacao", &self.script_atualizacao)?;
        validar_caminho_config("gatilho_atualizacao", &self.gatilho_atualizacao)?;
        let rem = self.repo_remoto.trim();
        if rem.is_empty()
            || rem.len() > 256
            || rem.starts_with('-')
            || rem
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'\'' | b'"' | b';' | b'|' | b'&'))
        {
            return Err("repo_remoto: remoto ou URL Git inválido".to_owned());
        }
        let br = self.repo_branch.trim();
        if br.is_empty()
            || br.len() > 128
            || br.starts_with('-')
            || br.contains("..")
            || !br
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        {
            return Err("repo_branch: nome de branch inválido".to_owned());
        }
        Ok(())
    }

    fn canal_atualizacao(&self) -> CanalAtualizacao {
        CanalAtualizacao::de_str(&self.canal).unwrap_or(CanalAtualizacao::Estavel)
    }

    /// O que falta para `verificar` ir ao feed (nomes dos campos de `[cadernos.c8_instalacao]`).
    fn faltando(&self) -> Vec<&'static str> {
        let mut f = Vec::new();
        if self.feed_url.trim().is_empty() {
            f.push("feed_url");
        }
        if self.chave_primaria.trim().is_empty() {
            f.push("chave_primaria");
        }
        if self.chave_rotacao.trim().is_empty() {
            f.push("chave_rotacao");
        }
        f
    }

    fn repo_dir_efetivo(&self) -> Option<PathBuf> {
        let raw = if !self.repo_dir.trim().is_empty() {
            self.repo_dir.trim().to_owned()
        } else {
            std::env::var("CORPPANE_REPO_DIR").ok()?
        };
        let t = raw.trim();
        if t.is_empty() || validar_caminho_config("repo_dir", t).is_err() {
            return None;
        }
        let p = PathBuf::from(t);
        if self.verificador_fonte.is_some() || p.join(".git").exists() {
            Some(p)
        } else {
            None
        }
    }

    fn modo_verificacao(&self) -> ModoVerificacao {
        let pref = self.modo_atualizacao.trim().to_ascii_lowercase();
        if pref == "fonte" && (self.repo_dir_efetivo().is_some() || self.verificador_fonte.is_some())
        {
            return ModoVerificacao::CodigoFonte;
        }
        if pref == "feed" {
            return if self.faltando().is_empty() {
                ModoVerificacao::FeedAssinado
            } else {
                ModoVerificacao::NaoConfigurada
            };
        }
        if self.faltando().is_empty() {
            ModoVerificacao::FeedAssinado
        } else if self.repo_dir_efetivo().is_some() || self.verificador_fonte.is_some() {
            ModoVerificacao::CodigoFonte
        } else {
            ModoVerificacao::NaoConfigurada
        }
    }
}

/// Decodifica a linha base64 de uma chave pública Minisign: `Ed` (2) + id da chave (8, little
/// endian) + chave Ed25519 (32). Devolve o id em 16 hex minúsculos (como o `minisign` mostra, sem
/// diferenciar caixa) e a chave.
fn decodificar_chave_minisign(linha: &str) -> Result<(String, [u8; 32]), &'static str> {
    let bytes = STANDARD
        .decode(linha.trim())
        .map_err(|_| "chave pública Minisign não é base64")?;
    if bytes.len() != 42 || bytes.get(..2) != Some(b"Ed".as_slice()) {
        return Err("chave pública Minisign fora da forma (Ed + id + 32 bytes)");
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(bytes.get(2..10).ok_or("chave curta")?);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(bytes.get(10..42).ok_or("chave curta")?);
    Ok((format!("{:016x}", u64::from_le_bytes(id)), pk))
}

fn chave_pinada(linha: &str) -> Result<ChavePublicaMinisignPinada, &'static str> {
    let (key_id, _) = decodificar_chave_minisign(linha)?;
    Ok(ChavePublicaMinisignPinada {
        key_id,
        chave_publica_b64: linha.trim().to_owned(),
    })
}

fn chaves_pinadas(cfg: &ConfigC8Instalacao) -> Result<ChavesPublicasPinadas, Recusa> {
    let p = chave_pinada(&cfg.chave_primaria)
        .map_err(|m| Recusa::nova(503, format!("atualizacao.nao_configurada: {m}")))?;
    let r = chave_pinada(&cfg.chave_rotacao)
        .map_err(|m| Recusa::nova(503, format!("atualizacao.nao_configurada: {m}")))?;
    ChavesPublicasPinadas::novas(p, r)
}

// ------------------------------------------------------------ verificação Minisign

/// Verificador Minisign do formato legado `Ed`: a assinatura é Ed25519 sobre os bytes do arquivo,
/// e a assinatura global, sobre `assinatura || comentário confiável`. Recusa `ED` (pré-hash).
struct VerificadorMinisignEd;

fn assinatura_invalida(m: &str) -> Recusa {
    Recusa::nova(422, format!("atualizacao.assinatura_invalida: {m}"))
}

fn decodificar_64(b64: &str) -> Result<[u8; 64], Recusa> {
    let b = STANDARD
        .decode(b64.trim())
        .map_err(|_| assinatura_invalida("assinatura global não é base64"))?;
    b.as_slice()
        .try_into()
        .map_err(|_| assinatura_invalida("assinatura global fora do tamanho"))
}

impl VerificadorAssinaturaMinisign for VerificadorMinisignEd {
    fn verificar(
        &self,
        mensagem: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
    ) -> Result<AssinaturaMinisignVerificada, Recusa> {
        let mut linhas = assinatura_minisig
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l));
        let (Some(l0), Some(l1), Some(l2), Some(l3)) =
            (linhas.next(), linhas.next(), linhas.next(), linhas.next())
        else {
            return Err(assinatura_invalida(".minisig com menos de 4 linhas"));
        };
        if linhas.any(|l| !l.trim().is_empty()) {
            return Err(assinatura_invalida(".minisig com linhas a mais"));
        }
        if !l0.starts_with("untrusted comment: ") {
            return Err(assinatura_invalida(
                "primeira linha do .minisig fora da forma",
            ));
        }
        let Some(comentario) = l2.strip_prefix("trusted comment: ") else {
            return Err(assinatura_invalida("comentário confiável ausente"));
        };
        let sig = STANDARD
            .decode(l1.trim())
            .map_err(|_| assinatura_invalida("assinatura não é base64"))?;
        if sig.len() != 74 {
            return Err(assinatura_invalida("assinatura fora do tamanho"));
        }
        match sig.get(..2) {
            Some(b"Ed") => {}
            Some(b"ED") => {
                return Err(assinatura_invalida(
                    "assinatura pré-hash (ED) ainda não aceita; assine com minisign -l",
                ));
            }
            _ => return Err(assinatura_invalida("algoritmo de assinatura desconhecido")),
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(sig.get(2..10).ok_or_else(|| assinatura_invalida("curta"))?);
        let mut assinatura = [0u8; 64];
        assinatura.copy_from_slice(
            sig.get(10..74)
                .ok_or_else(|| assinatura_invalida("curta"))?,
        );
        let key_id = format!("{:016x}", u64::from_le_bytes(id));
        let chave = chaves_pinadas
            .buscar_por_key_id(&key_id)
            .ok_or_else(|| assinatura_invalida("assinada por chave fora das 2 configuradas"))?;
        let (id_chave, pk) = decodificar_chave_minisign(&chave.chave_publica_b64)
            .map_err(|_| assinatura_invalida("chave configurada ilegível"))?;
        if id_chave != key_id {
            return Err(assinatura_invalida("id da chave diverge"));
        }
        motor_contrato::identidade::conferir_bytes(&pk, mensagem, &assinatura)
            .map_err(|_| assinatura_invalida("assinatura Ed25519 não confere"))?;
        let global = decodificar_64(l3)?;
        let mut coberto = Vec::with_capacity(64 + comentario.len());
        coberto.extend_from_slice(&assinatura);
        coberto.extend_from_slice(comentario.as_bytes());
        motor_contrato::identidade::conferir_bytes(&pk, &coberto, &global)
            .map_err(|_| assinatura_invalida("assinatura do comentário confiável não confere"))?;
        Ok(AssinaturaMinisignVerificada {
            key_id,
            trusted_comment: comentario.to_owned(),
        })
    }
}

// ------------------------------------------------------------ transporte padrão (R12)

struct TransporteFeedSsrf {
    conector: crate::nucleo::estado::ConectorTlsPinado,
}

impl TransporteFeedAtualizacao for TransporteFeedSsrf {
    fn buscar<'a>(&'a self, url: &'a str, max_bytes: usize) -> FutFeed<'a> {
        Box::pin(async move {
            let opc = OpcoesBuscaHttp {
                max_redirects: MAX_REDIRECIONAMENTOS_FEED,
                max_bytes,
                timeout_ms: PRAZO_FEED_MS,
                accept: "application/json, application/octet-stream;q=0.9, text/plain;q=0.8"
                    .to_owned(),
                user_agent: "Nucleo-Atualizacao/1.0".to_owned(),
            };
            let r = buscar_http_seguro_com(url, &opc, &ResolvedorSistema, &self.conector).await?;
            // A guarda revalida cada salto, mas nunca volta de https para http; o destino final
            // ainda tem de ser https (C8-08.1).
            if !r.url_final.starts_with("https://") {
                return Err(Recusa::entrada_invalida(
                    "O feed terminou fora de https://.",
                ));
            }
            Ok(ArquivoFeed {
                url_final: r.url_final,
                corpo: r.corpo,
            })
        })
    }
}

static TRANSPORTE_PADRAO: LazyLock<Arc<dyn TransporteFeedAtualizacao>> = LazyLock::new(|| {
    Arc::new(TransporteFeedSsrf {
        conector: crate::nucleo::estado::ConectorTlsPinado::sistema(),
    })
});

// ------------------------------------------------------------ rotas

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/config/instalacao", get(instalacao))
        .route("/api/v1/config/instalacao/modo", put(trocar_modo))
        .route("/api/v1/config/instalacao/endereco", put(trocar_endereco))
        .route("/api/v1/config/atualizacoes", get(atualizacoes))
        .route("/api/v1/config/atualizacoes/verificar", post(verificar))
        .route("/api/v1/config/atualizacoes/aplicar", post(aplicar))
}

fn resposta(r: Result<Response, ErroApi>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

fn ok_json(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("c8 {oque}: {e}"))
}

fn etag_de(v: &Value) -> String {
    let hash = util::sha256_hex(v.to_string().as_bytes());
    hash.get(..16).unwrap_or(&hash).to_owned()
}

/// `administrador` + `escopo_acesso == completo` + `tipo_ator == pessoa`. Sem credencial, `401`;
/// `so_apps`, `403 acesso.somente_apps` antes de tudo (W-98); conta ausente ou inativa, `403`.
async fn exigir_admin_completo(srv: &Srv, ident: &Identidade) -> Result<Ator, ErroApi> {
    let ator = ident.ator()?;
    let conta: Option<(String, String)> =
        sqlx::query_as("SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler auth_contas", e))?;
    match conta {
        Some((escopo, estado)) if estado == "ativa" => {
            if escopo == "so_apps" {
                return Err(ErroApi::novo(
                    403,
                    "acesso.somente_apps",
                    "Conta só de apps não tem acesso a esta rota.",
                    false,
                ));
            }
            if escopo != "completo" {
                return Err(ErroApi::proibido("Esta rota exige acesso completo."));
            }
        }
        _ => return Err(ErroApi::proibido("Conta sem acesso ativo.")),
    }
    if !ator.humano() {
        return Err(ErroApi::proibido("Esta rota exige sessão de pessoa."));
    }
    if !ator.admin() {
        return Err(ErroApi::proibido("Esta rota exige administrador."));
    }
    Ok(ator)
}

// ------------------------------------------------------------ GET /config/instalacao

async fn instalacao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    resposta(instalacao_impl(&srv, &ident).await)
}

type LinhaInstalacao = (String, String, String, String, Option<i64>, String);
type LinhaTroca = (String, String, String, String, i64, i64);
type LinhaReceita = (String, String, String, i64, Option<i64>);

async fn instalacao_impl(srv: &Srv, ident: &Identidade) -> Result<Response, ErroApi> {
    exigir_admin_completo(srv, ident).await?;
    let pool = srv.banco.pool_nucleo();
    let cfg = &srv.cfg.cadernos.c8_instalacao;
    let linha: Option<LinhaInstalacao> = sqlx::query_as(
        "SELECT instalacao_id, modo, plataforma_so, arquitetura, sac_windows_estado, webview2_versao \
           FROM instalacao_estado WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sqlx("ler instalacao_estado", e))?;
    let (registrada, instalacao_id, modo, plataforma, arquitetura, sac, webview2) = match linha {
        Some((id, modo, so, arq, sac, wv)) => (true, Some(id), modo, so, arq, sac, wv),
        None => (
            false,
            None,
            cfg.modo.clone(),
            std::env::consts::OS.to_owned(),
            std::env::consts::ARCH.to_owned(),
            None,
            String::new(),
        ),
    };

    let dominios_banco: Option<(String, String, String)> = sqlx::query_as(
        "SELECT dominio_portal, dominio_apps, dominio_publicados FROM hospedagem_config WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sqlx("ler hospedagem_config", e))?;
    let vazio_nulo = |s: String| if s.is_empty() { None } else { Some(s) };
    let dominios = match dominios_banco {
        Some((p, a, pb)) => json!({
            "portal": vazio_nulo(p),
            "apps": vazio_nulo(a),
            "publicados": vazio_nulo(pb),
        }),
        None => json!({
            "portal": srv.cfg.apps.dominio_portal.clone(),
            "apps": srv.cfg.apps.dominio_apps.clone(),
            "publicados": Value::Null,
        }),
    };

    let troca: Option<LinhaTroca> = sqlx::query_as(
        "SELECT id, novo_portal, novo_apps, novo_publicados, iniciada_em, confirma_ate \
           FROM endereco_trocas WHERE estado = 'aguardando_confirmacao' LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sqlx("ler endereco_trocas", e))?;
    let troca = troca.map(|(id, portal, apps, publicados, iniciada, ate)| {
        json!({
            "id": id,
            "novo_portal": portal,
            "novo_apps": vazio_nulo(apps),
            "novo_publicados": vazio_nulo(publicados),
            "iniciada_em": iniciada,
            "confirma_ate": ate,
        })
    });

    let mut receitas = Vec::with_capacity(RECEITAS.len());
    for receita in RECEITAS {
        let ultima: Option<LinhaReceita> = sqlx::query_as(
            "SELECT receita_id, estado, modo, iniciada_em, concluida_em FROM infra_receitas_execucoes \
              WHERE receita_id = ?1 ORDER BY iniciada_em DESC LIMIT 1",
        )
        .bind(receita)
        .fetch_optional(pool)
        .await
        .map_err(|e| erro_sqlx("ler infra_receitas_execucoes", e))?;
        receitas.push(match ultima {
            Some((id, estado, modo, iniciada, concluida)) => json!({
                "receita_id": id,
                "estado": estado,
                "modo": modo,
                "iniciada_em": iniciada,
                "concluida_em": concluida,
            }),
            None => json!({
                "receita_id": receita,
                "estado": Value::Null,
                "modo": Value::Null,
                "iniciada_em": Value::Null,
                "concluida_em": Value::Null,
            }),
        });
    }

    let mut corpo = json!({
        "ok": true,
        "registrada": registrada,
        "instalacao_id": instalacao_id,
        "instancia": srv.cfg.instalacao.instancia,
        "modo": modo,
        "plataforma_so": plataforma,
        "arquitetura": arquitetura,
        "sac_windows_estado": sac,
        "webview2_versao": vazio_nulo(webview2),
        "dominios": dominios,
        "troca_endereco_ativa": troca,
        "receitas_resumo": receitas,
        "versao_binario": VERSAO_BINARIO,
        "build_sha": BUILD_SHA,
    });
    let etag = etag_de(&corpo);
    corpo["etag"] = Value::String(etag);
    Ok(ok_json(corpo))
}

// ------------------------------------------------------------ PUT /config/instalacao/modo & endereco

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTrocarModo {
    modo: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn trocar_modo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(trocar_modo_impl(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn trocar_modo_impl(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ator = exigir_admin_completo(srv, ident).await?;
    exigir_acao(cab)?;
    let chave_idem = exigir_chave_idempotencia(cab)?;
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| ErroApi::novo(503, "sistema.indisponivel", "Núcleo indisponível.", true))?;
    let c: CorpoTrocarModo = json_corpo(corpo)?;
    let novo_modo = c.modo.trim().to_ascii_lowercase();
    if !matches!(novo_modo.as_str(), "sozinho" | "base" | "no") {
        return Err(ErroApi::novo(
            400,
            "instalacao.modo_invalido",
            "Modo deve ser sozinho, base ou no.",
            false,
        ));
    }
    let alvo = json!({ "modo": novo_modo });
    let _prova = exigir_nivel3(
        srv,
        nucleo,
        &ator,
        cred,
        "instalacao.trocar_modo",
        &alvo,
        c.desafio_id.as_deref(),
    )
    .await?;
    let hash_corpo = util::sha256_hex(corpo);
    com_idempotencia(
        srv,
        &ator.pessoa,
        "PUT",
        ROTA_MODO,
        &chave_idem,
        &hash_corpo,
        || async {
            let agora = util::agora_unix();
            let pool = srv.banco.pool_nucleo();
            let mut tx = pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("iniciar tx modo", e))?;
            let inst_id = util::novo_id("inst")
                .map_err(|e| ErroApi::interno(&format!("gerar instalacao_id: {e}")))?;
            sqlx::query(
                "INSERT INTO instalacao_estado \
                   (id, instalacao_id, modo, plataforma_so, arquitetura, webview2_versao, \
                    criado_em, atualizado_em, etag) \
                 VALUES (1, ?1, ?2, ?3, ?4, '', ?5, ?5, ?6) \
                 ON CONFLICT(id) DO UPDATE SET modo = excluded.modo, atualizado_em = excluded.atualizado_em, etag = excluded.etag",
            )
            .bind(&inst_id)
            .bind(&novo_modo)
            .bind(std::env::consts::OS)
            .bind(std::env::consts::ARCH)
            .bind(agora)
            .bind(format!("m{agora}"))
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("gravar instalacao_estado.modo", e))?;
            let auth_modo = if novo_modo == "sozinho" {
                "sozinho"
            } else {
                "base"
            };
            let _ = sqlx::query(
                "UPDATE auth_instalacao_estado SET modo_instalacao = ?1, atualizado_em = ?2 WHERE id = 1",
            )
            .bind(auth_modo)
            .bind(agora)
            .execute(&mut *tx)
            .await;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("commit modo", e))?;
            let repo = RepositorioAtualizacaoP11::novo(
                srv.banco.pool_nucleo().clone(),
                srv.banco.pool_eventos().clone(),
            );
            let _ = repo
                .registrar_auditoria_ext(&RegistroAuditoriaExt {
                    subsistema: "instalador".to_owned(),
                    acao: "trocar_modo".to_owned(),
                    ator: ator.pessoa.clone(),
                    alvo: "instalacao".to_owned(),
                    resultado: "ok".to_owned(),
                    detalhe: novo_modo.clone(),
                    em: agora,
                })
                .await;
            Ok(ok_json(json!({
                "ok": true,
                "modo": novo_modo,
                "aviso": "Modo gravado no banco. Se precisar alterar bind/TLS ou serviço systemd, ajuste [cadernos.c8_instalacao] modo em servico.toml e reinicie o serviço.",
            })))
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTrocarEndereco {
    portal: String,
    #[serde(default)]
    modo_hospedagem: String,
    #[serde(default)]
    apps: String,
    #[serde(default)]
    publicados: String,
    #[serde(default)]
    host_caminho: String,
    #[serde(default)]
    mesmo_site_aceito: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn trocar_endereco(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(trocar_endereco_impl(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn trocar_endereco_impl(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ator = exigir_admin_completo(srv, ident).await?;
    exigir_acao(cab)?;
    let chave_idem = exigir_chave_idempotencia(cab)?;
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| ErroApi::novo(503, "sistema.indisponivel", "Núcleo indisponível.", true))?;
    let c: CorpoTrocarEndereco = json_corpo(corpo)?;
    let portal = c
        .portal
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if portal.is_empty() {
        return Err(ErroApi::novo(
            400,
            "endereco.portal_obrigatorio",
            "Informe o domínio do portal.",
            false,
        ));
    }
    let alvo = json!({ "portal": portal });
    let _prova = exigir_nivel3(
        srv,
        nucleo,
        &ator,
        cred,
        "instalacao.trocar_endereco",
        &alvo,
        c.desafio_id.as_deref(),
    )
    .await?;
    let hash_corpo = util::sha256_hex(corpo);
    let modo_hosp = c.modo_hospedagem.trim().to_ascii_lowercase();
    let apps = c.apps.trim().to_ascii_lowercase();
    let publicados = c.publicados.trim().to_ascii_lowercase();
    let host_caminho = c.host_caminho.trim().to_ascii_lowercase();
    let mesmo_site = c.mesmo_site_aceito;
    com_idempotencia(
        srv,
        &ator.pessoa,
        "PUT",
        ROTA_ENDERECO,
        &chave_idem,
        &hash_corpo,
        || async {
            let modo = if modo_hosp == "caminho" || !host_caminho.is_empty() {
                let h = if host_caminho.is_empty() {
                    portal.as_str()
                } else {
                    host_caminho.as_str()
                };
                ModoHospedagemOperador::Caminho { host: h }
            } else {
                let a = if apps.is_empty() {
                    portal.as_str()
                } else {
                    apps.as_str()
                };
                ModoHospedagemOperador::Subdominio {
                    apps: a,
                    publicados: publicados.as_str(),
                }
            };
            let res = configurar_hospedagem_pelo_operador(
                nucleo,
                &ator.pessoa,
                &portal,
                modo,
                mesmo_site,
                &srv.cfg.cadernos.borda.hosts_webhook_normalizados(),
                false,
            )
            .await?;
            Ok(ok_json(json!({
                "ok": true,
                "hospedagem": res,
                "aviso": "Domínios salvos e recarregados na hospedagem. Se mudou o host do portal, atualize também origens_permitidas em servico.toml e o túnel/DNS na borda.",
            })))
        },
    )
    .await
}

// ------------------------------------------------------------ GET /config/atualizacoes

async fn atualizacoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    resposta(atualizacoes_impl(&srv, &ident).await)
}

/// Linha `atualizacao_estado` (sem `feed_url` nem `etag`, que não saem na resposta): canal,
/// versão e seq atuais, maior seq vista, anterior (versão, seq), disponível (versão, seq), notas,
/// rollback, ciclo, última verificação, última troca.
type LinhaEstado = (
    String,
    String,
    i64,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    String,
    i64,
    String,
    Option<i64>,
    Option<i64>,
);

async fn ler_estado(pool: &SqlitePool) -> Result<Option<LinhaEstado>, ErroApi> {
    sqlx::query_as(
        "SELECT canal, versao_atual, versao_seq_atual, maior_versao_seq_vista, versao_anterior, \
                versao_seq_anterior, versao_disponivel, versao_seq_disponivel, \
                changelog_disponivel_sanitizado, rollback_disponivel, estado_ciclo, \
                ultima_verificacao_em, ultima_troca_em \
           FROM atualizacao_estado WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sqlx("ler atualizacao_estado", e))
}

type LinhaQuarentena = (String, i64, String, i64);
type LinhaComponente = (
    String,
    String,
    Option<String>,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    Option<i64>,
);
type LinhaNo = (String, String, i64, i64);
type LinhaHistorico = (String, String, String, String, String, i64, Option<i64>);

async fn atualizacoes_impl(srv: &Srv, ident: &Identidade) -> Result<Response, ErroApi> {
    exigir_admin_completo(srv, ident).await?;
    let pool = srv.banco.pool_nucleo();
    let cfg = &srv.cfg.cadernos.c8_instalacao;
    let linha = ler_estado(pool).await?;
    let (estado, seq_atual, disponivel) = match &linha {
        Some((
            canal,
            versao_atual,
            seq_atual,
            maior_seq,
            versao_anterior,
            seq_anterior,
            versao_disponivel,
            seq_disponivel,
            notas,
            rollback,
            ciclo,
            ultima_verificacao,
            ultima_troca,
        )) => {
            let seq_atual = *seq_atual;
            let disponivel = match (versao_disponivel, *seq_disponivel) {
                (Some(v), Some(s))
                    if s > seq_atual
                        && s > VERSAO_SEQ_BINARIO
                        && !versao_disponivel_ja_no_ar(v) =>
                {
                    let sinais = serde_json::to_value(detectar_sinais_m73(notas))
                        .unwrap_or_else(|_| json!([]));
                    json!({
                        "versao": v,
                        "versao_seq": s,
                        "notas": notas,
                        "sinais": sinais,
                    })
                }
                _ => Value::Null,
            };
            (
                json!({
                    "registrado": true,
                    "canal": canal,
                    "versao_atual": versao_atual,
                    "versao_seq_atual": seq_atual,
                    "maior_versao_seq_vista": maior_seq,
                    "versao_anterior": versao_anterior,
                    "versao_seq_anterior": seq_anterior,
                    "rollback_disponivel": *rollback == 1,
                    "estado_ciclo": ciclo,
                    "ultima_verificacao_em": ultima_verificacao,
                    "ultima_troca_em": ultima_troca,
                }),
                seq_atual,
                disponivel,
            )
        }
        None => (
            json!({
                "registrado": false,
                "canal": cfg.canal_atualizacao().como_str(),
                "versao_atual": VERSAO_BINARIO,
                "versao_seq_atual": VERSAO_SEQ_BINARIO,
                "maior_versao_seq_vista": VERSAO_SEQ_BINARIO,
                "versao_anterior": Value::Null,
                "versao_seq_anterior": Value::Null,
                "rollback_disponivel": false,
                "estado_ciclo": "estavel",
                "ultima_verificacao_em": Value::Null,
                "ultima_troca_em": Value::Null,
            }),
            VERSAO_SEQ_BINARIO,
            Value::Null,
        ),
    };

    let quarentena: Vec<LinhaQuarentena> = sqlx::query_as(
        "SELECT versao, versao_seq, motivo, bloqueada_em FROM atualizacao_quarentena \
          WHERE ativa = 1 ORDER BY versao_seq DESC LIMIT 50",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sqlx("ler atualizacao_quarentena", e))?;
    let quarentena: Vec<Value> = quarentena
        .into_iter()
        .map(|(versao, seq, motivo, em)| {
            json!({ "versao": versao, "versao_seq": seq, "motivo": motivo, "bloqueada_em": em })
        })
        .collect();

    let componentes: Vec<LinhaComponente> = sqlx::query_as(
        "SELECT componente_chave, papel_binario, no_id, usuario_so, versao_rodando, \
                versao_seq_rodando, turnos_ativos, terminais_abertos, scripts_ativos, prazo_drenagem_em \
           FROM atualizacao_componentes_estado WHERE reinicio_pendente = 1 \
          ORDER BY prazo_drenagem_em LIMIT 200",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sqlx("ler atualizacao_componentes_estado", e))?;
    let componentes: Vec<Value> = componentes
        .into_iter()
        .map(
            |(chave, papel, no, usuario, versao, seq, turnos, terminais, scripts, prazo)| {
                json!({
                    "componente_chave": chave,
                    "papel_binario": papel,
                    "no_id": no,
                    "usuario_so": usuario,
                    "versao_rodando": versao,
                    "versao_seq_rodando": seq,
                    "turnos_ativos": turnos,
                    "terminais_abertos": terminais,
                    "scripts_ativos": scripts,
                    "prazo_drenagem_em": prazo,
                })
            },
        )
        .collect();

    // Por nó, a versão mais antiga que ainda roda nele (o SQLite devolve a linha do MIN).
    let nos: Vec<LinhaNo> = sqlx::query_as(
        "SELECT no_id, versao_rodando, MIN(versao_seq_rodando), COUNT(*) \
           FROM atualizacao_componentes_estado WHERE no_id IS NOT NULL \
          GROUP BY no_id ORDER BY no_id LIMIT 200",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sqlx("ler versões dos nós", e))?;
    let nos: Vec<Value> = nos
        .into_iter()
        .map(|(no, versao, seq, componentes)| {
            json!({
                "no_id": no,
                "versao": versao,
                "versao_seq": seq,
                "componentes": componentes,
                "sincronizado": seq >= seq_atual,
            })
        })
        .collect();

    let trocas: Vec<LinhaHistorico> = sqlx::query_as(
        "SELECT id, modo, versao_origem, versao_alvo, estado, iniciada_em, concluida_em \
           FROM atualizacao_historico ORDER BY iniciada_em DESC LIMIT 10",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sqlx("ler atualizacao_historico", e))?;
    let mut trocas: Vec<Value> = trocas
        .into_iter()
        .map(|(id, modo, origem, alvo, estado, iniciada, concluida)| {
            json!({
                "id": id,
                "modo": modo,
                "versao_origem": origem,
                "versao_alvo": alvo,
                "estado": estado,
                "iniciada_em": iniciada,
                "concluida_em": concluida,
            })
        })
        .collect();
    for item in ler_historico_fonte(srv).await {
        trocas.push(json!({
            "id": item.id,
            "modo": item.modo,
            "versao_origem": item.versao_origem,
            "versao_alvo": item.versao_alvo,
            "estado": item.estado,
            "iniciada_em": item.iniciada_em,
            "concluida_em": item.concluida_em,
        }));
    }
    trocas.sort_by(|a, b| {
        let ta = a["iniciada_em"].as_i64().unwrap_or(0);
        let tb = b["iniciada_em"].as_i64().unwrap_or(0);
        tb.cmp(&ta)
    });
    trocas.truncate(10);

    let modo_verif = cfg.modo_verificacao();
    let aplicador_pronto = localizar_gatilho_atualizacao(cfg).is_some()
        || localizar_script_atualizacao(cfg).is_some();
    let fonte_info = if modo_verif == ModoVerificacao::CodigoFonte {
        json!({
            "repo_dir": cfg
                .repo_dir_efetivo()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            "remoto": cfg.repo_remoto.trim(),
            "branch": cfg.repo_branch.trim(),
            "gatilho_ativo": localizar_gatilho_atualizacao(cfg).is_some(),
            "script_ativo": localizar_script_atualizacao(cfg).is_some(),
        })
    } else {
        Value::Null
    };

    let ultimo_erro_verificacao = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT resultado, detalhe, em FROM atualizacao_auditoria_ext \
          WHERE subsistema = 'atualizacao' AND acao = 'verificar' AND resultado != 'ok' \
          ORDER BY em DESC LIMIT 1",
    )
    .fetch_optional(srv.banco.pool_eventos())
    .await
    .ok()
    .flatten()
    .map(|(res, det, em)| json!({ "resultado": res, "detalhe": det, "em": em }))
    .unwrap_or(Value::Null);

    let mut corpo = json!({
        "ok": true,
        "estado": estado,
        "versao_binario": VERSAO_BINARIO,
        "build_sha": BUILD_SHA,
        "versao_seq_binario": VERSAO_SEQ_BINARIO,
        "verificacao_configurada": modo_verif != ModoVerificacao::NaoConfigurada,
        "modo_atualizacao": modo_verif.como_str(),
        "aplicador_pronto": aplicador_pronto,
        "fonte_configurada": fonte_info,
        "disponivel": disponivel,
        "ultimo_erro_verificacao": ultimo_erro_verificacao,
        "quarentena": quarentena,
        "componentes_drenando": componentes,
        "nos_versoes": nos,
        "ultimas_trocas": trocas,
    });
    let etag = etag_de(&corpo);
    corpo["etag"] = Value::String(etag);
    Ok(ok_json(corpo))
}

// ------------------------------------------------------------ POST /config/atualizacoes/verificar

/// Corpo de `verificar`: vazio (`{}`). O canal vem da configuração (C8-15: a troca de canal é o
/// `PUT .../canal` com Nível 3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoVerificar {}

async fn verificar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    match verificar_impl(&srv, &ident, &cred, &cab, &corpo).await {
        Ok(r) => r,
        Err(e) if e.status == 429 => com_retry_after(e),
        Err(e) => e.into_response(),
    }
}

/// `429` no envelope S-44 com `Retry-After` (o prazo vai também em `detalhes.retry_after_s`).
fn com_retry_after(e: ErroApi) -> Response {
    let espera = e
        .detalhes
        .as_ref()
        .and_then(|d| d.get("retry_after_s"))
        .and_then(Value::as_i64)
        .unwrap_or(3_600)
        .max(1);
    let mut r = e.into_response();
    if let Ok(v) = HeaderValue::from_str(&espera.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

async fn verificar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ator = exigir_admin_completo(srv, ident).await?;
    exigir_acao(cab)?;
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não pode pedir verificação.",
        ));
    }
    let _: CorpoVerificar = json_corpo(corpo)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let cfg = &srv.cfg.cadernos.c8_instalacao;
    let resumo = util::sha256_hex(corpo);
    match cfg.modo_verificacao() {
        ModoVerificacao::NaoConfigurada => {
            let faltando = cfg.faltando();
            Err(ErroApi::novo(
                503,
                "atualizacao.nao_configurada",
                "A verificação de atualizações ainda não foi configurada nesta instalação.",
                false,
            )
            .com_detalhes(json!({ "faltando": faltando })))
        }
        ModoVerificacao::FeedAssinado => {
            let chaves = chaves_pinadas(cfg).map_err(erro_p11)?;
            com_idempotencia(
                srv,
                &ator.pessoa,
                "POST",
                ROTA_VERIFICAR,
                &chave,
                &resumo,
                || verificar_efeito(srv, &ator, chaves),
            )
            .await
        }
        ModoVerificacao::CodigoFonte => {
            com_idempotencia(
                srv,
                &ator.pessoa,
                "POST",
                ROTA_VERIFICAR,
                &chave,
                &resumo,
                || verificar_fonte_efeito(srv, &ator),
            )
            .await
        }
    }
}

/// Cota de verificações por instalação (chave: a pasta de dados): as buscas que terminaram na
/// última hora e o horário da última busca que falhou.
#[derive(Default)]
struct Cota {
    baixadas: VecDeque<i64>,
    ultima_falha: Option<i64>,
}

static VERIFICACOES: LazyLock<Mutex<HashMap<PathBuf, Cota>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn limite_excedido(espera: i64, motivo: &str) -> ErroApi {
    ErroApi::novo(
        429,
        "acesso.limite_excedido",
        "Verificações demais; tente mais tarde.",
        true,
    )
    .com_detalhes(json!({ "retry_after_s": espera.max(1), "motivo": motivo }))
}

/// Reserva uma vaga antes de buscar o feed: `429` quando as 6 da hora já foram usadas
/// (`motivo: cota_hora`) ou quando a última busca falhou há menos de `intervalo_falha` segundos
/// (`motivo: intervalo_apos_falha`).
fn reservar_vaga(pasta: &Path, agora: i64, intervalo_falha: i64) -> Result<(), ErroApi> {
    let mut mapa = travar(&VERIFICACOES);
    let cota = mapa.entry(pasta.to_path_buf()).or_default();
    while cota.baixadas.front().is_some_and(|t| *t <= agora - 3_600) {
        cota.baixadas.pop_front();
    }
    if cota.baixadas.len() >= VERIFICACOES_POR_HORA {
        let espera = cota.baixadas.front().map_or(3_600, |t| t + 3_600 - agora);
        return Err(limite_excedido(espera, "cota_hora"));
    }
    if let Some(f) = cota.ultima_falha
        && agora < f + intervalo_falha
    {
        return Err(limite_excedido(
            f + intervalo_falha - agora,
            "intervalo_apos_falha",
        ));
    }
    cota.baixadas.push_back(agora);
    Ok(())
}

/// A busca falhou: devolve a vaga reservada (não conta nas 6/h) e marca a falha.
fn devolver_vaga(pasta: &Path, agora: i64) {
    let mut mapa = travar(&VERIFICACOES);
    let cota = mapa.entry(pasta.to_path_buf()).or_default();
    if let Some(i) = cota.baixadas.iter().rposition(|t| *t == agora) {
        cota.baixadas.remove(i);
    }
    cota.ultima_falha = Some(agora);
}

/// Esquema, host e porta de uma URL (para conferir que manifesto e `.minisig` vieram da mesma
/// origem depois dos redirecionamentos).
fn origem_de(url: &str) -> Option<(EsquemaHttp, String, u16)> {
    let v = validar_url_sintaxe(url).ok()?;
    Some((v.esquema, v.host.to_ascii_lowercase(), v.porta))
}

fn mesma_origem_https(a: &str, b: &str) -> bool {
    match (origem_de(a), origem_de(b)) {
        (Some(x), Some(y)) => x.0 == EsquemaHttp::Https && x == y,
        _ => false,
    }
}

/// Recusa do domínio P11 (`"<codigo>: <texto>"`) → S-44 com mensagem fixa por código (o texto do
/// domínio pode trazer erro de SQLite; não sai na resposta).
fn erro_p11(r: Recusa) -> ErroApi {
    let codigo = r
        .mensagem
        .split_once(':')
        .map_or(r.mensagem.as_str(), |(c, _)| c)
        .trim();
    let (status, mensagem, pode_repetir) = match codigo {
        "atualizacao.assinatura_invalida" => (422, "A assinatura do manifesto não confere.", false),
        "atualizacao.chave_revogada" => {
            (422, "O manifesto foi assinado por chave revogada.", false)
        }
        "atualizacao.manifesto_expirado" => {
            (422, "O manifesto está vencido ou datado no futuro.", false)
        }
        "atualizacao.alvo_incompativel" => (
            422,
            "O manifesto não serve para esta instalação (alvo, canal, contrato ou banco).",
            false,
        ),
        "atualizacao.tamanho_excedido" => (422, "O manifesto ou o pacote passa do teto.", false),
        "atualizacao.checksum_invalido" => {
            (422, "Um artefato do manifesto está fora da forma.", true)
        }
        "atualizacao.downgrade_recusado" => (
            409,
            "O feed oferece versão menor que a instalada ou que a maior já vista.",
            false,
        ),
        "atualizacao.versao_em_quarentena" => {
            (409, "A versão oferecida está em quarentena.", false)
        }
        "atualizacao.feed_url_invalida" => (
            422,
            "O endereço do feed foi recusado pela guarda de rede.",
            false,
        ),
        "atualizacao.nao_configurada" => (
            503,
            "A verificação de atualizações ainda não foi configurada nesta instalação.",
            false,
        ),
        _ => {
            return ErroApi::interno(&format!("c8 verificar: {} {}", r.status, r.mensagem));
        }
    };
    ErroApi::novo(status, codigo, mensagem, pode_repetir)
}

/// Falha ao buscar o feed: destino recusado pela guarda R12 (`400`) → `422 atualizacao.feed_url_invalida`;
/// corpo acima do teto (`413`) → `422 atualizacao.tamanho_excedido`; o resto → `502 atualizacao.feed_indisponivel`.
fn erro_transporte(r: Recusa) -> ErroApi {
    match r.status {
        400 => erro_p11(Recusa::nova(422, "atualizacao.feed_url_invalida")),
        413 => erro_p11(Recusa::nova(422, "atualizacao.tamanho_excedido")),
        _ => ErroApi::novo(
            502,
            "atualizacao.feed_indisponivel",
            "O feed de atualizações não respondeu como esperado.",
            true,
        ),
    }
}

/// Alvo deste host (C8-09). Fora dos alvos do servidor → `422 atualizacao.alvo_incompativel`.
fn alvo_do_host() -> Result<AlvoRelease, Recusa> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok(AlvoRelease::LinuxX86_64Base),
        ("linux", "aarch64") => Ok(AlvoRelease::LinuxAarch64Base),
        ("windows", "x86_64") => Ok(AlvoRelease::WindowsX86_64Desktop),
        _ => Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: plataforma sem alvo de release",
        )),
    }
}

fn compatibilidade(canal: CanalAtualizacao) -> Result<CompatibilidadeHost, Recusa> {
    let contrato_min = crate::VERSOES.iter().copied().min().unwrap_or(1);
    let contrato_max = crate::VERSOES.iter().copied().max().unwrap_or(1);
    Ok(CompatibilidadeHost {
        alvo_esperado: alvo_do_host()?,
        canal_esperado: canal,
        contrato_motor_suportado_min: contrato_min,
        contrato_motor_suportado_max: contrato_max,
        migracao_nucleo_atual: VERSAO_ESQUEMA_NUCLEO,
        migracao_eventos_atual: VERSAO_ESQUEMA_EVENTOS,
    })
}

/// O que a verificação achou.
enum Achado {
    /// O feed oferece a versão instalada.
    SemNovidade,
    /// O feed oferece versão nova, já registrada em `atualizacao_estado`.
    Nova(Box<ManifestoRelease>, String),
}

fn erro_banco(oque: &str, e: sqlx::Error) -> Recusa {
    Recusa::erro_interno(format!("{oque}: {e}"))
}

fn chave_revogada_recusa(key_id: &str) -> Recusa {
    Recusa::nova(
        422,
        format!("atualizacao.chave_revogada: key_id {key_id} consta na lista de revogação"),
    )
}

const SQL_CHAVE_REVOGADA: &str =
    "SELECT 1 FROM atualizacao_chaves_revogadas WHERE lower(key_id) = ?1 LIMIT 1";

/// A chave consta em `atualizacao_chaves_revogadas` (como o domínio: `lower(key_id)`), lida do
/// pool. Duas funções concretas (pool e conexão) no lugar de uma genérica em `Executor`: a
/// genérica deixa o futuro de `conferir_e_registrar` fora do `Send` que o `tokio::spawn` pede.
async fn chave_revogada_no_pool(pool: &sqlx::SqlitePool, key_id: &str) -> Result<bool, Recusa> {
    let r: Option<(i64,)> = sqlx::query_as(SQL_CHAVE_REVOGADA)
        .bind(key_id.to_ascii_lowercase())
        .fetch_optional(pool)
        .await
        .map_err(|e| erro_banco("consultar revogação", e))?;
    Ok(r.is_some())
}

/// A mesma consulta dentro da transação aberta.
async fn chave_revogada_na_conexao(
    conexao: &mut sqlx::SqliteConnection,
    key_id: &str,
) -> Result<bool, Recusa> {
    let r: Option<(i64,)> = sqlx::query_as(SQL_CHAVE_REVOGADA)
        .bind(key_id.to_ascii_lowercase())
        .fetch_optional(conexao)
        .await
        .map_err(|e| erro_banco("consultar revogação", e))?;
    Ok(r.is_some())
}

/// Dentro da transação: cria a linha `atualizacao_estado` com a versão deste binário (se não
/// houver), sobe a linha se o binário for mais novo (troca feita fora do ajudante; o gatilho do
/// P11 recusa descer) e acompanha feed e canal da configuração. Devolve a `versao_seq_atual`.
async fn preparar_estado(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    cfg: &ConfigC8Instalacao,
    canal: CanalAtualizacao,
    agora: i64,
) -> Result<i64, Recusa> {
    sqlx::query(
        "INSERT INTO atualizacao_estado (
            id, canal, feed_url, versao_atual, versao_seq_atual, maior_versao_seq_vista,
            rollback_disponivel, estado_ciclo, atualizado_em, etag
         ) VALUES (1, ?1, ?2, ?3, ?4, ?4, 0, 'estavel', ?5, ?6)
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(canal.como_str())
    .bind(&cfg.feed_url)
    .bind(VERSAO_BINARIO)
    .bind(VERSAO_SEQ_BINARIO)
    .bind(agora)
    .bind(format!("v{VERSAO_SEQ_BINARIO}-{agora}"))
    .execute(&mut **tx)
    .await
    .map_err(|e| erro_banco("inicializar atualizacao_estado", e))?;
    sqlx::query(
        "UPDATE atualizacao_estado \
            SET versao_atual = ?1, versao_seq_atual = ?2, \
                maior_versao_seq_vista = MAX(maior_versao_seq_vista, ?2), atualizado_em = ?3 \
          WHERE id = 1 AND versao_seq_atual < ?2",
    )
    .bind(VERSAO_BINARIO)
    .bind(VERSAO_SEQ_BINARIO)
    .bind(agora)
    .execute(&mut **tx)
    .await
    .map_err(|e| erro_banco("sincronizar versão", e))?;
    sqlx::query(
        "UPDATE atualizacao_estado SET feed_url = ?1, canal = ?2, atualizado_em = ?3 \
          WHERE id = 1 AND (feed_url != ?1 OR canal != ?2)",
    )
    .bind(&cfg.feed_url)
    .bind(canal.como_str())
    .bind(agora)
    .execute(&mut **tx)
    .await
    .map_err(|e| erro_banco("sincronizar feed", e))?;
    let (seq,): (i64,) =
        sqlx::query_as("SELECT versao_seq_atual FROM atualizacao_estado WHERE id = 1")
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| erro_banco("ler atualizacao_estado", e))?;
    Ok(seq)
}

/// Parte de banco da verificação, numa tarefa própria (a transação não fica pela metade se o
/// pedido HTTP for cancelado). **Nada grava antes da assinatura:**
///
/// 1. Só leitura: assinatura Minisign sobre os bytes crus, comentário confiável, janela temporal,
///    canal/alvo/contrato/banco e chave assinante fora da lista de revogação. Qualquer recusa aqui
///    deixa `atualizacao_estado` como estava (inclusive sem linha).
/// 2. Transação: cria/sincroniza a linha de estado.
///    - Versão do feed diferente da instalada: confirma e segue para
///      `validar_manifesto_com_banco` (revogações, anti-downgrade contra a instalada e a maior já
///      vista, quarentena, `versao_disponivel`).
///    - Mesma versão: grava as revogações que o manifesto declara, recusa se a própria chave
///      assinante foi revogada por ele (`422 atualizacao.chave_revogada`, revogações gravadas) e
///      limpa `versao_disponivel`/`changelog_disponivel_sanitizado` de uma verificação anterior.
async fn conferir_e_registrar(
    repo: RepositorioAtualizacaoP11,
    cfg: ConfigC8Instalacao,
    chaves: ChavesPublicasPinadas,
    manifesto: Vec<u8>,
    minisig: String,
    agora: i64,
) -> Result<Achado, Recusa> {
    let canal = cfg.canal_atualizacao();
    let host = compatibilidade(canal)?;
    let verificador = VerificadorMinisignEd;

    // 1. Só leitura.
    let (m, key_id, _) =
        verificar_manifesto_assinado_offline(&manifesto, &minisig, &chaves, &verificador)?;
    validar_janela_temporal(&m, agora)?;
    selecionar_artefato_compativel(&m, &host)?;
    if chave_revogada_no_pool(&repo.nucleo, &key_id).await? {
        return Err(chave_revogada_recusa(&key_id));
    }

    // 2. Estado.
    let mut tx = repo
        .nucleo
        .begin()
        .await
        .map_err(|e| erro_banco("abrir transação", e))?;
    let seq_atual = preparar_estado(&mut tx, &cfg, canal, agora).await?;

    if m.versao_seq != seq_atual {
        tx.commit()
            .await
            .map_err(|e| erro_banco("confirmar estado", e))?;
        let r = repo
            .validar_manifesto_com_banco(&manifesto, &minisig, &chaves, &verificador, &host, agora)
            .await?;
        return Ok(Achado::Nova(Box::new(r.manifesto), r.minisign_key_id));
    }

    let revogadas: Vec<String> = m
        .chaves_revogadas
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();
    for rev in revogadas {
        sqlx::query(
            "INSERT INTO atualizacao_chaves_revogadas (key_id, motivo, origem, revogada_em) \
             VALUES (?1, 'revogada pelo manifesto assinado', 'manifesto', ?2) \
             ON CONFLICT(key_id) DO NOTHING",
        )
        .bind(rev)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_banco("gravar chave revogada", e))?;
    }
    if chave_revogada_na_conexao(&mut tx, &key_id).await? {
        tx.commit()
            .await
            .map_err(|e| erro_banco("confirmar revogações", e))?;
        return Err(chave_revogada_recusa(&key_id));
    }
    sqlx::query(
        "UPDATE atualizacao_estado \
            SET versao_disponivel = NULL, versao_seq_disponivel = NULL, \
                changelog_disponivel_sanitizado = '', ultima_verificacao_em = ?1, atualizado_em = ?1 \
          WHERE id = 1",
    )
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_banco("registrar verificação", e))?;
    tx.commit()
        .await
        .map_err(|e| erro_banco("confirmar verificação", e))?;
    Ok(Achado::SemNovidade)
}

async fn auditar(
    repo: &RepositorioAtualizacaoP11,
    ator: &Ator,
    alvo: &str,
    resultado: &str,
    detalhe: &str,
    agora: i64,
) {
    let reg = RegistroAuditoriaExt {
        subsistema: "atualizacao".to_owned(),
        acao: "verificar".to_owned(),
        ator: ator.pessoa.clone(),
        alvo: alvo.to_owned(),
        resultado: resultado.to_owned(),
        detalhe: detalhe.to_owned(),
        em: agora,
    };
    if let Err(e) = repo.registrar_auditoria_ext(&reg).await {
        util::registrar(&format!(
            "c8 verificar: auditoria não gravada: {}",
            e.mensagem
        ));
    }
}

async fn verificar_efeito(
    srv: &Srv,
    ator: &Ator,
    chaves: ChavesPublicasPinadas,
) -> Result<Response, ErroApi> {
    let agora = util::agora_unix();
    let cfg = srv.cfg.cadernos.c8_instalacao.clone();
    let pasta = srv.cfg.pasta_dados.as_path();
    reservar_vaga(pasta, agora, cfg.intervalo_apos_falha_s)?;
    let repo = RepositorioAtualizacaoP11::novo(
        srv.banco.pool_nucleo().clone(),
        srv.banco.pool_eventos().clone(),
    );
    let feed = match validar_feed_url_sintaxe_estrita(&cfg.feed_url) {
        Ok(f) => f,
        Err(_) => {
            devolver_vaga(pasta, agora);
            return Err(erro_p11(Recusa::nova(422, "atualizacao.feed_url_invalida")));
        }
    };
    let url_manifesto = feed.url.to_string();
    let url_minisig = format!("{url_manifesto}.minisig");
    let transporte: Arc<dyn TransporteFeedAtualizacao> = match &cfg.transporte_feed {
        Some(t) => Arc::clone(&t.0),
        None => Arc::clone(&TRANSPORTE_PADRAO),
    };

    // Busca: falha aqui devolve a vaga (não gasta a cota de 6/h) e marca o intervalo mínimo.
    let baixado = async {
        let manifesto = transporte
            .buscar(&url_manifesto, MAX_MANIFESTO_BYTES)
            .await
            .map_err(erro_transporte)?;
        let minisig = transporte
            .buscar(&url_minisig, MAX_MINISIG_BYTES)
            .await
            .map_err(erro_transporte)?;
        Ok::<_, ErroApi>((manifesto, minisig))
    }
    .await;
    let (manifesto, minisig) = match baixado {
        Ok(b) => b,
        Err(e) => {
            devolver_vaga(pasta, agora);
            auditar(&repo, ator, "", "erro", &e.codigo, agora).await;
            return Err(e);
        }
    };
    // Manifesto e assinatura da mesma origem (esquema, host e porta finais), senão nada se
    // interpreta.
    let minisig = if mesma_origem_https(&manifesto.url_final, &minisig.url_final) {
        String::from_utf8(minisig.corpo)
            .map_err(|_| erro_p11(assinatura_invalida(".minisig não é UTF-8")))
    } else {
        Err(erro_p11(Recusa::nova(422, "atualizacao.feed_url_invalida")))
    };
    let minisig = match minisig {
        Ok(m) => m,
        Err(e) => {
            auditar(&repo, ator, "", "recusado", &e.codigo, agora).await;
            return Err(e);
        }
    };
    let manifesto = manifesto.corpo;

    // Tarefa à parte (o `BEGIN IMMEDIATE` do domínio P11 não aguenta cancelamento do pedido).
    // Vai por `spawn_blocking` + `block_on`: o futuro de `conferir_e_registrar` segura transação
    // do sqlx por cima de `await`, e o `tokio::spawn` exigiria dele um `Send` "para todo
    // lifetime" que o compilador não consegue provar; o `block_on` não pede `Send` do futuro.
    let fio = tokio::runtime::Handle::current();
    let repo_tarefa = repo.clone();
    let tarefa = tokio::task::spawn_blocking(move || {
        fio.block_on(conferir_e_registrar(
            repo_tarefa,
            cfg,
            chaves,
            manifesto,
            minisig,
            agora,
        ))
    });
    let achado = tarefa
        .await
        .map_err(|_| ErroApi::interno("c8 verificar: tarefa interrompida"))?;
    match achado {
        Ok(Achado::SemNovidade) => {
            auditar(&repo, ator, VERSAO_BINARIO, "ok", "sem_novidade", agora).await;
            Ok(ok_json(json!({
                "ok": true,
                "ha_atualizacao": false,
                "disponivel": Value::Null,
                "verificado_em": agora,
            })))
        }
        Ok(Achado::Nova(m, key_id)) => {
            auditar(&repo, ator, &m.versao, "ok", "ha_atualizacao", agora).await;
            Ok(ok_json(json!({
                "ok": true,
                "ha_atualizacao": true,
                "disponivel": {
                    "versao": m.versao,
                    "versao_seq": m.versao_seq,
                    "canal": m.canal.como_str(),
                    "publicado_em": m.publicado_em,
                    "expira_em": m.expira_em,
                    "notas": nucleo_redesenho::atualizacao_p11::manifesto::sanitizar_notas_resumo(
                        &m.notas_resumo
                    ),
                    "chave_id": key_id,
                },
                "verificado_em": agora,
            })))
        }
        Err(r) => {
            let e = erro_p11(r);
            let resultado = if e.status >= 500 { "erro" } else { "recusado" };
            auditar(&repo, ator, "", resultado, &e.codigo, agora).await;
            Err(e)
        }
    }
}

// ------------------------------------------------------------ Modo código-fonte (Git local, sem GitHub pago)

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistroTrocaFonte {
    id: String,
    modo: String,
    versao_origem: String,
    versao_alvo: String,
    estado: String,
    iniciada_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    concluida_em: Option<i64>,
}

fn shas_batem(a: &str, b: &str) -> bool {
    let la = a.trim().to_ascii_lowercase();
    let lb = b.trim().to_ascii_lowercase();
    if la.len() < 7 || lb.len() < 7 {
        return false;
    }
    la.starts_with(&lb) || lb.starts_with(&la)
}

fn versao_disponivel_ja_no_ar(versao_disp: &str) -> bool {
    let Some((_, sufixo)) = versao_disp.split_once('+') else {
        return false;
    };
    BUILD_SHA != "dev" && shas_batem(BUILD_SHA, sufixo)
}

fn url_feed_compat_de_remoto(url_opt: Option<&str>) -> String {
    if let Some(u) = url_opt.map(str::trim)
        && u.starts_with("https://")
        && !u.contains('@')
        && u.len() <= 512
        && !u.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return u.to_owned();
    }
    URL_FEED_FONTE_PADRAO.to_owned()
}

fn limpar_sha_curto(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.chars().take(12).collect())
    } else {
        None
    }
}

async fn rodar_git(repo_dir: &Path, args: &[&str]) -> Result<String, Recusa> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("-C")
        .arg(repo_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let out = tokio::time::timeout(std::time::Duration::from_secs(PRAZO_GIT_S), cmd.output())
        .await
        .map_err(|_| Recusa::nova(502, "atualizacao.fonte_indisponivel: tempo esgotado no git"))?
        .map_err(|e| Recusa::nova(502, format!("atualizacao.fonte_indisponivel: {e}")))?;
    if !out.status.success() {
        return Err(Recusa::nova(
            502,
            "atualizacao.fonte_indisponivel: git retornou erro",
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

struct VerificadorFonteReal;

impl VerificadorFonteGit for VerificadorFonteReal {
    fn verificar<'a>(
        &'a self,
        repo_dir: &'a Path,
        remoto: &'a str,
        branch: &'a str,
    ) -> FutFonte<'a> {
        Box::pin(async move {
            rodar_git(repo_dir, &["fetch", "--quiet", "--", remoto, branch]).await?;
            let local_raw = rodar_git(repo_dir, &["rev-parse", "--short", "HEAD"]).await?;
            let rem_raw = rodar_git(repo_dir, &["rev-parse", "--short", "FETCH_HEAD"]).await?;
            let sha_local = limpar_sha_curto(&local_raw)
                .ok_or_else(|| Recusa::nova(502, "atualizacao.fonte_indisponivel: HEAD inválido"))?;
            let sha_remoto = limpar_sha_curto(&rem_raw).ok_or_else(|| {
                Recusa::nova(502, "atualizacao.fonte_indisponivel: FETCH_HEAD inválido")
            })?;
            let count_raw = rodar_git(repo_dir, &["rev-list", "--count", "HEAD..FETCH_HEAD"])
                .await
                .unwrap_or_default();
            let commits_a_frente = count_raw.trim().parse::<usize>().unwrap_or(0);
            let notas = rodar_git(
                repo_dir,
                &["log", "--format=%h %s", "-n", "20", "HEAD..FETCH_HEAD"],
            )
            .await
            .unwrap_or_default();
            let url_remoto = if remoto.starts_with("https://") {
                Some(remoto.to_owned())
            } else {
                rodar_git(repo_dir, &["remote", "get-url", remoto])
                    .await
                    .ok()
                    .map(|s| s.trim().to_owned())
            };
            Ok(RespostaFonte {
                sha_local,
                sha_remoto,
                url_remoto,
                notas,
                commits_a_frente,
            })
        })
    }
}

static VERIFICADOR_FONTE_PADRAO: LazyLock<Arc<dyn VerificadorFonteGit>> =
    LazyLock::new(|| Arc::new(VerificadorFonteReal));

async fn ler_historico_fonte(srv: &Srv) -> Vec<RegistroTrocaFonte> {
    let Ok(Some(bruto)) = ler_empresa_config(srv, CHAVE_HIST_FONTE).await else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<RegistroTrocaFonte>>(&bruto).unwrap_or_default()
}

async fn gravar_historico_fonte(srv: &Srv, novo: RegistroTrocaFonte) {
    let pool = srv.banco.pool_nucleo();
    let Ok(mut tx) = pool.begin().await else {
        return;
    };
    let mut lista = ler_historico_fonte(srv).await;
    lista.insert(0, novo);
    lista.truncate(10);
    if let Ok(json_str) = serde_json::to_string(&lista)
        && gravar_empresa_config_tx(&mut tx, CHAVE_HIST_FONTE, &json_str)
            .await
            .is_ok()
    {
        let _ = tx.commit().await;
    }
}

async fn verificar_fonte_efeito(srv: &Srv, ator: &Ator) -> Result<Response, ErroApi> {
    let agora = util::agora_unix();
    let cfg = srv.cfg.cadernos.c8_instalacao.clone();
    let pasta = srv.cfg.pasta_dados.as_path();
    reservar_vaga(pasta, agora, cfg.intervalo_apos_falha_s)?;
    let repo = RepositorioAtualizacaoP11::novo(
        srv.banco.pool_nucleo().clone(),
        srv.banco.pool_eventos().clone(),
    );

    let repo_dir = cfg
        .repo_dir_efetivo()
        .unwrap_or_else(|| PathBuf::from("."));
    let verificador: Arc<dyn VerificadorFonteGit> = match &cfg.verificador_fonte {
        Some(v) => Arc::clone(&v.0),
        None => Arc::clone(&VERIFICADOR_FONTE_PADRAO),
    };
    let resp = match verificador
        .verificar(&repo_dir, cfg.repo_remoto.trim(), cfg.repo_branch.trim())
        .await
    {
        Ok(r) => r,
        Err(_) => {
            devolver_vaga(pasta, agora);
            auditar(&repo, ator, "", "erro", "atualizacao.fonte_indisponivel", agora).await;
            return Err(ErroApi::novo(
                502,
                "atualizacao.fonte_indisponivel",
                "Não foi possível consultar o repositório Git configurado agora.",
                true,
            ));
        }
    };

    let sha_rem = limpar_sha_curto(&resp.sha_remoto).ok_or_else(|| {
        devolver_vaga(pasta, agora);
        ErroApi::novo(
            502,
            "atualizacao.fonte_indisponivel",
            "O repositório Git devolveu um hash de commit inválido.",
            true,
        )
    })?;
    let ha_novidade = if BUILD_SHA != "dev" {
        !shas_batem(BUILD_SHA, &sha_rem)
    } else {
        resp.commits_a_frente > 0 || !shas_batem(&resp.sha_local, &sha_rem)
    };

    let canal = cfg.canal_atualizacao();
    let feed_compat = url_feed_compat_de_remoto(resp.url_remoto.as_deref());
    let pool = srv.banco.pool_nucleo();
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| erro_sqlx("abrir tx verificar fonte", e))?;
    sqlx::query(
        "INSERT INTO atualizacao_estado (
            id, canal, feed_url, versao_atual, versao_seq_atual, maior_versao_seq_vista,
            rollback_disponivel, estado_ciclo, atualizado_em, etag
         ) VALUES (1, ?1, ?2, ?3, ?4, ?4, 0, 'estavel', ?5, ?6)
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(canal.como_str())
    .bind(&feed_compat)
    .bind(VERSAO_BINARIO)
    .bind(VERSAO_SEQ_BINARIO)
    .bind(agora)
    .bind(format!("v{VERSAO_SEQ_BINARIO}-{agora}"))
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("inicializar atualizacao_estado fonte", e))?;

    let (seq_atual, maior_seq): (i64, i64) = sqlx::query_as(
        "SELECT versao_seq_atual, maior_versao_seq_vista FROM atualizacao_estado WHERE id = 1",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("ler seq atualizacao_estado fonte", e))?;

    if !ha_novidade {
        sqlx::query(
            "UPDATE atualizacao_estado \
                SET versao_disponivel = NULL, versao_seq_disponivel = NULL, \
                    changelog_disponivel_sanitizado = '', ultima_verificacao_em = ?1, \
                    atualizado_em = ?1 \
              WHERE id = 1",
        )
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sqlx("limpar disponivel fonte", e))?;
        tx.commit()
            .await
            .map_err(|e| erro_sqlx("commit verificar fonte", e))?;
        auditar(&repo, ator, &sha_rem, "ok", "sem_novidade_fonte", agora).await;
        return Ok(ok_json(json!({
            "ok": true,
            "modo": "fonte",
            "ha_atualizacao": false,
            "disponivel": Value::Null,
            "verificado_em": agora,
        })));
    }

    let alvo_versao = format!("{VERSAO_BINARIO}+{sha_rem}");
    let alvo_seq = seq_atual.max(VERSAO_SEQ_BINARIO).max(maior_seq) + 1;
    let notas_cru = if resp.notas.trim().is_empty() {
        format!("Commit {sha_rem} pronto em {}/{}", cfg.repo_remoto.trim(), cfg.repo_branch.trim())
    } else {
        resp.notas
    };
    let notas = nucleo_redesenho::atualizacao_p11::manifesto::sanitizar_notas_resumo(&notas_cru);

    sqlx::query(
        "UPDATE atualizacao_estado \
            SET feed_url = ?1, versao_disponivel = ?2, versao_seq_disponivel = ?3, \
                changelog_disponivel_sanitizado = ?4, ultima_verificacao_em = ?5, \
                atualizado_em = ?5 \
          WHERE id = 1",
    )
    .bind(&feed_compat)
    .bind(&alvo_versao)
    .bind(alvo_seq)
    .bind(&notas)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("gravar disponivel fonte", e))?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("commit disponivel fonte", e))?;

    auditar(&repo, ator, &alvo_versao, "ok", "ha_atualizacao_fonte", agora).await;
    Ok(ok_json(json!({
        "ok": true,
        "modo": "fonte",
        "ha_atualizacao": true,
        "disponivel": {
            "versao": alvo_versao,
            "versao_seq": alvo_seq,
            "canal": canal.como_str(),
            "notas": notas,
            "commits_a_frente": resp.commits_a_frente,
        },
        "verificado_em": agora,
    })))
}

// ------------------------------------------------------------ POST /config/atualizacoes/aplicar

static APLICACOES_EM_CURSO: LazyLock<Mutex<HashMap<PathBuf, i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn tentar_travar_aplicacao(pasta: &Path, agora: i64) -> bool {
    let mut mapa = travar(&APLICACOES_EM_CURSO);
    if let Some(&ts) = mapa.get(pasta)
        && agora.saturating_sub(ts) < TTL_TRAVA_APLICACAO_S
    {
        return false;
    }
    mapa.insert(pasta.to_path_buf(), agora);
    true
}

fn liberar_trava_aplicacao(pasta: &Path) {
    let mut mapa = travar(&APLICACOES_EM_CURSO);
    mapa.remove(pasta);
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CorpoAplicar {
    versao: Option<String>,
}

async fn aplicar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    match aplicar_impl(&srv, &ident, &cred, &cab, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

fn localizar_gatilho_atualizacao(cfg: &ConfigC8Instalacao) -> Option<PathBuf> {
    let raw = if !cfg.gatilho_atualizacao.trim().is_empty() {
        cfg.gatilho_atualizacao.trim().to_owned()
    } else {
        std::env::var("CORPPANE_ATUALIZAR_GATILHO").ok()?
    };
    let t = raw.trim();
    if t.is_empty() || validar_caminho_config("gatilho_atualizacao", t).is_err() {
        return None;
    }
    let p = PathBuf::from(t);
    let pai = p.parent()?;
    if pai.is_dir() { Some(p) } else { None }
}

fn localizar_script_atualizacao(cfg: &ConfigC8Instalacao) -> Option<PathBuf> {
    if !cfg.script_atualizacao.trim().is_empty() {
        let p = PathBuf::from(cfg.script_atualizacao.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(custom) = std::env::var("CORPPANE_ATUALIZAR_SCRIPT") {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let padrao = PathBuf::from("/opt/corppane/scripts/atualizar.sh");
    if padrao.is_file() {
        return Some(padrao);
    }
    if let Some(repo) = cfg.repo_dir_efetivo() {
        let da_fonte = repo.join("scripts").join("atualizar-da-fonte.sh");
        if da_fonte.is_file() {
            return Some(da_fonte);
        }
    }
    None
}

async fn aplicar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ator = exigir_admin_completo(srv, ident).await?;
    exigir_acao(cab)?;
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não pode aplicar atualizações.",
        ));
    }
    let pedido: CorpoAplicar = if corpo.iter().all(u8::is_ascii_whitespace) {
        CorpoAplicar::default()
    } else {
        json_corpo(corpo)?
    };
    let chave = exigir_chave_idempotencia(cab)?;
    let resumo = util::sha256_hex(corpo);
    let pessoa_ator = ator.pessoa.clone();
    com_idempotencia(srv, &pessoa_ator, "POST", ROTA_APLICAR, &chave, &resumo, || async move {
        let pool = srv.banco.pool_nucleo();
        let cfg = &srv.cfg.cadernos.c8_instalacao;
        let linha = ler_estado(pool).await?;
        let (versao_atual, seq_atual, disponivel, seq_disp) = match linha {
            Some((_, v_at, s_at, _, _, _, v_disp, s_disp, _, _, _, _, _)) => {
                (v_at, s_at, v_disp, s_disp)
            }
            None => (
                VERSAO_BINARIO.to_owned(),
                VERSAO_SEQ_BINARIO,
                None,
                None,
            ),
        };
        let (Some(alvo_versao), Some(alvo_seq)) = (disponivel, seq_disp) else {
            return Err(ErroApi::novo(
                409,
                "atualizacao.sem_novidade",
                "Nenhuma atualização disponível para aplicar; verifique novamente.",
                false,
            ));
        };
        if alvo_seq <= seq_atual
            || alvo_seq <= VERSAO_SEQ_BINARIO
            || versao_disponivel_ja_no_ar(&alvo_versao)
        {
            return Err(ErroApi::novo(
                409,
                "atualizacao.sem_novidade",
                "Este servidor já está na versão mais recente.",
                false,
            ));
        }
        if let Some(ref pedida) = pedido.versao
            && pedida.trim() != alvo_versao
        {
            return Err(ErroApi::novo(
                409,
                "atualizacao.versao_divergente",
                "A versão solicitada não confere com a última versão verificada.",
                true,
            ));
        }

        let agora = util::agora_unix();
        let repo = RepositorioAtualizacaoP11::novo(
            pool.clone(),
            srv.banco.pool_eventos().clone(),
        );
        auditar(&repo, &ator, &alvo_versao, "ok", "aplicar_solicitado", agora).await;

        let versao_origem_exib = if BUILD_SHA != "dev" {
            format!("{versao_atual}+{BUILD_SHA}")
        } else {
            versao_atual.clone()
        };

        if let Some(gatilho) = localizar_gatilho_atualizacao(cfg) {
            if !tentar_travar_aplicacao(&srv.cfg.pasta_dados, agora) {
                return Err(ErroApi::novo(
                    409,
                    "atualizacao.em_curso",
                    "Já existe uma atualização em andamento neste servidor.",
                    true,
                ));
            }
            let payload = json!({
                "versao_alvo": alvo_versao,
                "versao_origem": versao_origem_exib,
                "repo_dir": cfg.repo_dir_efetivo().map(|p| p.display().to_string()).unwrap_or_default(),
                "remoto": cfg.repo_remoto.trim(),
                "branch": cfg.repo_branch.trim(),
                "solicitado_por": ator.pessoa,
                "solicitado_em": agora,
            });
            let tmp = gatilho.with_extension("tmp");
            let gravar = std::fs::write(&tmp, payload.to_string().as_bytes())
                .and_then(|()| std::fs::rename(&tmp, &gatilho));
            if let Err(e) = gravar {
                let _ = std::fs::remove_file(&tmp);
                liberar_trava_aplicacao(&srv.cfg.pasta_dados);
                return Err(ErroApi::interno(&format!(
                    "c8 gravar gatilho de atualização: {e}"
                )));
            }
            gravar_historico_fonte(
                srv,
                RegistroTrocaFonte {
                    id: format!("fonte-{agora}"),
                    modo: "atualizar".to_owned(),
                    versao_origem: versao_origem_exib,
                    versao_alvo: alvo_versao.clone(),
                    estado: "iniciada".to_owned(),
                    iniciada_em: agora,
                    concluida_em: None,
                },
            )
            .await;
            return Ok((
                StatusCode::ACCEPTED,
                axum::Json(json!({
                    "ok": true,
                    "iniciada": true,
                    "modo": "gatilho_systemd",
                    "versao_atual": versao_atual,
                    "versao_alvo": alvo_versao,
                    "detalhe": "Atualização disparada em segundo plano pelo serviço dedicado do sistema (com backup e rollback automático).",
                })),
            )
                .into_response());
        }

        if let Some(script) = localizar_script_atualizacao(cfg) {
            if !tentar_travar_aplicacao(&srv.cfg.pasta_dados, agora) {
                return Err(ErroApi::novo(
                    409,
                    "atualizacao.em_curso",
                    "Já existe uma atualização em andamento neste servidor.",
                    true,
                ));
            }
            let eh_da_fonte = script
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "atualizar-da-fonte.sh");
            let mut cmd = if eh_da_fonte {
                let mut c = tokio::process::Command::new("bash");
                c.arg(&script);
                if let Some(rdir) = cfg.repo_dir_efetivo() {
                    c.arg("--repo").arg(rdir);
                }
                c.arg("--remoto")
                    .arg(cfg.repo_remoto.trim())
                    .arg("--branch")
                    .arg(cfg.repo_branch.trim())
                    .arg("--dados")
                    .arg(&srv.cfg.pasta_dados)
                    .arg("--versao")
                    .arg(&alvo_versao);
                c
            } else {
                let mut c = tokio::process::Command::new(&script);
                c.arg("--versao").arg(&alvo_versao);
                c
            };
            let spawn = cmd
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            if let Err(e) = spawn {
                liberar_trava_aplicacao(&srv.cfg.pasta_dados);
                return Err(ErroApi::interno(&format!(
                    "c8 iniciar script de atualização: {e}"
                )));
            }
            gravar_historico_fonte(
                srv,
                RegistroTrocaFonte {
                    id: format!("fonte-{agora}"),
                    modo: "atualizar".to_owned(),
                    versao_origem: versao_origem_exib,
                    versao_alvo: alvo_versao.clone(),
                    estado: "iniciada".to_owned(),
                    iniciada_em: agora,
                    concluida_em: None,
                },
            )
            .await;
            return Ok((
                StatusCode::ACCEPTED,
                axum::Json(json!({
                    "ok": true,
                    "iniciada": true,
                    "modo": "script",
                    "versao_atual": versao_atual,
                    "versao_alvo": alvo_versao,
                    "detalhe": "Atualizador acionado em segundo plano; acompanhe a saúde do serviço.",
                })),
            )
                .into_response());
        }

        Ok(ok_json(json!({
            "ok": true,
            "iniciada": false,
            "modo": "manual",
            "versao_atual": versao_atual,
            "versao_alvo": alvo_versao,
            "instrucao": "Execute bash scripts/atualizar-da-fonte.sh ou configure gatilho_atualizacao / script_atualizacao em [cadernos.c8_instalacao].",
            "detalhe": "Pedido de atualização validado e auditado; atualizador automático não configurado neste servidor.",
        })))
    })
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    // Vetor fixo no formato Minisign legado `Ed` documentado (`minisign -S -l`): **não veio da
    // ferramenta `minisign` real** (não há `minisign` nesta máquina). Foi gerado com a biblioteca
    // `cryptography` do Python (Ed25519 independente deste verificador), semente 00..1f, id da
    // chave `fedcba9876543210`, comentário confiável com tabulação como o do `minisign`.
    const PUB: &str = "RWQQMlR2mLrc/gOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";
    const MSG: &[u8] = b"orquestrador-nucleo vetor de teste B3b\n";
    const MINISIG: &str = "untrusted comment: signature from minisign secret key\n\
RWQQMlR2mLrc/n3BNCx7kIdqr37/TMStsVaKogiSU7qlkNH67dJkJgvWRQsH76BCQi6RGLRUZhGjODQZfOsf/hG4b+KtHyht+wI=\n\
trusted comment: timestamp:1796040000\tfile:release-manifest.json\n\
Wja9c6/uT+hVUi1DcLH3+VsNn6oHqMidsJ9iavZIjG1tBHryD8IDuKFnolkA2L9Ghj+MCyM00aL1hJELCU2jAg==\n";

    fn chaves() -> ChavesPublicasPinadas {
        let mut outra = b"Ed".to_vec();
        outra.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        outra.extend_from_slice(&[9u8; 32]);
        ChavesPublicasPinadas::novas(
            chave_pinada(PUB).unwrap(),
            chave_pinada(&STANDARD.encode(outra)).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn vetor_fixo_minisign_ed_confere() {
        assert_eq!(
            decodificar_chave_minisign(PUB).unwrap().0,
            "fedcba9876543210"
        );
        let v = VerificadorMinisignEd
            .verificar(MSG, MINISIG, &chaves())
            .unwrap();
        assert_eq!(v.key_id, "fedcba9876543210");
        assert_eq!(
            v.trusted_comment,
            "timestamp:1796040000\tfile:release-manifest.json"
        );
        // CRLF também vale.
        let crlf = MINISIG.replace('\n', "\r\n");
        assert!(
            VerificadorMinisignEd
                .verificar(MSG, &crlf, &chaves())
                .is_ok()
        );
    }

    #[test]
    fn vetor_fixo_minisign_ed_recusa_alteracoes() {
        let c = chaves();
        // Mensagem alterada.
        assert!(
            VerificadorMinisignEd
                .verificar(b"outra\n", MINISIG, &c)
                .is_err()
        );
        // Comentário confiável alterado (a assinatura global não confere).
        let tc = MINISIG.replace("timestamp:1796040000", "timestamp:1796040001");
        assert!(VerificadorMinisignEd.verificar(MSG, &tc, &c).is_err());
        // Algoritmo trocado para `ED` (pré-hash): recusado antes de conferir.
        let ed = MINISIG.replace("RWQQMlR2mLrc/n3B", "RUQQMlR2mLrc/n3B");
        let r = VerificadorMinisignEd.verificar(MSG, &ed, &c).unwrap_err();
        assert!(r.mensagem.contains("pré-hash"), "{}", r.mensagem);
    }

    #[test]
    fn mesma_origem_exige_https_host_e_porta_iguais() {
        let a = "https://r.exemplo.com.br/x/release-manifest.json";
        assert!(mesma_origem_https(
            a,
            "https://R.exemplo.com.br/y/z.minisig"
        ));
        assert!(!mesma_origem_https(
            a,
            "https://cdn.exemplo.com.br/x.minisig"
        ));
        assert!(!mesma_origem_https(
            a,
            "https://r.exemplo.com.br:8443/x.minisig"
        ));
        assert!(!mesma_origem_https(
            "http://r.exemplo.com.br/a",
            "http://r.exemplo.com.br/b"
        ));
    }
}
