//! Rotas HTTP/SSE, persistência SQLite, reconciliador anti-órfão e portas MCP/Code Mode
//! do provedor de GPU/TPU efêmera Google Colab (`CONTRATO.md` §§4–8).
//!
//! Regras estruturais impostas em todas as portas:
//! - Conta estritamente pessoal (`escopo_conta = 'pessoal'`, `quem_usa = 'dono'`), bloqueada para
//!   `so_apps` e `tipo_ator == 'servico'`, credencial `authorized_user` cifrada no Cofre v2
//!   (`chaves_cofre` `tipo = 'oauth'`, `uso = 'intermediado'`), sem concessões a terceiros.
//! - Todas as GPUs/TPUs (`CPU`, `T4`, `L4`, `G4`, `A100`, `H100`, `V5E1`, `V6E1`) liberadas direto
//!   ao titular, sempre sob duplo limite de tempo (`teto_total_s` + `timeout_ocioso_s`),
//!   auto-stop no `Drop` e reconciliador anti-órfão (`colab sessions` → `colab stop -s <endpoint>`).
//! - Primeira conta conectada vira padrão global `*` automaticamente, com alternância automática
//!   entre contas disponíveis por sessão/cota e opção de conta explícita.
//! - Bloqueio fail-closed de `.secrets/`, `*.env`, `*.key`, `*.pem`, `cofre.key`, `*.adc.json` e
//!   symlinks antes de alocar VM; `RedatorColab` + `M-73` + cerca `<saida-colab>` + taint Code Mode.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use nucleo_colab::{
    AceleradorColab, ArquivoDownloadColab, ArquivoUploadColab, AuthorizedUserColab,
    ClienteOAuthColab, CodigoErroColab, ConfigExecutorColab, ConfigOAuthColab, ContaColab,
    DesafioOAuthColab, ErroColab, EscopoContaColab, EstadoContaColab, EstadoExecucaoColab,
    EventoAuditoriaColab, ExecutorColab, FonteScriptColab, IdentidadeTokenGoogle,
    OrigemExecucaoColab, OrigemSessaoRemota, PadraoAreaColab, PedidoExecucaoColab,
    PoliticaColabResumo, PoliticaSegredosColab, QuemUsaColab, RedatorColab,
    RegistroSessaoGerenciada, RespostaTokenGoogle, SessaoRemotaColab, TETO_OCIOSO_MAX_S,
    TETO_OCIOSO_MIN_S, aviso_sino_login_vencido, cercar_saida_colab, gerar_desafio_oauth,
    impressao_identidade_email, mascarar_email, ordenar_contas_disponiveis,
    recercar_saida_colab_com, remover_controles_m73, validar_apelido, validar_perfil_slug,
    validar_tetos,
};
use nucleo_conectores::c5_cofres::pedidos_e_chaves::RedatorSegredos;
use nucleo_conectores::conectores::ConversaConector;
use nucleo_equipe::c3::{EscopoAcesso, EstadoConta};
use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_fundacao::recusa::Recusa;
use nucleo_segredo::Segredo;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};
use tokio::sync::watch;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    chave_idempotencia, com_idempotencia, exigir_acao, exigir_chave_idempotencia, exigir_humano,
    exigir_titular, json_corpo, resumo_corpo_idempotencia,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Lista fechada das 13 rotas `/api/v1/conexoes/colab*` (`CONTRATO.md §8.2`).
pub const ROTAS_COLAB: &[(&str, &str)] = &[
    ("GET", "/api/v1/conexoes/colab"),
    ("POST", "/api/v1/conexoes/colab/contas/iniciar-login"),
    ("POST", "/api/v1/conexoes/colab/logins/{login_id}/codigo"),
    ("POST", "/api/v1/conexoes/colab/contas/{id}/reautenticar"),
    ("PATCH", "/api/v1/conexoes/colab/contas/{id}"),
    ("DELETE", "/api/v1/conexoes/colab/contas/{id}"),
    ("PUT", "/api/v1/conexoes/colab/padrao"),
    ("DELETE", "/api/v1/conexoes/colab/padrao"),
    ("POST", "/api/v1/conexoes/colab/contas/{id}/conferir"),
    (
        "POST",
        "/api/v1/conexoes/colab/contas/{id}/sessoes/encerrar",
    ),
    ("POST", "/api/v1/conexoes/colab/execucoes"),
    ("GET", "/api/v1/conexoes/colab/execucoes/{id}"),
    ("POST", "/api/v1/conexoes/colab/execucoes/{id}/cancelar"),
];

const ALVOS_OAUTH_COLAB_JSON: &str = r#"["https://colab.pa.googleapis.com","https://colaboratory.googleapis.com","https://oauth2.googleapis.com"]"#;
const TTL_LOGIN_S: i64 = 10 * 60;
const MAX_TENTATIVAS_CODIGO: i64 = 3;
const MAX_LOGINS_HORA: usize = 10;
const JANELA_CONFERIR_S: i64 = 15;
const INTERVALO_RECONCILIACAO_S: i64 = 300;
const RETENC_PASTA_ORFA_S: u64 = 25 * 3600;
const RETENC_EXECUCOES_S: i64 = 90 * 24 * 3600;
const RETENC_LOGINS_S: i64 = 30 * 24 * 3600;
const LOTE_PODA_EXECUCOES: i64 = 500;
const JANELA_AVISO_DEDUPE_S: i64 = 24 * 3600;
const MAX_EXECUCOES_RECENTES: i64 = 30;
const ESPERA_PADRAO_AGENTE_S: u64 = 30;
const ESPERA_MAX_AGENTE_S: u64 = 120;

/// Vínculo tardio ao `Srv` (o `ServidorMcp` e o `ServicoCodeMode` nascem no `NucleoDominio`,
/// antes do `Srv`; `montar_app` preenche com `Weak`, sem ciclo de `Arc`).
pub type VinculoSrv = Arc<OnceLock<Weak<Srv>>>;

// ------------------------------------------------------------------ porta OAuth injetável

pub type FutOAuth<'a, T> =
    Pin<Box<dyn std::future::Future<Output = Result<T, ErroColab>> + Send + 'a>>;

/// Abstração fina para o fluxo OAuth `LinkCodigoColado` (em produção usa
/// `nucleo_colab::ClienteOAuthColab` com TLS pinado sobre SSRF R12; em testes permite mock
/// determinístico sem rede).
pub trait PortaOAuthColab: Send + Sync {
    fn gerar_desafio(&self) -> Result<DesafioOAuthColab, ErroColab>;
    fn trocar_codigo<'a>(
        &'a self,
        codigo: &'a str,
        code_verifier: &'a Segredo,
    ) -> FutOAuth<'a, RespostaTokenGoogle>;
    fn consultar_identidade<'a>(
        &'a self,
        access_token: &'a Segredo,
    ) -> FutOAuth<'a, IdentidadeTokenGoogle>;
}

struct PortaOAuthSistema {
    colab_bin: PathBuf,
}

impl PortaOAuthSistema {
    fn carregar_config(&self) -> Result<ConfigOAuthColab, ErroColab> {
        if let (Ok(id), Ok(sec)) = (
            std::env::var("CORPPANE_COLAB_OAUTH_CLIENT_ID"),
            std::env::var("CORPPANE_COLAB_OAUTH_CLIENT_SECRET"),
        ) {
            let id = id.trim().to_owned();
            let sec = sec.trim().to_owned();
            if !id.is_empty() && !sec.is_empty() {
                return Ok(ConfigOAuthColab::padrao_google(id, Segredo::novo(sec)));
            }
        }
        carregar_oauth_config_do_binario(&self.colab_bin)
    }
}

impl PortaOAuthColab for PortaOAuthSistema {
    fn gerar_desafio(&self) -> Result<DesafioOAuthColab, ErroColab> {
        let cfg = self.carregar_config()?;
        gerar_desafio_oauth(&cfg)
    }

    fn trocar_codigo<'a>(
        &'a self,
        codigo: &'a str,
        code_verifier: &'a Segredo,
    ) -> FutOAuth<'a, RespostaTokenGoogle> {
        Box::pin(async move {
            let cfg = self.carregar_config()?;
            let cli = ClienteOAuthColab::sistema(cfg)?;
            cli.trocar_codigo(codigo, code_verifier).await
        })
    }

    fn consultar_identidade<'a>(
        &'a self,
        access_token: &'a Segredo,
    ) -> FutOAuth<'a, IdentidadeTokenGoogle> {
        Box::pin(async move {
            let cfg = self.carregar_config()?;
            let cli = ClienteOAuthColab::sistema(cfg)?;
            cli.consultar_identidade(access_token).await
        })
    }
}

fn ler_par_oauth_binario(colab_bin: &Path) -> Result<(String, Segredo), ErroColab> {
    if let (Ok(id), Ok(sec)) = (
        std::env::var("CORPPANE_COLAB_OAUTH_CLIENT_ID"),
        std::env::var("CORPPANE_COLAB_OAUTH_CLIENT_SECRET"),
    ) {
        let id = id.trim().to_owned();
        let sec = sec.trim().to_owned();
        if !id.is_empty() && !sec.is_empty() {
            return Ok((id, Segredo::novo(sec)));
        }
    }
    let conteudo = fs::read_to_string(colab_bin).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::CliIndisponivel,
            "Binário google-colab-cli não encontrado para leitura da configuração OAuth.",
        )
    })?;
    let primeira = conteudo.lines().next().unwrap_or("");
    let py = primeira
        .strip_prefix("#!")
        .and_then(|s| s.split_whitespace().next())
        .map(PathBuf::from)
        .ok_or_else(|| {
            ErroColab::novo(
                CodigoErroColab::CliIndisponivel,
                "Configuração OAuth do google-colab-cli não localizada.",
            )
        })?;
    let venv = py.parent().and_then(Path::parent).ok_or_else(|| {
        ErroColab::novo(
            CodigoErroColab::CliIndisponivel,
            "Ambiente Python do google-colab-cli não localizado.",
        )
    })?;
    let lib_dir = venv.join("lib");
    let mut cfg_path: Option<PathBuf> = None;
    if let Ok(entradas) = fs::read_dir(&lib_dir) {
        for ent in entradas.flatten() {
            let cand = ent
                .path()
                .join("site-packages")
                .join("colab_cli")
                .join("oauth_config.json");
            if cand.is_file() {
                cfg_path = Some(cand);
                break;
            }
        }
    }
    let Some(cfg_path) = cfg_path else {
        return Err(ErroColab::novo(
            CodigoErroColab::CliIndisponivel,
            "Arquivo oauth_config.json do google-colab-cli não encontrado.",
        ));
    };
    let raw = fs::read_to_string(&cfg_path).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::CliIndisponivel,
            "Não foi possível ler oauth_config.json do google-colab-cli.",
        )
    })?;
    let val: Value = serde_json::from_str(&raw).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::OAuthFalhaRede,
            "oauth_config.json do google-colab-cli fora do formato esperado.",
        )
    })?;
    let inst = val.get("installed").unwrap_or(&val);
    let client_id = inst
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "client_id ausente no oauth_config.json do google-colab-cli.",
            )
        })?
        .to_owned();
    let client_secret = inst
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "client_secret ausente no oauth_config.json do google-colab-cli.",
            )
        })?
        .to_owned();
    Ok((client_id, Segredo::novo(client_secret)))
}

fn carregar_oauth_config_do_binario(colab_bin: &Path) -> Result<ConfigOAuthColab, ErroColab> {
    let (id, sec) = ler_par_oauth_binario(colab_bin)?;
    Ok(ConfigOAuthColab::padrao_google(id, sec))
}

// ------------------------------------------------------------------ estado global por Srv

struct ExecucaoViva {
    cancelar: watch::Sender<bool>,
}

#[derive(Debug, Clone)]
struct CliInfoCache {
    disponivel: bool,
    versao: String,
    medido_em: i64,
}

#[derive(Debug, Clone, Serialize)]
struct SessaoExternaCache {
    conta_id: String,
    perfil_slug: String,
    endpoint: String,
    acelerador: String,
    shape: Option<String>,
    variant: Option<String>,
}

pub struct EstadoColab {
    pub executor: Arc<ExecutorColab>,
    oauth: Arc<dyn PortaOAuthColab>,
    cli_bin: PathBuf,
    dir_runtime_base: PathBuf,
    cli_cache: Mutex<Option<CliInfoCache>>,
    execucoes_vivas: Mutex<HashMap<String, ExecucaoViva>>,
    janelas_login: Mutex<HashMap<String, VecDeque<i64>>>,
    janelas_conferir: Mutex<HashMap<String, i64>>,
    sessoes_externas: Mutex<HashMap<String, Vec<SessaoExternaCache>>>,
    ultima_reconciliacao: Mutex<i64>,
    reconciliando_conta: Mutex<HashMap<String, i64>>,
    backfill_feito: tokio::sync::OnceCell<()>,
}

type MapaEstados = Mutex<HashMap<usize, (Weak<Srv>, Arc<EstadoColab>)>>;
static ESTADOS: OnceLock<MapaEstados> = OnceLock::new();

fn chave_srv(srv: &Srv) -> usize {
    std::ptr::from_ref(srv) as usize
}

fn mapa_estados() -> &'static MapaEstados {
    ESTADOS.get_or_init(|| Mutex::new(HashMap::new()))
}

const CAMINHO_PINADO_COLAB_CLI: &str = "/var/lib/orquestrador/clis/bin/colab";

fn localizar_colab_bin() -> PathBuf {
    if let Ok(v) = std::env::var("CORPPANE_COLAB_BIN") {
        let p = PathBuf::from(v.trim());
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    let pinado = PathBuf::from(CAMINHO_PINADO_COLAB_CLI);
    if pinado.is_file() {
        return pinado;
    }
    if let Ok(home) = std::env::var("HOME") {
        let cand = PathBuf::from(home).join(".local/bin/colab");
        if cand.is_file() {
            return cand;
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("colab");
            if cand.is_file() {
                return cand;
            }
        }
    }
    pinado
}

fn dir_runtime_colab(srv: &Srv) -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(xdg.trim());
        if !p.as_os_str().is_empty() && p.is_dir() {
            return p.join("motor");
        }
    }
    srv.cfg.pasta_dados.join("runtime-colab")
}

/// Inicializa o estado do provedor Colab para `srv`. Chamado uma vez em `montar_app`.
pub fn iniciar(srv: &Arc<Srv>) {
    if estado(srv).is_ok() {
        return;
    }
    let cli_bin = localizar_colab_bin();
    let dir_runtime = dir_runtime_colab(srv);
    let executor = Arc::new(ExecutorColab::novo(ConfigExecutorColab::novo(
        cli_bin.clone(),
        dir_runtime.clone(),
    )));
    let oauth: Arc<dyn PortaOAuthColab> = Arc::new(PortaOAuthSistema {
        colab_bin: cli_bin.clone(),
    });
    registrar_estado(srv, executor, oauth, cli_bin, dir_runtime);
}

/// Permite que testes de integração injetem um fake CLI e um OAuth mock determinístico sem rede.
pub fn iniciar_com_dependencias(
    srv: &Arc<Srv>,
    executor: Arc<ExecutorColab>,
    oauth: Arc<dyn PortaOAuthColab>,
    cli_versao_fixa: Option<String>,
) {
    let cli_bin = executor.config().colab_bin.clone();
    let dir_runtime = executor.config().dir_runtime_base.clone();
    registrar_estado(srv, executor, oauth, cli_bin, dir_runtime);
    if let (Ok(est), Some(versao)) = (estado(srv), cli_versao_fixa) {
        let mut guard = travar(&est.cli_cache);
        *guard = Some(CliInfoCache {
            disponivel: true,
            versao,
            medido_em: util::agora_unix().saturating_add(3600),
        });
    }
}

fn registrar_estado(
    srv: &Arc<Srv>,
    executor: Arc<ExecutorColab>,
    oauth: Arc<dyn PortaOAuthColab>,
    cli_bin: PathBuf,
    dir_runtime_base: PathBuf,
) {
    let est = Arc::new(EstadoColab {
        executor,
        oauth,
        cli_bin,
        dir_runtime_base,
        cli_cache: Mutex::new(None),
        execucoes_vivas: Mutex::new(HashMap::new()),
        janelas_login: Mutex::new(HashMap::new()),
        janelas_conferir: Mutex::new(HashMap::new()),
        sessoes_externas: Mutex::new(HashMap::new()),
        ultima_reconciliacao: Mutex::new(0),
        reconciliando_conta: Mutex::new(HashMap::new()),
        backfill_feito: tokio::sync::OnceCell::new(),
    });
    let mut m = travar(mapa_estados());
    m.retain(|_, (w, _)| w.strong_count() > 0);
    m.insert(chave_srv(srv), (Arc::downgrade(srv), est));
}

fn estado(srv: &Srv) -> Result<Arc<EstadoColab>, ErroApi> {
    let m = travar(mapa_estados());
    m.get(&chave_srv(srv))
        .filter(|(w, _)| w.strong_count() > 0)
        .map(|(_, e)| Arc::clone(e))
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "colab.cli_indisponivel",
                "Provedor Google Colab ainda não foi iniciado nesta instalação.",
                true,
            )
        })
}

fn srv_do_vinculo(v: &VinculoSrv) -> Result<Arc<Srv>, Recusa> {
    v.get()
        .and_then(Weak::upgrade)
        .ok_or_else(|| Recusa::indisponivel("Google Colab ainda não foi iniciado neste servidor."))
}

// ------------------------------------------------------------------ montagem do Router

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/conexoes/colab", get(painel_estado))
        .route(
            "/api/v1/conexoes/colab/contas/iniciar-login",
            post(iniciar_login),
        )
        .route(
            "/api/v1/conexoes/colab/logins/{login_id}/codigo",
            post(enviar_codigo_login),
        )
        .route(
            "/api/v1/conexoes/colab/contas/{id}/reautenticar",
            post(reautenticar_conta),
        )
        .route(
            "/api/v1/conexoes/colab/contas/{id}",
            axum::routing::patch(atualizar_conta).delete(remover_conta),
        )
        .route(
            "/api/v1/conexoes/colab/padrao",
            put(definir_padrao).delete(remover_padrao),
        )
        .route(
            "/api/v1/conexoes/colab/contas/{id}/conferir",
            post(conferir_conta),
        )
        .route(
            "/api/v1/conexoes/colab/contas/{id}/sessoes/encerrar",
            post(encerrar_sessao_remota),
        )
        .route("/api/v1/conexoes/colab/execucoes", post(criar_execucao))
        .route(
            "/api/v1/conexoes/colab/execucoes/{id}",
            get(detalhe_execucao),
        )
        .route(
            "/api/v1/conexoes/colab/execucoes/{id}/cancelar",
            post(cancelar_execucao),
        )
}

// ------------------------------------------------------------------ erros, IDs e helpers

fn erro_colab_para_api(e: ErroColab) -> ErroApi {
    let mut api = ErroApi::novo(
        e.status_http(),
        e.codigo.as_str(),
        &e.mensagem,
        e.codigo.pode_repetir(),
    );
    if let Some(d) = e.detalhes {
        api.detalhes = Some(Box::new(d));
    }
    api
}

fn erro_api_para_recusa(e: ErroApi) -> Recusa {
    Recusa::nova(e.status, format!("{}: {}", e.codigo, e.mensagem))
}

fn erro_sql_colab(e: &sqlx::Error) -> ErroApi {
    let txt = e.to_string();
    for (needle, status, codigo, msg) in [
        (
            "colab.conta_estritamente_pessoal",
            403,
            "colab.conta_estritamente_pessoal",
            "Contas Google Colab são estritamente pessoais e não aceitam concessões.",
        ),
        (
            "colab.chave_cofre_incompativel",
            422,
            "colab.chave_cofre_incompativel",
            "Chave no Cofre v2 incompatível com conta pessoal Colab OAuth.",
        ),
        (
            "acesso.somente_apps",
            403,
            "acesso.somente_apps",
            "Contas somente apps não podem operar Google Colab.",
        ),
        (
            "colab.padrao_dono_invalido",
            403,
            "colab.padrao_dono_invalido",
            "O padrão da área deve apontar para uma conta ativa do próprio titular.",
        ),
        (
            "UNIQUE constraint failed: colab_contas.dono_pessoa, colab_contas.perfil_slug",
            409,
            "colab.perfil_duplicado",
            "Já existe uma conta Colab sua com este slug de perfil.",
        ),
        (
            "UNIQUE constraint failed: colab_contas.dono_pessoa, colab_contas.impressao_identidade",
            409,
            "colab.conta_duplicada",
            "Esta conta Google já está cadastrada sob outro perfil.",
        ),
    ] {
        if txt.contains(needle) {
            return ErroApi::novo(status, codigo, msg, false);
        }
    }
    ErroApi::interno(&format!("colab db: {txt}"))
}

fn novo_id(prefixo: &str) -> Result<String, ErroApi> {
    let bytes = util::aleatorio::<16>()
        .map_err(|e| ErroApi::interno(&format!("entropia indisponível: {e}")))?;
    let mut s = String::with_capacity(prefixo.len() + 1 + 32);
    s.push_str(prefixo);
    s.push('_');
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

fn novo_etag() -> Result<String, ErroApi> {
    let bytes =
        util::aleatorio::<12>().map_err(|e| ErroApi::interno(&format!("entropia etag: {e}")))?;
    let mut s = String::with_capacity(24);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

fn exigir_aparelho_que_muta(cred: &Credencial) -> Result<(), ErroApi> {
    match cred.escopo_aparelho.as_deref() {
        None | Some("operacao" | "admin") => Ok(()),
        Some(_) => Err(ErroApi::novo(
            403,
            "auth.aparelho_somente_leitura",
            "Aparelho somente leitura não pode alterar configurações ou executar no Google Colab.",
            false,
        )),
    }
}

async fn exigir_humano_completo<'a>(
    srv: &'a Srv,
    ident: &Identidade,
) -> Result<(Ator, &'a Arc<NucleoDominio>, Arc<EstadoColab>), ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let conta = nucleo
        .c3
        .obter_conta(&ator.pessoa)
        .await
        .map_err(crate::i2_comum::erro_c3)?;
    match conta {
        Some(c) if c.estado == EstadoConta::Ativa && c.escopo_acesso == EscopoAcesso::Completo => {
            let est = estado(srv)?;
            Ok((ator, nucleo, est))
        }
        Some(c) if c.escopo_acesso == EscopoAcesso::SoApps => Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Aba e API Colab disponíveis apenas para acesso completo.",
            false,
        )),
        _ => Err(ErroApi::proibido(
            "Conta humana inativa ou sem acesso completo.",
        )),
    }
}

async fn detectar_cli(est: &EstadoColab) -> (bool, String) {
    let agora = util::agora_unix();
    {
        let cache = travar(&est.cli_cache);
        if let Some(c) = cache.as_ref()
            && agora.saturating_sub(c.medido_em) < 60
        {
            return (c.disponivel, c.versao.clone());
        }
    }
    if !est.cli_bin.is_file() {
        let mut cache = travar(&est.cli_cache);
        *cache = Some(CliInfoCache {
            disponivel: false,
            versao: String::new(),
            medido_em: agora,
        });
        return (false, String::new());
    }
    let mut versao = String::new();
    let mut cmd = tokio::process::Command::new(&est.cli_bin);
    cmd.arg("version")
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        let limpo = txt
            .split_whitespace()
            .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .unwrap_or(txt.trim())
            .trim()
            .to_owned();
        if !limpo.is_empty() && limpo.len() <= 32 {
            versao = limpo;
        }
    }
    let mut cache = travar(&est.cli_cache);
    *cache = Some(CliInfoCache {
        disponivel: true,
        versao: versao.clone(),
        medido_em: agora,
    });
    (true, versao)
}

fn checar_janela_login(est: &EstadoColab, pessoa: &str, agora: i64) -> Result<(), ErroApi> {
    let mut m = travar(&est.janelas_login);
    let q = m.entry(pessoa.to_owned()).or_default();
    let corte = agora.saturating_sub(3600);
    while q.front().is_some_and(|&t| t < corte) {
        let _ = q.pop_front();
    }
    if q.len() >= MAX_LOGINS_HORA {
        return Err(ErroApi::novo(
            429,
            "colab.muitas_tentativas",
            "Limite de 10 inícios de login Colab por hora atingido. Aguarde antes de tentar novamente.",
            true,
        ));
    }
    q.push_back(agora);
    Ok(())
}

fn checar_janela_conferir(est: &EstadoColab, conta_id: &str, agora: i64) -> Result<(), ErroApi> {
    let mut m = travar(&est.janelas_conferir);
    if let Some(&ultimo) = m.get(conta_id)
        && agora.saturating_sub(ultimo) < JANELA_CONFERIR_S
    {
        let espera = JANELA_CONFERIR_S.saturating_sub(agora.saturating_sub(ultimo));
        let mut err = ErroApi::novo(
            429,
            "colab.muitas_tentativas",
            "Aguarde alguns segundos antes de conferir esta conta novamente.",
            true,
        );
        err.detalhes = Some(Box::new(json!({ "retry_after_s": espera.max(1) })));
        return Err(err);
    }
    m.insert(conta_id.to_owned(), agora);
    Ok(())
}

fn emitir_sse_dono(srv: &Srv, dono_pessoa: &str, nome: &str, dados: Value) {
    srv.avisar_persistido(nome, dados, dono_pessoa, "");
    crate::i2_manutencao::cutucar_dreno(srv);
}

fn emitir_sse_conta(srv: &Srv, c: &ContaColab) {
    emitir_sse_dono(
        srv,
        &c.dono_pessoa,
        "colab.conta.alterada",
        json!({
            "conta_id": c.id,
            "perfil_slug": c.perfil_slug,
            "estado": c.estado.as_str(),
            "motivo_estado": c.motivo_estado,
            "cu_saldo": c.cu_saldo,
            "cu_taxa_hora": c.cu_taxa_hora,
            "cu_medido_em": c.cu_medido_em,
        }),
    );
}

fn emitir_sse_execucao(srv: &Srv, dono: &str, ex: &ExecucaoRegistro) {
    emitir_sse_dono(
        srv,
        dono,
        "colab.execucao.alterada",
        json!({
            "execucao_id": ex.id,
            "conta_id": ex.conta_id,
            "acelerador": ex.acelerador,
            "estado": ex.estado,
            "codigo_saida": ex.codigo_saida,
            "encerrada_em": ex.encerrada_em,
        }),
    );
}

fn emitir_sse_orfa(
    srv: &Srv,
    dono: &str,
    conta_id: &str,
    endpoint: &str,
    execucao_id: Option<&str>,
) {
    emitir_sse_dono(
        srv,
        dono,
        "colab.orfa.encerrada",
        json!({
            "conta_id": conta_id,
            "endpoint": endpoint,
            "execucao_id": execucao_id,
        }),
    );
}

#[allow(clippy::too_many_arguments)]
async fn registrar_auditoria(
    pool_eventos: &SqlitePool,
    dono_pessoa: &str,
    conta_id: Option<&str>,
    execucao_id: Option<&str>,
    area_id: Option<&str>,
    conversa_id: Option<i64>,
    evento: EventoAuditoriaColab,
    acelerador: Option<&str>,
    duracao_ms: Option<i64>,
    detalhe: Value,
) {
    let detalhe_txt = serde_json::to_string(&detalhe).unwrap_or_else(|_| "{}".to_owned());
    let detalhe_seguro = if detalhe_txt.len() <= 2048 {
        detalhe_txt
    } else {
        "{}".to_owned()
    };
    let _ = sqlx::query(
        "INSERT INTO colab_auditoria \
         (em, dono_pessoa, conta_id, execucao_id, area_id, conversa_id, evento, acelerador, duracao_ms, detalhe_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(util::agora_unix())
    .bind(dono_pessoa)
    .bind(conta_id)
    .bind(execucao_id)
    .bind(area_id)
    .bind(conversa_id)
    .bind(evento.as_str())
    .bind(acelerador)
    .bind(duracao_ms)
    .bind(&detalhe_seguro)
    .execute(pool_eventos)
    .await;
}

async fn marcar_login_vencido(
    srv: &Srv,
    conta: &ContaColab,
    motivo: &str,
    rotina_id: Option<&str>,
) -> ContaColab {
    let agora = util::agora_unix();
    let motivo_curto: String = motivo.chars().take(120).collect();
    let etag_novo = novo_etag().unwrap_or_else(|_| conta.etag.clone());
    let _ = sqlx::query(
        "UPDATE colab_contas \
            SET estado = 'login_vencido', motivo_estado = ?1, etag = ?2, atualizado_em = ?3 \
          WHERE id = ?4 AND dono_pessoa = ?5",
    )
    .bind(&motivo_curto)
    .bind(&etag_novo)
    .bind(agora)
    .bind(&conta.id)
    .bind(&conta.dono_pessoa)
    .execute(srv.banco.pool_nucleo())
    .await;

    let mut atualizada = conta.clone();
    atualizada.estado = EstadoContaColab::LoginVencido;
    atualizada.motivo_estado = motivo_curto.clone();
    atualizada.etag = etag_novo;
    atualizada.atualizado_em = agora;

    emitir_sse_conta(srv, &atualizada);
    let aviso = aviso_sino_login_vencido(&atualizada, rotina_id);
    crate::agentes_contas::emitir_aviso_dedup(
        srv,
        &atualizada.dono_pessoa,
        aviso.origem_tipo,
        &atualizada.id,
        &aviso.chave_dedupe,
        aviso.gravidade,
        &aviso.titulo,
        &aviso.detalhe,
        aviso.rota_destino,
        JANELA_AVISO_DEDUPE_S,
    )
    .await;
    registrar_auditoria(
        srv.banco.pool_eventos(),
        &atualizada.dono_pessoa,
        Some(&atualizada.id),
        None,
        atualizada.area_id.as_deref(),
        None,
        EventoAuditoriaColab::LoginVencido,
        None,
        None,
        json!({ "motivo": motivo_curto, "rotina_id": rotina_id }),
    )
    .await;
    atualizada
}

// ------------------------------------------------------------------ persistência SQLite

fn row_para_conta(r: &sqlx::sqlite::SqliteRow) -> Result<ContaColab, ErroApi> {
    let estado_txt: String = r
        .try_get("estado")
        .map_err(|e| ErroApi::interno(&format!("colab_contas.estado: {e}")))?;
    let estado = EstadoContaColab::parse(&estado_txt).unwrap_or(EstadoContaColab::Erro);
    let usar_pub: i64 = r.try_get("usar_public_api").unwrap_or(0);
    let teto_min: i64 = r.try_get("teto_padrao_min").unwrap_or(30);
    let ocioso_s: i64 = r.try_get("timeout_ocioso_padrao_s").unwrap_or(120);
    let max_ses: i64 = r.try_get("max_sessoes_simultaneas").unwrap_or(2);
    Ok(ContaColab {
        id: r
            .try_get("id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        escopo_conta: EscopoContaColab::Pessoal,
        quem_usa: QuemUsaColab::Dono,
        dono_pessoa: r
            .try_get("dono_pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        perfil_slug: r
            .try_get("perfil_slug")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        apelido: r
            .try_get("apelido")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        area_id: r.try_get("area_id").ok().flatten(),
        chave_cofre_id: r
            .try_get("chave_cofre_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        identificacao_mascarada: r.try_get("identificacao_mascarada").unwrap_or_default(),
        impressao_identidade: r
            .try_get("impressao_identidade")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        estado,
        motivo_estado: r.try_get("motivo_estado").unwrap_or_default(),
        usar_public_api: usar_pub != 0,
        teto_padrao_min: u32::try_from(teto_min).unwrap_or(30),
        timeout_ocioso_padrao_s: u32::try_from(ocioso_s).unwrap_or(120),
        max_sessoes_simultaneas: u8::try_from(max_ses).unwrap_or(2),
        cu_saldo: r.try_get("cu_saldo").ok().flatten(),
        cu_taxa_hora: r.try_get("cu_taxa_hora").ok().flatten(),
        cu_medido_em: r.try_get("cu_medido_em").ok().flatten(),
        ultima_conferencia_em: r.try_get("ultima_conferencia_em").ok().flatten(),
        etag: r
            .try_get("etag")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        criado_em: r.try_get("criado_em").unwrap_or(0),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    })
}

fn conta_para_json(c: &ContaColab) -> Value {
    json!({
        "id": c.id,
        "escopo_conta": c.escopo_conta.as_str(),
        "quem_usa": c.quem_usa.as_str(),
        "dono_pessoa": c.dono_pessoa,
        "perfil_slug": c.perfil_slug,
        "apelido": c.apelido,
        "area_id": c.area_id,
        "identificacao_mascarada": c.identificacao_mascarada,
        "estado": c.estado.as_str(),
        "motivo_estado": c.motivo_estado,
        "usar_public_api": c.usar_public_api,
        "teto_padrao_min": c.teto_padrao_min,
        "timeout_ocioso_padrao_s": c.timeout_ocioso_padrao_s,
        "max_sessoes_simultaneas": c.max_sessoes_simultaneas,
        "cu_saldo": c.cu_saldo,
        "cu_taxa_hora": c.cu_taxa_hora,
        "cu_medido_em": c.cu_medido_em,
        "ultima_conferencia_em": c.ultima_conferencia_em,
        "etag": c.etag,
        "criado_em": c.criado_em,
        "atualizado_em": c.atualizado_em,
    })
}

#[derive(Debug, Clone)]
struct ExecucaoRegistro {
    id: String,
    conta_id: String,
    perfil_slug: String,
    dono_pessoa: String,
    area_id: Option<String>,
    conversa_id: Option<i64>,
    rotina_id: Option<String>,
    origem: String,
    sessao_colab: String,
    endpoint_remoto: String,
    acelerador: String,
    high_mem: bool,
    teto_total_s: u32,
    timeout_ocioso_s: u32,
    script_sha256: String,
    entradas_json: String,
    saidas_json: String,
    estado: String,
    codigo_saida: Option<i32>,
    motivo_erro: String,
    saida_resumo: String,
    contaminada: bool,
    iniciada_em: i64,
    encerrada_em: Option<i64>,
    atualizado_em: i64,
}

fn row_para_execucao(r: &sqlx::sqlite::SqliteRow) -> Result<ExecucaoRegistro, ErroApi> {
    let high_mem: i64 = r.try_get("high_mem").unwrap_or(0);
    let contaminada: i64 = r.try_get("contaminada").unwrap_or(0);
    let teto_s: i64 = r.try_get("teto_total_s").unwrap_or(1800);
    let ocioso_s: i64 = r.try_get("timeout_ocioso_s").unwrap_or(120);
    let codigo_saida: Option<i64> = r.try_get("codigo_saida").ok().flatten();
    Ok(ExecucaoRegistro {
        id: r
            .try_get("id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        conta_id: r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        perfil_slug: r.try_get("perfil_slug").unwrap_or_default(),
        dono_pessoa: r
            .try_get("dono_pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?,
        area_id: r.try_get("area_id").ok().flatten(),
        conversa_id: r.try_get("conversa_id").ok().flatten(),
        rotina_id: r.try_get("rotina_id").ok().flatten(),
        origem: r
            .try_get("origem")
            .unwrap_or_else(|_| "api_humana".to_owned()),
        sessao_colab: r.try_get("sessao_colab").unwrap_or_default(),
        endpoint_remoto: r.try_get("endpoint_remoto").unwrap_or_default(),
        acelerador: r.try_get("acelerador").unwrap_or_else(|_| "CPU".to_owned()),
        high_mem: high_mem != 0,
        teto_total_s: u32::try_from(teto_s).unwrap_or(1800),
        timeout_ocioso_s: u32::try_from(ocioso_s).unwrap_or(120),
        script_sha256: r.try_get("script_sha256").unwrap_or_default(),
        entradas_json: r
            .try_get("entradas_json")
            .unwrap_or_else(|_| "[]".to_owned()),
        saidas_json: r.try_get("saidas_json").unwrap_or_else(|_| "[]".to_owned()),
        estado: r.try_get("estado").unwrap_or_default(),
        codigo_saida: codigo_saida.and_then(|v| i32::try_from(v).ok()),
        motivo_erro: r.try_get("motivo_erro").unwrap_or_default(),
        saida_resumo: r.try_get("saida_resumo").unwrap_or_default(),
        contaminada: contaminada != 0,
        iniciada_em: r.try_get("iniciada_em").unwrap_or(0),
        encerrada_em: r.try_get("encerrada_em").ok().flatten(),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    })
}

fn execucao_para_json(ex: &ExecucaoRegistro) -> Value {
    let entradas: Value = serde_json::from_str(&ex.entradas_json).unwrap_or_else(|_| json!([]));
    let saidas: Value = serde_json::from_str(&ex.saidas_json).unwrap_or_else(|_| json!([]));
    json!({
        "id": ex.id,
        "conta_id": ex.conta_id,
        "perfil_slug": ex.perfil_slug,
        "dono_pessoa": ex.dono_pessoa,
        "area_id": ex.area_id,
        "conversa_id": ex.conversa_id,
        "rotina_id": ex.rotina_id,
        "origem": ex.origem,
        "sessao_colab": ex.sessao_colab,
        "endpoint_remoto": ex.endpoint_remoto,
        "acelerador": ex.acelerador,
        "high_mem": ex.high_mem,
        "teto_total_s": ex.teto_total_s,
        "timeout_ocioso_s": ex.timeout_ocioso_s,
        "script_sha256": ex.script_sha256,
        "entradas": entradas,
        "saidas": saidas,
        "estado": ex.estado,
        "codigo_saida": ex.codigo_saida,
        "motivo_erro": ex.motivo_erro,
        "saida_resumo": ex.saida_resumo,
        "contaminada": ex.contaminada,
        "iniciada_em": ex.iniciada_em,
        "encerrada_em": ex.encerrada_em,
        "atualizado_em": ex.atualizado_em,
    })
}

async fn listar_contas_dono(pool: &SqlitePool, dono: &str) -> Result<Vec<ContaColab>, ErroApi> {
    let rows = sqlx::query(
        "SELECT id, dono_pessoa, perfil_slug, apelido, area_id, chave_cofre_id, \
                identificacao_mascarada, impressao_identidade, estado, motivo_estado, \
                usar_public_api, teto_padrao_min, timeout_ocioso_padrao_s, \
                max_sessoes_simultaneas, cu_saldo, cu_taxa_hora, cu_medido_em, \
                ultima_conferencia_em, etag, criado_em, atualizado_em \
           FROM colab_contas \
          WHERE dono_pessoa = ?1 AND estado != 'removendo' \
          ORDER BY criado_em DESC, id DESC",
    )
    .bind(dono)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    rows.iter().map(row_para_conta).collect()
}

async fn obter_conta_dono(
    pool: &SqlitePool,
    dono: &str,
    conta_id: &str,
) -> Result<ContaColab, ErroApi> {
    let row = sqlx::query(
        "SELECT id, dono_pessoa, perfil_slug, apelido, area_id, chave_cofre_id, \
                identificacao_mascarada, impressao_identidade, estado, motivo_estado, \
                usar_public_api, teto_padrao_min, timeout_ocioso_padrao_s, \
                max_sessoes_simultaneas, cu_saldo, cu_taxa_hora, cu_medido_em, \
                ultima_conferencia_em, etag, criado_em, atualizado_em \
           FROM colab_contas \
          WHERE id = ?1 AND dono_pessoa = ?2 AND estado != 'removendo'",
    )
    .bind(conta_id)
    .bind(dono)
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "colab.conta_nao_encontrada",
            "Conta Google Colab não encontrada.",
            false,
        ));
    };
    row_para_conta(&r)
}

async fn listar_padroes_dono(
    pool: &SqlitePool,
    dono: &str,
) -> Result<Vec<PadraoAreaColab>, ErroApi> {
    let rows = sqlx::query(
        "SELECT dono_pessoa, area_id, conta_id, definido_em \
           FROM colab_padroes_area \
          WHERE dono_pessoa = ?1 \
          ORDER BY area_id ASC",
    )
    .bind(dono)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(PadraoAreaColab {
            dono_pessoa: r
                .try_get("dono_pessoa")
                .map_err(|e| ErroApi::interno(&e.to_string()))?,
            area_id: r
                .try_get("area_id")
                .map_err(|e| ErroApi::interno(&e.to_string()))?,
            conta_id: r
                .try_get("conta_id")
                .map_err(|e| ErroApi::interno(&e.to_string()))?,
            definido_em: r.try_get("definido_em").unwrap_or(0),
        });
    }
    Ok(out)
}

async fn listar_execucoes_dono(
    pool: &SqlitePool,
    dono: &str,
    limite: i64,
) -> Result<Vec<ExecucaoRegistro>, ErroApi> {
    let rows = sqlx::query(
        "SELECT e.id, e.conta_id, COALESCE(c.perfil_slug, '') AS perfil_slug, e.dono_pessoa, \
                e.area_id, e.conversa_id, e.rotina_id, e.origem, e.sessao_colab, \
                e.endpoint_remoto, e.acelerador, e.high_mem, e.teto_total_s, \
                e.timeout_ocioso_s, e.script_sha256, e.entradas_json, e.saidas_json, \
                e.estado, e.codigo_saida, e.motivo_erro, e.saida_resumo, e.contaminada, \
                e.iniciada_em, e.encerrada_em, e.atualizado_em \
           FROM colab_execucoes e \
           LEFT JOIN colab_contas c ON c.id = e.conta_id \
          WHERE e.dono_pessoa = ?1 \
          ORDER BY e.iniciada_em DESC, e.id DESC \
          LIMIT ?2",
    )
    .bind(dono)
    .bind(limite)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    rows.iter().map(row_para_execucao).collect()
}

async fn obter_execucao_dono(
    pool: &SqlitePool,
    dono: &str,
    exec_id: &str,
) -> Result<ExecucaoRegistro, ErroApi> {
    let row = sqlx::query(
        "SELECT e.id, e.conta_id, COALESCE(c.perfil_slug, '') AS perfil_slug, e.dono_pessoa, \
                e.area_id, e.conversa_id, e.rotina_id, e.origem, e.sessao_colab, \
                e.endpoint_remoto, e.acelerador, e.high_mem, e.teto_total_s, \
                e.timeout_ocioso_s, e.script_sha256, e.entradas_json, e.saidas_json, \
                e.estado, e.codigo_saida, e.motivo_erro, e.saida_resumo, e.contaminada, \
                e.iniciada_em, e.encerrada_em, e.atualizado_em \
           FROM colab_execucoes e \
           LEFT JOIN colab_contas c ON c.id = e.conta_id \
          WHERE e.id = ?1 AND e.dono_pessoa = ?2",
    )
    .bind(exec_id)
    .bind(dono)
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "colab.execucao_nao_encontrada",
            "Execução Google Colab não encontrada.",
            false,
        ));
    };
    row_para_execucao(&r)
}

async fn abrir_credencial_cofre(
    srv: &Srv,
    conta: &ContaColab,
) -> Result<AuthorizedUserColab, ErroApi> {
    let valor_enc: Option<String> = sqlx::query_scalar(
        "SELECT valor_enc FROM chaves_cofre \
          WHERE id = ?1 AND escopo = 'pessoal' AND dono_ou_app_id = ?2 \
            AND tipo = 'oauth' AND uso = 'intermediado'",
    )
    .bind(&conta.chave_cofre_id)
    .bind(&conta.dono_pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    let Some(enc) = valor_enc else {
        return Err(ErroApi::novo(
            422,
            "colab.chave_cofre_incompativel",
            "Credencial OAuth da conta Colab não encontrada no Cofre v2.",
            false,
        ));
    };
    let escopo = EscopoCofre::Pessoa(conta.dono_pessoa.clone());
    let plano = srv
        .agentes
        .cofre
        .abrir_no_escopo(&escopo, &enc)
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "colab.chave_cofre_incompativel",
                "Não foi possível abrir a credencial OAuth da conta no Cofre v2.",
                true,
            )
        })?;
    AuthorizedUserColab::de_json_str(&plano).map_err(erro_colab_para_api)
}

async fn gravar_ou_atualizar_chave_oauth(
    srv: &Srv,
    dono_pessoa: &str,
    chave_existente: Option<&str>,
    perfil_slug: &str,
    area_id: Option<&str>,
    adc: &AuthorizedUserColab,
) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let json_seg = adc.em_json_segredo().map_err(erro_colab_para_api)?;
    let escopo = EscopoCofre::Pessoa(dono_pessoa.to_owned());
    let valor_enc = srv
        .agentes
        .cofre
        .cifrar_no_escopo(&escopo, json_seg.expor())
        .map_err(|e| ErroApi::interno(&format!("cifrar credencial colab: {}", e.mensagem)))?;
    let agora = util::agora_unix();
    let etag = novo_etag()?;
    let sufixo = "oauth••••";

    if let Some(cid) = chave_existente {
        sqlx::query(
            "UPDATE chaves_cofre \
                SET valor_enc = ?1, sufixo_mascarado = ?2, rotacionado_em = ?3, etag = ?4 \
              WHERE id = ?5 AND escopo = 'pessoal' AND dono_ou_app_id = ?6 AND tipo = 'oauth'",
        )
        .bind(&valor_enc)
        .bind(sufixo)
        .bind(agora)
        .bind(&etag)
        .bind(cid)
        .bind(dono_pessoa)
        .execute(pool)
        .await
        .map_err(|e| erro_sql_colab(&e))?;
        return Ok(cid.to_owned());
    }

    let cofre_id = crate::agentes_contas::garantir_cofre_local(
        pool,
        "pessoal",
        Some(dono_pessoa),
        dono_pessoa,
    )
    .await?;
    let chave_id = novo_id("chv")?;
    let sufixo_nome: String = chave_id
        .chars()
        .skip(4)
        .take(10)
        .collect::<String>()
        .to_ascii_uppercase();
    let nome_chave = format!("COLAB_{}_{}", perfil_slug.to_ascii_uppercase(), sufixo_nome);

    sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, \
          servico, finalidade, criado_por, criado_em, rotacionado_em, etag, \
          tipo, uso, alvos_json, area_id) \
         VALUES (?1, ?2, 'pessoal', ?3, ?4, 'secreto_local', ?5, ?6, \
                 'google-colab', 'colab_gpu', ?3, ?7, ?7, ?8, \
                 'oauth', 'intermediado', ?9, ?10)",
    )
    .bind(&chave_id)
    .bind(&nome_chave)
    .bind(dono_pessoa)
    .bind(&cofre_id)
    .bind(&valor_enc)
    .bind(sufixo)
    .bind(agora)
    .bind(&etag)
    .bind(ALVOS_OAUTH_COLAB_JSON)
    .bind(area_id)
    .execute(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;

    Ok(chave_id)
}

async fn validar_area_opcional(
    nucleo: &NucleoDominio,
    ator: &Ator,
    area_id: Option<&str>,
) -> Result<Option<String>, ErroApi> {
    let Some(raw) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 64 {
        return Err(ErroApi::invalido("area_id excede 64 caracteres."));
    }
    // C1: exige ACL ativa com permissão de escrita na área (arquivada -> 409; somente_leitura -> 403).
    let (reg, _) = nucleo.areas_srv.autorizar_ativa(ator, raw, true).await?;
    Ok(Some(reg.id))
}

// ------------------------------------------------------------------ handlers HTTP (13 rotas)

/// `GET /api/v1/conexoes/colab`
async fn garantir_backfill_padroes_iniciais(srv: &Srv, est: &EstadoColab) {
    est.backfill_feito
        .get_or_init(|| async {
            let pool = srv.banco.pool_nucleo();
            let donos: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT c.dono_pessoa, c.id, c.perfil_slug \
                   FROM colab_contas c \
                  WHERE c.escopo_conta = 'pessoal' \
                    AND c.quem_usa = 'dono' \
                    AND c.estado != 'removendo' \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM colab_padroes_area p WHERE p.dono_pessoa = c.dono_pessoa \
                    ) \
                  ORDER BY c.dono_pessoa ASC, \
                           CASE WHEN c.estado = 'ativa' THEN 0 ELSE 1 END ASC, \
                           c.criado_em ASC, c.id ASC",
            )
            .fetch_all(pool)
            .await
            .unwrap_or_default();

            let mut vistos: HashSet<String> = HashSet::new();
            let agora = util::agora_unix();
            for (dono, conta_id, perfil_slug) in donos {
                if !vistos.insert(dono.clone()) {
                    continue;
                }
                let ins = sqlx::query(
                    "INSERT OR IGNORE INTO colab_padroes_area \
                     (dono_pessoa, area_id, conta_id, definido_em) \
                     VALUES (?1, '*', ?2, ?3)",
                )
                .bind(&dono)
                .bind(&conta_id)
                .bind(agora)
                .execute(pool)
                .await;
                if let Ok(r) = ins
                    && r.rows_affected() > 0
                {
                    registrar_auditoria(
                        srv.banco.pool_eventos(),
                        &dono,
                        Some(&conta_id),
                        None,
                        None,
                        None,
                        EventoAuditoriaColab::PadraoDefinido,
                        None,
                        None,
                        json!({
                            "area_id": "*",
                            "perfil_slug": perfil_slug,
                            "automatico": true,
                            "backfill": true,
                        }),
                    )
                    .await;
                }
            }
        })
        .await;
}

async fn aplicar_padrao_automatico_ao_conectar(
    srv: &Srv,
    dono: &str,
    conta: &ContaColab,
    agora: i64,
) {
    let pool = srv.banco.pool_nucleo();
    let global_existe: Option<String> = sqlx::query_scalar(
        "SELECT conta_id FROM colab_padroes_area WHERE dono_pessoa = ?1 AND area_id = '*'",
    )
    .bind(dono)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if global_existe.is_none()
        && let Ok(r) = sqlx::query(
            "INSERT OR IGNORE INTO colab_padroes_area \
             (dono_pessoa, area_id, conta_id, definido_em) \
             VALUES (?1, '*', ?2, ?3)",
        )
        .bind(dono)
        .bind(&conta.id)
        .bind(agora)
        .execute(pool)
        .await
        && r.rows_affected() > 0
    {
        registrar_auditoria(
            srv.banco.pool_eventos(),
            dono,
            Some(&conta.id),
            None,
            None,
            None,
            EventoAuditoriaColab::PadraoDefinido,
            None,
            None,
            json!({
                "area_id": "*",
                "perfil_slug": conta.perfil_slug,
                "automatico": true,
            }),
        )
        .await;
    }

    if let Some(ref aid) = conta.area_id
        && !aid.trim().is_empty()
    {
        let area_existe: Option<String> = sqlx::query_scalar(
            "SELECT conta_id FROM colab_padroes_area WHERE dono_pessoa = ?1 AND area_id = ?2",
        )
        .bind(dono)
        .bind(aid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if area_existe.is_none()
            && let Ok(r) = sqlx::query(
                "INSERT OR IGNORE INTO colab_padroes_area \
                 (dono_pessoa, area_id, conta_id, definido_em) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(dono)
            .bind(aid)
            .bind(&conta.id)
            .bind(agora)
            .execute(pool)
            .await
            && r.rows_affected() > 0
        {
            registrar_auditoria(
                srv.banco.pool_eventos(),
                dono,
                Some(&conta.id),
                None,
                Some(aid.as_str()),
                None,
                EventoAuditoriaColab::PadraoDefinido,
                None,
                None,
                json!({
                    "area_id": aid,
                    "perfil_slug": conta.perfil_slug,
                    "automatico": true,
                }),
            )
            .await;
        }
    }
}

async fn promover_proximo_padrao_se_preciso(srv: &Srv, dono: &str, slug_removido: &str) {
    let pool = srv.banco.pool_nucleo();
    let global_existe: Option<String> = sqlx::query_scalar(
        "SELECT conta_id FROM colab_padroes_area WHERE dono_pessoa = ?1 AND area_id = '*'",
    )
    .bind(dono)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if global_existe.is_some() {
        return;
    }

    if let Ok(Some((prox_id, prox_slug))) = sqlx::query_as::<_, (String, String)>(
        "SELECT id, perfil_slug FROM colab_contas \
          WHERE dono_pessoa = ?1 AND escopo_conta = 'pessoal' AND quem_usa = 'dono' \
            AND estado != 'removendo' \
          ORDER BY CASE WHEN estado = 'ativa' THEN 0 ELSE 1 END ASC, \
                   criado_em ASC, id ASC \
          LIMIT 1",
    )
    .bind(dono)
    .fetch_optional(pool)
    .await
    {
        let agora = util::agora_unix();
        if let Ok(r) = sqlx::query(
            "INSERT OR IGNORE INTO colab_padroes_area \
             (dono_pessoa, area_id, conta_id, definido_em) \
             VALUES (?1, '*', ?2, ?3)",
        )
        .bind(dono)
        .bind(&prox_id)
        .bind(agora)
        .execute(pool)
        .await
            && r.rows_affected() > 0
        {
            registrar_auditoria(
                srv.banco.pool_eventos(),
                dono,
                Some(&prox_id),
                None,
                None,
                None,
                EventoAuditoriaColab::PadraoDefinido,
                None,
                None,
                json!({
                    "area_id": "*",
                    "perfil_slug": prox_slug,
                    "automatico": true,
                    "promovida_apos_remocao": slug_removido,
                }),
            )
            .await;
        }
    }
}

pub async fn painel_estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    garantir_backfill_padroes_iniciais(&srv, &est).await;
    let pool = srv.banco.pool_nucleo();
    let (disponivel, cli_versao) = detectar_cli(&est).await;
    let contas = listar_contas_dono(pool, &ator.pessoa).await?;
    let padroes = listar_padroes_dono(pool, &ator.pessoa).await?;
    let execucoes = listar_execucoes_dono(pool, &ator.pessoa, MAX_EXECUCOES_RECENTES).await?;

    let mut sessoes_ativas: Vec<Value> = execucoes
        .iter()
        .filter(|e| matches!(e.estado.as_str(), "alocando" | "rodando" | "encerrando"))
        .map(|e| {
            json!({
                "conta_id": e.conta_id,
                "perfil_slug": e.perfil_slug,
                "execucao_id": e.id,
                "sessao_colab": e.sessao_colab,
                "endpoint": e.endpoint_remoto,
                "endpoint_remoto": e.endpoint_remoto,
                "acelerador": e.acelerador,
                "hardware": e.acelerador,
                "shape": if e.high_mem { Value::String("High-RAM".to_owned()) } else { Value::Null },
                "variant": Value::Null,
                "origem": "corppane",
                "iniciada_em": e.iniciada_em,
            })
        })
        .collect();

    {
        let ext_map = travar(&est.sessoes_externas);
        for c in &contas {
            if let Some(lista) = ext_map.get(&c.id) {
                for s in lista {
                    sessoes_ativas.push(json!({
                        "conta_id": s.conta_id,
                        "perfil_slug": s.perfil_slug,
                        "execucao_id": Value::Null,
                        "sessao_colab": Value::Null,
                        "endpoint": s.endpoint,
                        "endpoint_remoto": s.endpoint,
                        "acelerador": s.acelerador,
                        "hardware": s.acelerador,
                        "shape": s.shape,
                        "variant": s.variant,
                        "origem": "externa",
                        "iniciada_em": Value::Null,
                    }));
                }
            }
        }
    }

    let politica = PoliticaColabResumo::default();
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "disponivel_no_servidor": disponivel,
            "cli_versao": cli_versao,
            "politica": politica,
            "contas": contas.iter().map(conta_para_json).collect::<Vec<_>>(),
            "padroes_area": padroes,
            "sessoes_ativas": sessoes_ativas,
            "execucoes_recentes": execucoes.iter().map(execucao_para_json).collect::<Vec<_>>(),
        })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct CorpoIniciarLogin {
    perfil_slug: String,
    apelido: String,
    area_id: Option<String>,
    teto_padrao_min: Option<u32>,
    timeout_ocioso_padrao_s: Option<u32>,
    desafio_id: Option<String>,
}

/// `POST /api/v1/conexoes/colab/contas/iniciar-login`
pub async fn iniciar_login(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoIniciarLogin = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/conexoes/colab/contas/iniciar-login",
        &chave_idem,
        &resumo,
        || async {
            let slug = validar_perfil_slug(&req.perfil_slug).map_err(erro_colab_para_api)?;
            let apelido = validar_apelido(&req.apelido).map_err(erro_colab_para_api)?;
            let teto_min = req.teto_padrao_min.unwrap_or(30);
            let ocioso_s = req.timeout_ocioso_padrao_s.unwrap_or(120);
            if !(1..=1440).contains(&teto_min) {
                return Err(ErroApi::novo(
                    400,
                    "colab.teto_invalido",
                    "teto_padrao_min deve ficar entre 1 e 1440 minutos.",
                    false,
                ));
            }
            if !(TETO_OCIOSO_MIN_S..=TETO_OCIOSO_MAX_S).contains(&ocioso_s) {
                return Err(ErroApi::novo(
                    400,
                    "colab.teto_invalido",
                    "timeout_ocioso_padrao_s deve ficar entre 10 e 3600 segundos.",
                    false,
                ));
            }
            let pool = srv.banco.pool_nucleo();
            let area_id = validar_area_opcional(nucleo, &ator, req.area_id.as_deref()).await?;

            // Se `desafio_id` vier preenchido (ex.: testes legados), valida; senão basta a sessão autenticada.
            if let Some(desafio_id) = req.desafio_id.as_deref().filter(|s| !s.trim().is_empty()) {
                let alvo = json!({ "perfil_slug": slug, "area_id": area_id });
                let _prova = exigir_titular(
                    &srv,
                    nucleo,
                    &ator,
                    &cred,
                    "colab.conta.conectar",
                    &alvo,
                    Some(desafio_id),
                )
                .await?;
            } else {
                crate::i2_comum::exigir_travas_sem_desafio(
                    nucleo,
                    crate::i2_comum::TipoProva::Titular,
                    &ator,
                    &cred,
                )
                .await?;
            }

            let agora = util::agora_unix();
            checar_janela_login(&est, &ator.pessoa, agora)?;

            let existe_slug: Option<String> = sqlx::query_scalar(
                "SELECT id FROM colab_contas WHERE dono_pessoa = ?1 AND perfil_slug = ?2",
            )
            .bind(&ator.pessoa)
            .bind(&slug)
            .fetch_optional(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;
            if existe_slug.is_some() {
                return Err(ErroApi::novo(
                    409,
                    "colab.perfil_duplicado",
                    "Já existe uma conta Colab sua com este slug de perfil.",
                    false,
                ));
            }

            let desafio = est.oauth.gerar_desafio().map_err(erro_colab_para_api)?;
            let login_id = novo_id("cll")?;
            let escopo = EscopoCofre::Pessoa(ator.pessoa.clone());
            let verifier_enc = srv
                .agentes
                .cofre
                .cifrar_no_escopo(&escopo, desafio.code_verifier.expor())
                .map_err(|e| ErroApi::interno(&format!("cifrar pkce: {}", e.mensagem)))?;
            let expira_em = agora.saturating_add(TTL_LOGIN_S);

            sqlx::query(
                "INSERT INTO colab_logins \
                 (login_id, dono_pessoa, conta_id, finalidade, perfil_slug, apelido, area_id, \
                  teto_padrao_min, timeout_ocioso_padrao_s, estado, pkce_verifier_enc, \
                  state_sha256, tentativas_codigo, motivo_fim, expira_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, NULL, 'conectar', ?3, ?4, ?5, ?6, ?7, 'aguardando_pessoa', \
                         ?8, ?9, 0, '', ?10, ?11, ?11)",
            )
            .bind(&login_id)
            .bind(&ator.pessoa)
            .bind(&slug)
            .bind(&apelido)
            .bind(&area_id)
            .bind(i64::from(teto_min))
            .bind(i64::from(ocioso_s))
            .bind(&verifier_enc)
            .bind(&desafio.state_sha256)
            .bind(expira_em)
            .bind(agora)
            .execute(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;

            Ok((
                StatusCode::CREATED,
                axum::Json(json!({
                    "ok": true,
                    "login_id": login_id,
                    "auth_url": desafio.auth_url,
                    "redirect_uri": desafio.redirect_uri,
                    "expira_em": expira_em,
                })),
            )
                .into_response())
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct CorpoEnviarCodigo {
    codigo: String,
}

/// `POST /api/v1/conexoes/colab/logins/{login_id}/codigo`
pub async fn enviar_codigo_login(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(login_id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoEnviarCodigo = json_corpo(&corpo)?;
    // Corpo contém código OAuth sensível: resumo de idempotência sempre por HMAC do servidor.
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;

    let rota = format!("/api/v1/conexoes/colab/logins/{login_id}/codigo");
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let codigo = req.codigo.trim();
            if codigo.is_empty() || codigo.len() > 2048 || codigo.contains(['\r', '\n']) {
                return Err(ErroApi::novo(
                    400,
                    "colab.oauth_codigo_invalido",
                    "Informe o código de autorização do Google em uma única linha.",
                    false,
                ));
            }
            let pool = srv.banco.pool_nucleo();
            let agora = util::agora_unix();

            // A5: reserva atômica da tentativa (`estado = 'trocando_codigo'` + `tentativas_codigo + 1`)
            // evitando race entre duas submissões simultâneas com chaves de idempotência distintas.
            let reservou = sqlx::query(
                "UPDATE colab_logins \
                    SET estado = 'trocando_codigo', \
                        tentativas_codigo = tentativas_codigo + 1, \
                        atualizado_em = ?1 \
                  WHERE login_id = ?2 AND dono_pessoa = ?3 \
                    AND estado = 'aguardando_pessoa' \
                    AND expira_em > ?1 \
                    AND tentativas_codigo < ?4",
            )
            .bind(agora)
            .bind(&login_id)
            .bind(&ator.pessoa)
            .bind(MAX_TENTATIVAS_CODIGO)
            .execute(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;

            let row = sqlx::query(
                "SELECT login_id, conta_id, finalidade, perfil_slug, apelido, area_id, \
                        teto_padrao_min, timeout_ocioso_padrao_s, estado, pkce_verifier_enc, \
                        tentativas_codigo, expira_em \
                   FROM colab_logins \
                  WHERE login_id = ?1 AND dono_pessoa = ?2",
            )
            .bind(&login_id)
            .bind(&ator.pessoa)
            .fetch_optional(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;
            let Some(r) = row else {
                return Err(ErroApi::novo(
                    404,
                    "colab.login_nao_encontrado",
                    "Sessão de login Colab não encontrada.",
                    false,
                ));
            };

            if reservou.rows_affected() == 0 {
                let estado_login: String = r.try_get("estado").unwrap_or_default();
                let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);
                let tentativas: i64 = r.try_get("tentativas_codigo").unwrap_or(0);
                if estado_login == "trocando_codigo" {
                    return Err(ErroApi::novo(
                        409,
                        "colab.login_em_andamento",
                        "Este código de autorização já está sendo validado.",
                        true,
                    ));
                }
                if estado_login != "aguardando_pessoa" {
                    return Err(ErroApi::novo(
                        410,
                        "colab.login_expirado",
                        "Esta sessão de autorização já foi concluída, cancelada ou expirou.",
                        false,
                    ));
                }
                if expira_em <= agora {
                    let _ = sqlx::query(
                        "UPDATE colab_logins SET estado = 'expirado', pkce_verifier_enc = '', \
                                motivo_fim = 'expirado', atualizado_em = ?1 WHERE login_id = ?2",
                    )
                    .bind(agora)
                    .bind(&login_id)
                    .execute(pool)
                    .await;
                    return Err(ErroApi::novo(
                        410,
                        "colab.login_expirado",
                        "O prazo deste link de autorização venceu. Gere um novo link.",
                        false,
                    ));
                }
                if tentativas >= MAX_TENTATIVAS_CODIGO {
                    let _ = sqlx::query(
                        "UPDATE colab_logins SET estado = 'falhou', pkce_verifier_enc = '', \
                                motivo_fim = 'muitas_tentativas', atualizado_em = ?1 WHERE login_id = ?2",
                    )
                    .bind(agora)
                    .bind(&login_id)
                    .execute(pool)
                    .await;
                    return Err(ErroApi::novo(
                        429,
                        "colab.muitas_tentativas",
                        "Limite de 3 tentativas para este código de autorização atingido. Gere um novo link.",
                        false,
                    ));
                }
                return Err(ErroApi::novo(
                    410,
                    "colab.login_expirado",
                    "Sessão de autorização indisponível; gere um novo link.",
                    false,
                ));
            }

            let novas_tent: i64 = r.try_get("tentativas_codigo").unwrap_or(1);

            let encerrar_login_falha = |motivo: &'static str| {
                let pool_ref = pool.clone();
                let lid = login_id.clone();
                async move {
                    let _ = sqlx::query(
                        "UPDATE colab_logins SET estado = 'falhou', pkce_verifier_enc = '', \
                                motivo_fim = ?1, atualizado_em = ?2 \
                          WHERE login_id = ?3 AND estado = 'trocando_codigo'",
                    )
                    .bind(motivo)
                    .bind(util::agora_unix())
                    .bind(&lid)
                    .execute(&pool_ref)
                    .await;
                }
            };

            let verifier_enc: String = r.try_get("pkce_verifier_enc").unwrap_or_default();
            let escopo = EscopoCofre::Pessoa(ator.pessoa.clone());
            let Some(pkce_verifier_raw) = srv
                .agentes
                .cofre
                .abrir_no_escopo(&escopo, &verifier_enc)
            else {
                encerrar_login_falha("pkce_indisponivel").await;
                return Err(ErroApi::novo(
                    410,
                    "colab.login_expirado",
                    "Verificador PKCE indisponível; gere um novo link de autorização.",
                    false,
                ));
            };
            let pkce_verifier = Segredo::novo(pkce_verifier_raw);

            let tok = match est.oauth.trocar_codigo(codigo, &pkce_verifier).await {
                Ok(v) => v,
                Err(e) => {
                    if novas_tent >= MAX_TENTATIVAS_CODIGO {
                        encerrar_login_falha("muitas_tentativas").await;
                    } else {
                        // Erro recuperável com tentativas restantes: devolve ao estado `aguardando_pessoa`.
                        let _ = sqlx::query(
                            "UPDATE colab_logins SET estado = 'aguardando_pessoa', atualizado_em = ?1 \
                              WHERE login_id = ?2 AND estado = 'trocando_codigo'",
                        )
                        .bind(util::agora_unix())
                        .bind(&login_id)
                        .execute(pool)
                        .await;
                    }
                    return Err(erro_colab_para_api(e));
                }
            };
            let adc = tok.authorized_user.clone();

            // Descobre e-mail via OIDC UserInfo/tokeninfo e, se indisponível, via `whoami` do CLI.
            let mut email_ident: Option<String> = est
                .oauth
                .consultar_identidade(&tok.access_token)
                .await
                .ok()
                .map(|id| id.email)
                .filter(|e| e.contains('@') && !e.trim().is_empty());

            let (cli_disp, _) = detectar_cli(&est).await;
            let mut cu_saldo: Option<f64> = None;
            let mut cu_taxa: Option<f64> = None;
            let mut cu_medido: Option<i64> = None;
            let mut ultima_conf: Option<i64> = None;

            if cli_disp {
                if email_ident.is_none()
                    && let Ok(w) = est.executor.conferir_whoami(&adc, false).await
                {
                    email_ident = w.email.filter(|e| e.contains('@') && !e.trim().is_empty());
                }
                if let Ok(uso) = est.executor.consultar_uso(&adc, false).await {
                    cu_saldo = uso.saldo_cu;
                    cu_taxa = uso.taxa_cu_hora;
                    let t = util::agora_unix();
                    cu_medido = Some(t);
                    ultima_conf = Some(t);
                }
            }

            // A3: falha fechado sem sintetizar e-mail falso que burlaria a unicidade de contas.
            let Some(email_final) = email_ident else {
                encerrar_login_falha("identidade_indisponivel").await;
                return Err(ErroApi::novo(
                    502,
                    "colab.oauth_falha_rede",
                    "Não foi possível confirmar o e-mail da conta Google autorizada. Repita a conexão.",
                    true,
                ));
            };
            let masc = mascarar_email(&email_final);
            let impressao = impressao_identidade_email(&email_final);

            let finalidade: String = r.try_get("finalidade").unwrap_or_default();
            let conta_id_opt: Option<String> = r.try_get("conta_id").ok().flatten();
            let perfil_slug: String = r.try_get("perfil_slug").unwrap_or_default();
            let apelido: String = r.try_get("apelido").unwrap_or_default();
            let area_id: Option<String> = r.try_get("area_id").ok().flatten();
            let teto_min: i64 = r.try_get("teto_padrao_min").unwrap_or(30);
            let ocioso_s: i64 = r.try_get("timeout_ocioso_padrao_s").unwrap_or(120);
            let agora_fim = util::agora_unix();

            // B2-R2: toda falha pós-troca OAuth (cofre, UNIQUE concorrente ou SQL) encerra
            // `colab_logins` em `falhou` e zera `pkce_verifier_enc` imediatamente.
            let persistir: Result<ContaColab, ErroApi> = async {
                if finalidade == "reautenticar" {
                    let Some(cid) = conta_id_opt else {
                        encerrar_login_falha("conta_ausente").await;
                        return Err(ErroApi::interno("colab_logins sem conta_id em reautenticar"));
                    };
                    let existente = match obter_conta_dono(pool, &ator.pessoa, &cid).await {
                        Ok(c) => c,
                        Err(e) => {
                            encerrar_login_falha("conta_nao_encontrada").await;
                            return Err(e);
                        }
                    };
                    if existente.impressao_identidade != impressao {
                        // Recusa trocar por outra conta Google já cadastrada sob outro perfil.
                        let outra: Option<String> = sqlx::query_scalar(
                            "SELECT id FROM colab_contas \
                              WHERE dono_pessoa = ?1 AND impressao_identidade = ?2 \
                                AND id != ?3 AND estado != 'removendo'",
                        )
                        .bind(&ator.pessoa)
                        .bind(&impressao)
                        .bind(&cid)
                        .fetch_optional(pool)
                        .await
                        .map_err(|e| erro_sql_colab(&e))?;
                        if outra.is_some() {
                            encerrar_login_falha("conta_duplicada").await;
                            return Err(ErroApi::novo(
                                409,
                                "colab.conta_duplicada",
                                "Esta conta Google já está cadastrada sob outro perfil.",
                                false,
                            ));
                        }
                    }
                    let _ = gravar_ou_atualizar_chave_oauth(
                        &srv,
                        &ator.pessoa,
                        Some(&existente.chave_cofre_id),
                        &existente.perfil_slug,
                        existente.area_id.as_deref(),
                        &adc,
                    )
                    .await?;
                    let etag_novo = novo_etag()?;
                    sqlx::query(
                        "UPDATE colab_contas \
                            SET estado = 'ativa', motivo_estado = '', \
                                identificacao_mascarada = ?1, impressao_identidade = ?2, \
                                cu_saldo = COALESCE(?3, cu_saldo), \
                                cu_taxa_hora = COALESCE(?4, cu_taxa_hora), \
                                cu_medido_em = COALESCE(?5, cu_medido_em), \
                                ultima_conferencia_em = COALESCE(?6, ultima_conferencia_em), \
                                etag = ?7, atualizado_em = ?8 \
                          WHERE id = ?9 AND dono_pessoa = ?10",
                    )
                    .bind(&masc)
                    .bind(&impressao)
                    .bind(cu_saldo)
                    .bind(cu_taxa)
                    .bind(cu_medido)
                    .bind(ultima_conf)
                    .bind(&etag_novo)
                    .bind(agora_fim)
                    .bind(&cid)
                    .bind(&ator.pessoa)
                    .execute(pool)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;

                    let conta = obter_conta_dono(pool, &ator.pessoa, &cid).await?;
                    registrar_auditoria(
                        srv.banco.pool_eventos(),
                        &ator.pessoa,
                        Some(&conta.id),
                        None,
                        conta.area_id.as_deref(),
                        None,
                        EventoAuditoriaColab::ContaReautenticada,
                        None,
                        None,
                        json!({ "perfil_slug": conta.perfil_slug }),
                    )
                    .await;
                    Ok(conta)
                } else {
                    // Verifica duplicidade antes de gravar chave no Cofre v2.
                    let dup: Option<String> = sqlx::query_scalar(
                        "SELECT id FROM colab_contas \
                          WHERE dono_pessoa = ?1 AND impressao_identidade = ?2 AND estado != 'removendo'",
                    )
                    .bind(&ator.pessoa)
                    .bind(&impressao)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                    if dup.is_some() {
                        encerrar_login_falha("conta_duplicada").await;
                        return Err(ErroApi::novo(
                            409,
                            "colab.conta_duplicada",
                            "Esta conta Google já está cadastrada sob outro perfil.",
                            false,
                        ));
                    }

                    let chave_id = gravar_ou_atualizar_chave_oauth(
                        &srv,
                        &ator.pessoa,
                        None,
                        &perfil_slug,
                        area_id.as_deref(),
                        &adc,
                    )
                    .await?;
                    let conta_id = novo_id("clb")?;
                    let etag = novo_etag()?;
                    let ins = sqlx::query(
                        "INSERT INTO colab_contas \
                         (id, escopo_conta, quem_usa, dono_pessoa, perfil_slug, apelido, area_id, \
                          chave_cofre_id, identificacao_mascarada, impressao_identidade, estado, \
                          motivo_estado, usar_public_api, teto_padrao_min, timeout_ocioso_padrao_s, \
                          max_sessoes_simultaneas, cu_saldo, cu_taxa_hora, cu_medido_em, \
                          ultima_conferencia_em, etag, criado_em, atualizado_em) \
                         VALUES (?1, 'pessoal', 'dono', ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'ativa', '', 0, \
                                 ?9, ?10, 2, ?11, ?12, ?13, ?14, ?15, ?16, ?16)",
                    )
                    .bind(&conta_id)
                    .bind(&ator.pessoa)
                    .bind(&perfil_slug)
                    .bind(&apelido)
                    .bind(&area_id)
                    .bind(&chave_id)
                    .bind(&masc)
                    .bind(&impressao)
                    .bind(teto_min)
                    .bind(ocioso_s)
                    .bind(cu_saldo)
                    .bind(cu_taxa)
                    .bind(cu_medido)
                    .bind(ultima_conf)
                    .bind(&etag)
                    .bind(agora_fim)
                    .execute(pool)
                    .await;

                    if let Err(e) = ins {
                        let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                            .bind(&chave_id)
                            .execute(pool)
                            .await;
                        return Err(erro_sql_colab(&e));
                    }

                    let conta = obter_conta_dono(pool, &ator.pessoa, &conta_id).await?;
                    aplicar_padrao_automatico_ao_conectar(&srv, &ator.pessoa, &conta, agora_fim)
                        .await;
                    registrar_auditoria(
                        srv.banco.pool_eventos(),
                        &ator.pessoa,
                        Some(&conta.id),
                        None,
                        conta.area_id.as_deref(),
                        None,
                        EventoAuditoriaColab::ContaConectada,
                        None,
                        None,
                        json!({ "perfil_slug": conta.perfil_slug }),
                    )
                    .await;
                    Ok(conta)
                }
            }
            .await;

            let conta_final = match persistir {
                Ok(c) => c,
                Err(e) => {
                    encerrar_login_falha("erro_persistencia").await;
                    return Err(e);
                }
            };

            let _ = sqlx::query(
                "UPDATE colab_logins SET estado = 'concluido', pkce_verifier_enc = '', \
                        conta_id = ?1, motivo_fim = 'ok', atualizado_em = ?2 WHERE login_id = ?3",
            )
            .bind(&conta_final.id)
            .bind(agora_fim)
            .bind(&login_id)
            .execute(pool)
            .await;

            emitir_sse_conta(&srv, &conta_final);

            Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "conta": conta_para_json(&conta_final),
                })),
            )
                .into_response())
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct CorpoReautenticar {
    desafio_id: Option<String>,
}

/// `POST /api/v1/conexoes/colab/contas/{id}/reautenticar`
pub async fn reautenticar_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoReautenticar = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/colab/contas/{id}/reautenticar");

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let pool = srv.banco.pool_nucleo();
            let conta = obter_conta_dono(pool, &ator.pessoa, &id).await?;
            let alvo = json!({ "conta_id": conta.id });
            let _prova = exigir_titular(
                &srv,
                nucleo,
                &ator,
                &cred,
                "colab.conta.reautenticar",
                &alvo,
                req.desafio_id.as_deref(),
            )
            .await?;

            let agora = util::agora_unix();
            checar_janela_login(&est, &ator.pessoa, agora)?;

            let desafio = est.oauth.gerar_desafio().map_err(erro_colab_para_api)?;
            let login_id = novo_id("cll")?;
            let escopo = EscopoCofre::Pessoa(ator.pessoa.clone());
            let verifier_enc = srv
                .agentes
                .cofre
                .cifrar_no_escopo(&escopo, desafio.code_verifier.expor())
                .map_err(|e| ErroApi::interno(&format!("cifrar pkce: {}", e.mensagem)))?;
            let expira_em = agora.saturating_add(TTL_LOGIN_S);

            sqlx::query(
                "INSERT INTO colab_logins \
                 (login_id, dono_pessoa, conta_id, finalidade, perfil_slug, apelido, area_id, \
                  teto_padrao_min, timeout_ocioso_padrao_s, estado, pkce_verifier_enc, \
                  state_sha256, tentativas_codigo, motivo_fim, expira_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, 'reautenticar', ?4, ?5, ?6, ?7, ?8, 'aguardando_pessoa', \
                         ?9, ?10, 0, '', ?11, ?12, ?12)",
            )
            .bind(&login_id)
            .bind(&ator.pessoa)
            .bind(&conta.id)
            .bind(&conta.perfil_slug)
            .bind(&conta.apelido)
            .bind(&conta.area_id)
            .bind(i64::from(conta.teto_padrao_min))
            .bind(i64::from(conta.timeout_ocioso_padrao_s))
            .bind(&verifier_enc)
            .bind(&desafio.state_sha256)
            .bind(expira_em)
            .bind(agora)
            .execute(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;

            Ok((
                StatusCode::CREATED,
                axum::Json(json!({
                    "ok": true,
                    "login_id": login_id,
                    "auth_url": desafio.auth_url,
                    "redirect_uri": desafio.redirect_uri,
                    "expira_em": expira_em,
                })),
            )
                .into_response())
        },
    )
    .await
}

fn campo_opcional_nulo<'de, D>(de: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(de).map(Some)
}

#[derive(Debug, Deserialize)]
struct CorpoAtualizarConta {
    apelido: Option<String>,
    #[serde(default, deserialize_with = "campo_opcional_nulo")]
    area_id: Option<Option<String>>,
    teto_padrao_min: Option<u32>,
    timeout_ocioso_padrao_s: Option<u32>,
    max_sessoes_simultaneas: Option<u8>,
    usar_public_api: Option<bool>,
    pausada: Option<bool>,
    etag_base: String,
}

/// `PATCH /api/v1/conexoes/colab/contas/{id}`
pub async fn atualizar_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, _est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoAtualizarConta = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/colab/contas/{id}");

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "PATCH",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let pool = srv.banco.pool_nucleo();
            let atual = obter_conta_dono(pool, &ator.pessoa, &id).await?;
            if req.etag_base.trim() != atual.etag {
                return Err(ErroApi::novo(
                    409,
                    "colab.etag_divergente",
                    "A conta foi alterada em outra janela; recarregue antes de salvar.",
                    false,
                ));
            }
            let apelido = match &req.apelido {
                Some(a) => validar_apelido(a).map_err(erro_colab_para_api)?,
                None => atual.apelido.clone(),
            };
            let area_id = match &req.area_id {
                Some(opt) => validar_area_opcional(nucleo, &ator, opt.as_deref()).await?,
                None => atual.area_id.clone(),
            };
            let teto_min = req.teto_padrao_min.unwrap_or(atual.teto_padrao_min);
            if !(1..=1440).contains(&teto_min) {
                return Err(ErroApi::novo(
                    400,
                    "colab.teto_invalido",
                    "teto_padrao_min deve ficar entre 1 e 1440 minutos.",
                    false,
                ));
            }
            let ocioso_s = req
                .timeout_ocioso_padrao_s
                .unwrap_or(atual.timeout_ocioso_padrao_s);
            if !(TETO_OCIOSO_MIN_S..=TETO_OCIOSO_MAX_S).contains(&ocioso_s) {
                return Err(ErroApi::novo(
                    400,
                    "colab.teto_invalido",
                    "timeout_ocioso_padrao_s deve ficar entre 10 e 3600 segundos.",
                    false,
                ));
            }
            let max_ses = req
                .max_sessoes_simultaneas
                .unwrap_or(atual.max_sessoes_simultaneas);
            if !(1..=5).contains(&max_ses) {
                return Err(ErroApi::novo(
                    400,
                    "colab.teto_invalido",
                    "max_sessoes_simultaneas deve ficar entre 1 e 5.",
                    false,
                ));
            }
            let usar_pub = req.usar_public_api.unwrap_or(atual.usar_public_api);
            let novo_estado = match req.pausada {
                Some(true) => "pausada",
                Some(false) => {
                    if atual.estado == EstadoContaColab::LoginVencido {
                        "login_vencido"
                    } else {
                        "ativa"
                    }
                }
                None => atual.estado.as_str(),
            };
            let etag_novo = novo_etag()?;
            let agora = util::agora_unix();

            let res = sqlx::query(
                "UPDATE colab_contas \
                    SET apelido = ?1, area_id = ?2, teto_padrao_min = ?3, \
                        timeout_ocioso_padrao_s = ?4, max_sessoes_simultaneas = ?5, \
                        usar_public_api = ?6, estado = ?7, etag = ?8, atualizado_em = ?9 \
                  WHERE id = ?10 AND dono_pessoa = ?11 AND etag = ?12",
            )
            .bind(&apelido)
            .bind(&area_id)
            .bind(i64::from(teto_min))
            .bind(i64::from(ocioso_s))
            .bind(i64::from(max_ses))
            .bind(i64::from(u8::from(usar_pub)))
            .bind(novo_estado)
            .bind(&etag_novo)
            .bind(agora)
            .bind(&atual.id)
            .bind(&ator.pessoa)
            .bind(&atual.etag)
            .execute(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;
            if res.rows_affected() == 0 {
                return Err(ErroApi::novo(
                    409,
                    "colab.etag_divergente",
                    "Conflito concorrente ao atualizar a conta Colab.",
                    false,
                ));
            }

            let atualizada = obter_conta_dono(pool, &ator.pessoa, &atual.id).await?;
            emitir_sse_conta(&srv, &atualizada);
            registrar_auditoria(
                srv.banco.pool_eventos(),
                &ator.pessoa,
                Some(&atualizada.id),
                None,
                atualizada.area_id.as_deref(),
                None,
                EventoAuditoriaColab::ContaAlterada,
                None,
                None,
                json!({
                    "estado": atualizada.estado.as_str(),
                    "teto_padrao_min": atualizada.teto_padrao_min,
                    "timeout_ocioso_padrao_s": atualizada.timeout_ocioso_padrao_s,
                    "max_sessoes_simultaneas": atualizada.max_sessoes_simultaneas,
                }),
            )
            .await;

            Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "conta": conta_para_json(&atualizada),
                })),
            )
                .into_response())
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct CorpoRemoverConta {
    desafio_id: Option<String>,
    etag_base: String,
}

/// `DELETE /api/v1/conexoes/colab/contas/{id}`
pub async fn remover_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoRemoverConta = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/colab/contas/{id}");

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "DELETE",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let pool = srv.banco.pool_nucleo();
            let conta = obter_conta_dono(pool, &ator.pessoa, &id).await?;
            if req.etag_base.trim() != conta.etag {
                return Err(ErroApi::novo(
                    409,
                    "colab.etag_divergente",
                    "A conta foi alterada em outra janela; recarregue antes de remover.",
                    false,
                ));
            }
            let alvo = json!({ "conta_id": conta.id });
            let _prova = exigir_titular(
                &srv,
                nucleo,
                &ator,
                &cred,
                "colab.conta.remover",
                &alvo,
                req.desafio_id.as_deref(),
            )
            .await?;

            // Marca como removendo para bloquear novas alocações enquanto encerra sessões.
            let _ = sqlx::query(
                "UPDATE colab_contas SET estado = 'removendo', atualizado_em = ?1 \
                  WHERE id = ?2 AND dono_pessoa = ?3",
            )
            .bind(util::agora_unix())
            .bind(&conta.id)
            .bind(&ator.pessoa)
            .execute(pool)
            .await;

            // Encerra sessões ativas gerenciadas pelo CorpPane nesta conta.
            let ativas: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT id, sessao_colab, endpoint_remoto FROM colab_execucoes \
                  WHERE conta_id = ?1 AND estado IN ('alocando', 'rodando', 'encerrando')",
            )
            .bind(&conta.id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();

            let mut sessoes_encerradas: u64 = 0;
            let cred_adc = abrir_credencial_cofre(&srv, &conta).await.ok();
            let (cli_disp, _) = detectar_cli(&est).await;

            for (ex_id, sessao_colab, endpoint_remoto) in &ativas {
                let sinal = {
                    let mapa = travar(&est.execucoes_vivas);
                    mapa.get(ex_id).map(|v| v.cancelar.clone())
                };
                if let Some(tx) = sinal {
                    let _ = tx.send(true);
                    sessoes_encerradas = sessoes_encerradas.saturating_add(1);
                } else if cli_disp && let Some(ref adc) = cred_adc {
                    let alvo_stop = if !endpoint_remoto.is_empty() {
                        endpoint_remoto.as_str()
                    } else {
                        sessao_colab.as_str()
                    };
                    if est
                        .executor
                        .encerrar_sessao(adc, conta.usar_public_api, alvo_stop)
                        .await
                        .is_ok()
                    {
                        sessoes_encerradas = sessoes_encerradas.saturating_add(1);
                    }
                }
            }

            // M5: remove registros de execução, conta e chave OAuth do Cofre v2 atomicamente; se a
            // transação falhar (ex.: SQLITE_BUSY), restaura o estado anterior para nunca travar o slug.
            let estado_anterior = conta.estado.as_str().to_owned();
            let remover_tx: Result<(), ErroApi> = async {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|e| ErroApi::interno(&e.to_string()))?;
                sqlx::query("DELETE FROM colab_execucoes WHERE conta_id = ?1")
                    .bind(&conta.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                sqlx::query("DELETE FROM colab_padroes_area WHERE conta_id = ?1")
                    .bind(&conta.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                sqlx::query("DELETE FROM colab_logins WHERE conta_id = ?1")
                    .bind(&conta.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                sqlx::query("DELETE FROM colab_contas WHERE id = ?1 AND dono_pessoa = ?2")
                    .bind(&conta.id)
                    .bind(&ator.pessoa)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1 AND dono_ou_app_id = ?2")
                    .bind(&conta.chave_cofre_id)
                    .bind(&ator.pessoa)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sql_colab(&e))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroApi::interno(&e.to_string()))?;
                Ok(())
            }
            .await;

            if let Err(e) = remover_tx {
                let _ = sqlx::query(
                    "UPDATE colab_contas SET estado = ?1, atualizado_em = ?2 \
                      WHERE id = ?3 AND dono_pessoa = ?4 AND estado = 'removendo'",
                )
                .bind(&estado_anterior)
                .bind(util::agora_unix())
                .bind(&conta.id)
                .bind(&ator.pessoa)
                .execute(pool)
                .await;
                return Err(e);
            }

            {
                let mut ext_map = travar(&est.sessoes_externas);
                ext_map.remove(&conta.id);
            }

            promover_proximo_padrao_se_preciso(&srv, &ator.pessoa, &conta.perfil_slug).await;

            let mut removida = conta.clone();
            removida.estado = EstadoContaColab::Removendo;
            emitir_sse_conta(&srv, &removida);
            registrar_auditoria(
                srv.banco.pool_eventos(),
                &ator.pessoa,
                Some(&conta.id),
                None,
                conta.area_id.as_deref(),
                None,
                EventoAuditoriaColab::ContaRemovida,
                None,
                None,
                json!({
                    "perfil_slug": conta.perfil_slug,
                    "sessoes_encerradas": sessoes_encerradas,
                }),
            )
            .await;

            Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "sessoes_encerradas": sessoes_encerradas,
                })),
            )
                .into_response())
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct CorpoDefinirPadrao {
    area_id: String,
    conta_id: String,
}

/// `PUT /api/v1/conexoes/colab/padrao`
pub async fn definir_padrao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, _est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoDefinirPadrao = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "PUT",
        "/api/v1/conexoes/colab/padrao",
        &chave_idem,
        &resumo,
        || async {
            let area_id = req.area_id.trim();
            if area_id.is_empty() || area_id.len() > 64 {
                return Err(ErroApi::invalido(
                    "area_id deve ser '*' ou o identificador de uma área.",
                ));
            }
            let pool = srv.banco.pool_nucleo();
            if area_id != "*" {
                let _ = validar_area_opcional(nucleo, &ator, Some(area_id)).await?;
            }
            let conta = obter_conta_dono(pool, &ator.pessoa, req.conta_id.trim()).await?;
            let agora = util::agora_unix();

            sqlx::query(
                "INSERT INTO colab_padroes_area (dono_pessoa, area_id, conta_id, definido_em) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(dono_pessoa, area_id) DO UPDATE SET \
                     conta_id = excluded.conta_id, \
                     definido_em = excluded.definido_em",
            )
            .bind(&ator.pessoa)
            .bind(area_id)
            .bind(&conta.id)
            .bind(agora)
            .execute(pool)
            .await
            .map_err(|e| erro_sql_colab(&e))?;

            registrar_auditoria(
                srv.banco.pool_eventos(),
                &ator.pessoa,
                Some(&conta.id),
                None,
                (area_id != "*").then_some(area_id),
                None,
                EventoAuditoriaColab::PadraoDefinido,
                None,
                None,
                json!({ "area_id": area_id, "perfil_slug": conta.perfil_slug }),
            )
            .await;

            let padrao = PadraoAreaColab {
                dono_pessoa: ator.pessoa.clone(),
                area_id: area_id.to_owned(),
                conta_id: conta.id,
                definido_em: agora,
            };
            Ok((
                StatusCode::OK,
                axum::Json(json!({ "ok": true, "padrao": padrao })),
            )
                .into_response())
        },
    )
    .await
}

/// `DELETE /api/v1/conexoes/colab/padrao?area_id=*|<area_id>`
pub async fn remover_padrao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, _est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let Some(area_id) = qs
        .get("area_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return Err(ErroApi::invalido(
            "Parâmetro de consulta area_id é obrigatório.",
        ));
    };
    if area_id.len() > 64 {
        return Err(ErroApi::invalido("area_id excede 64 caracteres."));
    }
    sqlx::query("DELETE FROM colab_padroes_area WHERE dono_pessoa = ?1 AND area_id = ?2")
        .bind(&ator.pessoa)
        .bind(area_id)
        .execute(srv.banco.pool_nucleo())
        .await
        .map_err(|e| erro_sql_colab(&e))?;
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

/// `POST /api/v1/conexoes/colab/contas/{id}/conferir`
pub async fn conferir_conta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let _ = chave_idempotencia(&cab)?;
    let pool = srv.banco.pool_nucleo();
    let conta = obter_conta_dono(pool, &ator.pessoa, &id).await?;
    let agora = util::agora_unix();
    checar_janela_conferir(&est, &conta.id, agora)?;

    let cred = abrir_credencial_cofre(&srv, &conta).await?;
    let who = est
        .executor
        .conferir_whoami(&cred, conta.usar_public_api)
        .await;
    if let Err(e) = who {
        if e.codigo == CodigoErroColab::LoginVencido {
            let vencida = marcar_login_vencido(&srv, &conta, "invalid_grant", None).await;
            return Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "conta": conta_para_json(&vencida),
                    "sessoes_remotas": [],
                })),
            )
                .into_response());
        }
        return Err(erro_colab_para_api(e));
    }

    let uso = match est
        .executor
        .consultar_uso(&cred, conta.usar_public_api)
        .await
    {
        Ok(u) => u,
        Err(e) if e.codigo == CodigoErroColab::LoginVencido => {
            let vencida = marcar_login_vencido(&srv, &conta, "invalid_grant", None).await;
            return Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "conta": conta_para_json(&vencida),
                    "sessoes_remotas": [],
                })),
            )
                .into_response());
        }
        Err(e) => return Err(erro_colab_para_api(e)),
    };

    let sessoes_cli: Vec<SessaoRemotaColab> = est
        .executor
        .listar_sessoes(&cred, conta.usar_public_api)
        .await
        .unwrap_or_default();

    let gerenciadas: HashMap<String, (String, String, i64)> =
        sqlx::query_as::<_, (String, String, String, i64)>(
            "SELECT id, sessao_colab, endpoint_remoto, iniciada_em FROM colab_execucoes \
          WHERE conta_id = ?1 AND estado IN ('alocando', 'rodando', 'encerrando')",
        )
        .bind(&conta.id)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .flat_map(|(eid, ses, ep, ini)| {
            let mut pairs = Vec::new();
            if !ep.is_empty() {
                pairs.push((ep, (eid.clone(), ses.clone(), ini)));
            }
            if !ses.is_empty() {
                pairs.push((ses.clone(), (eid, ses, ini)));
            }
            pairs
        })
        .collect();

    let mut externas = Vec::new();
    let mut sessoes_json = Vec::with_capacity(sessoes_cli.len());
    for s in &sessoes_cli {
        let nome_opt = (!s.sem_estado_local && !s.nome.is_empty()).then(|| s.nome.clone());
        let shape_opt = (!s.shape.is_empty()).then(|| s.shape.clone());
        let variant_opt = (!s.variant.is_empty()).then(|| s.variant.clone());
        let match_ger = gerenciadas
            .get(&s.endpoint)
            .or_else(|| nome_opt.as_deref().and_then(|n| gerenciadas.get(n)));
        let (origem, exec_id, sessao_colab, iniciada_em) = match match_ger {
            Some((eid, sc, ini)) => ("corppane", Some(eid.clone()), Some(sc.clone()), Some(*ini)),
            None => {
                externas.push(SessaoExternaCache {
                    conta_id: conta.id.clone(),
                    perfil_slug: conta.perfil_slug.clone(),
                    endpoint: s.endpoint.clone(),
                    acelerador: s.hardware.clone(),
                    shape: shape_opt.clone(),
                    variant: variant_opt.clone(),
                });
                ("externa", None, nome_opt, None)
            }
        };
        sessoes_json.push(json!({
            "conta_id": conta.id,
            "perfil_slug": conta.perfil_slug,
            "execucao_id": exec_id,
            "sessao_colab": sessao_colab,
            "endpoint": s.endpoint,
            "endpoint_remoto": s.endpoint,
            "acelerador": s.hardware,
            "hardware": s.hardware,
            "shape": shape_opt,
            "variant": variant_opt,
            "origem": origem,
            "iniciada_em": iniciada_em,
        }));
    }
    {
        let mut ext_map = travar(&est.sessoes_externas);
        if externas.is_empty() {
            ext_map.remove(&conta.id);
        } else {
            ext_map.insert(conta.id.clone(), externas);
        }
    }

    let novo_estado = if conta.estado == EstadoContaColab::Pausada {
        "pausada"
    } else {
        "ativa"
    };
    let etag_novo = novo_etag()?;
    sqlx::query(
        "UPDATE colab_contas \
            SET estado = ?1, motivo_estado = '', \
                cu_saldo = COALESCE(?2, cu_saldo), \
                cu_taxa_hora = COALESCE(?3, cu_taxa_hora), \
                cu_medido_em = ?4, ultima_conferencia_em = ?4, \
                etag = ?5, atualizado_em = ?4 \
          WHERE id = ?6 AND dono_pessoa = ?7",
    )
    .bind(novo_estado)
    .bind(uso.saldo_cu)
    .bind(uso.taxa_cu_hora)
    .bind(agora)
    .bind(&etag_novo)
    .bind(&conta.id)
    .bind(&ator.pessoa)
    .execute(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;

    let atualizada = obter_conta_dono(pool, &ator.pessoa, &conta.id).await?;
    emitir_sse_conta(&srv, &atualizada);
    registrar_auditoria(
        srv.banco.pool_eventos(),
        &ator.pessoa,
        Some(&atualizada.id),
        None,
        atualizada.area_id.as_deref(),
        None,
        EventoAuditoriaColab::UsoMedido,
        None,
        None,
        json!({
            "cu_saldo": atualizada.cu_saldo,
            "cu_taxa_hora": atualizada.cu_taxa_hora,
            "sessoes_remotas": sessoes_cli.len(),
        }),
    )
    .await;

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "conta": conta_para_json(&atualizada),
            "sessoes_remotas": sessoes_json,
        })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct CorpoEncerrarSessao {
    endpoint: String,
}

/// `POST /api/v1/conexoes/colab/contas/{id}/sessoes/encerrar`
pub async fn encerrar_sessao_remota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoEncerrarSessao = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/colab/contas/{id}/sessoes/encerrar");

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let ep = req.endpoint.trim();
            if ep.is_empty()
                || ep.len() > 128
                || !ep
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(ErroApi::invalido(
                    "Endpoint de sessão Colab fora do formato.",
                ));
            }
            let pool = srv.banco.pool_nucleo();
            let conta = obter_conta_dono(pool, &ator.pessoa, &id).await?;
            let cred = abrir_credencial_cofre(&srv, &conta).await?;
            if let Err(e) = est
                .executor
                .encerrar_sessao(&cred, conta.usar_public_api, ep)
                .await
            {
                if e.codigo == CodigoErroColab::LoginVencido {
                    let _ = marcar_login_vencido(&srv, &conta, "invalid_grant", None).await;
                }
                return Err(erro_colab_para_api(e));
            }
            let agora = util::agora_unix();
            let exec_id: Option<String> = sqlx::query_scalar(
                "SELECT id FROM colab_execucoes \
                  WHERE conta_id = ?1 AND (endpoint_remoto = ?2 OR sessao_colab = ?2) \
                    AND estado IN ('alocando', 'rodando', 'encerrando') \
                  ORDER BY iniciada_em DESC LIMIT 1",
            )
            .bind(&conta.id)
            .bind(ep)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();

            if let Some(ref eid) = exec_id {
                let _ = sqlx::query(
                    "UPDATE colab_execucoes \
                        SET estado = 'cancelada', encerrada_em = ?1, atualizado_em = ?1 \
                      WHERE id = ?2",
                )
                .bind(agora)
                .bind(eid)
                .execute(pool)
                .await;
                if let Ok(ex) = obter_execucao_dono(pool, &ator.pessoa, eid).await {
                    emitir_sse_execucao(&srv, &ator.pessoa, &ex);
                }
            }
            {
                let mut ext_map = travar(&est.sessoes_externas);
                if let Some(lista) = ext_map.get_mut(&conta.id) {
                    lista.retain(|s| s.endpoint != ep);
                }
            }
            // M4: ação manual NÃO emite `colab.orfa.encerrada` (exclusivo do reconciliador);
            // emite `colab.conta.alterada` para atualizar a lista de sessões na UI sem toast falso.
            emitir_sse_conta(&srv, &conta);
            Ok((
                StatusCode::OK,
                axum::Json(json!({ "ok": true, "endpoint": ep })),
            )
                .into_response())
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct CorpoCriarExecucao {
    #[serde(default)]
    conta_id: Option<String>,
    #[serde(default)]
    area_id: Option<String>,
    acelerador: String,
    high_mem: Option<bool>,
    codigo_python: Option<String>,
    script_caminho: Option<String>,
    args: Option<Vec<String>>,
    teto_total_s: Option<u32>,
    timeout_ocioso_s: Option<u32>,
}

fn codigo_api_rotacionavel(codigo: &str) -> bool {
    matches!(
        codigo,
        "colab.login_vencido"
            | "colab.conta_pausada"
            | "colab.conta_indisponivel"
            | "colab.limite_sessoes"
            | "colab.sem_cota"
            | "colab.acelerador_indisponivel"
    )
}

/// `POST /api/v1/conexoes/colab/execucoes`
pub async fn criar_execucao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    garantir_backfill_padroes_iniciais(&srv, &est).await;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let req: CorpoCriarExecucao = json_corpo(&corpo)?;
    let resumo = util::sha256_hex(&corpo);

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/conexoes/colab/execucoes",
        &chave_idem,
        &resumo,
        || async {
            let pool = srv.banco.pool_nucleo();
            let acelerador =
                AceleradorColab::parse(&req.acelerador).map_err(erro_colab_para_api)?;
            let fonte = match (req.codigo_python.as_deref(), req.script_caminho.as_deref()) {
                (Some(cod), None) if !cod.trim().is_empty() => {
                    FonteScriptColab::CodigoInline(cod.to_owned())
                }
                (None, Some(cam)) if !cam.trim().is_empty() => {
                    FonteScriptColab::Arquivo(PathBuf::from(cam.trim()))
                }
                _ => {
                    return Err(ErroApi::invalido(
                        "Informe exatamente um entre codigo_python ou script_caminho.",
                    ));
                }
            };

            let conta_pedida = req
                .conta_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"));
            let area_req = req
                .area_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let candidatos: Vec<ContaColab> = if let Some(alvo) = conta_pedida {
                vec![obter_conta_dono(pool, &ator.pessoa, alvo).await?]
            } else {
                selecionar_candidatos_para_agente(pool, &ator.pessoa, None, area_req).await?
            };

            let total_cand = candidatos.len();
            let mut exec_criada = None;
            for (idx, conta) in candidatos.into_iter().enumerate() {
                // B1: sem clamp silencioso — valores fora de `15..=86400` retornam `400 colab.teto_invalido`.
                let teto_total_s = req
                    .teto_total_s
                    .unwrap_or_else(|| conta.teto_padrao_min.saturating_mul(60));
                let timeout_ocioso_s = req
                    .timeout_ocioso_s
                    .unwrap_or(conta.timeout_ocioso_padrao_s);
                validar_tetos(teto_total_s, timeout_ocioso_s).map_err(erro_colab_para_api)?;

                // C1: reautoriza ACL da área da conta antes de resolver `raiz_area` (e, se ausente,
                // `PoliticaSegredosColab` falha fechado com `403 colab.fora_da_area` para arquivos).
                let raiz_area = match conta.area_id.as_deref() {
                    Some(aid) => {
                        let (reg, _) = nucleo.areas_srv.autorizar_ativa(&ator, aid, true).await?;
                        nucleo
                            .areas_srv
                            .caminho_area_sync(&reg.id)
                            .and_then(|p| fs::canonicalize(p).ok())
                    }
                    None => None,
                };

                match iniciar_execucao_interna(
                    &srv,
                    &est,
                    &conta,
                    ParametrosExecucao {
                        origem: OrigemExecucaoColab::ApiHumana,
                        area_id: conta.area_id.clone(),
                        raiz_area,
                        conversa_id: None,
                        rotina_id: None,
                        acelerador,
                        high_mem: req.high_mem.unwrap_or(false),
                        fonte: fonte.clone(),
                        args: req.args.clone().unwrap_or_default(),
                        entradas: Vec::new(),
                        saidas: Vec::new(),
                        teto_total_s,
                        timeout_ocioso_s,
                        contaminada_a4: false,
                        segredos_extras: Vec::new(),
                        redator_conversa: None,
                    },
                )
                .await
                {
                    Ok((execucao, _notify)) => {
                        exec_criada = Some(execucao);
                        break;
                    }
                    Err(e) if idx + 1 < total_cand && codigo_api_rotacionavel(&e.codigo) => {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }

            let Some(execucao) = exec_criada else {
                return Err(ErroApi::novo(
                    503,
                    "colab.conta_indisponivel",
                    "Nenhuma conta Google Colab disponível pôde iniciar a execução.",
                    true,
                ));
            };

            Ok((
                StatusCode::CREATED,
                axum::Json(json!({
                    "ok": true,
                    "execucao": execucao_para_json(&execucao),
                })),
            )
                .into_response())
        },
    )
    .await
}

/// `GET /api/v1/conexoes/colab/execucoes/{id}`
pub async fn detalhe_execucao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, _est) = exigir_humano_completo(&srv, &ident).await?;
    let ex = obter_execucao_dono(srv.banco.pool_nucleo(), &ator.pessoa, &id).await?;
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "execucao": execucao_para_json(&ex),
        })),
    )
        .into_response())
}

/// `POST /api/v1/conexoes/colab/execucoes/{id}/cancelar`
pub async fn cancelar_execucao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (ator, _nucleo, est) = exigir_humano_completo(&srv, &ident).await?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_acao(&cab)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let rota = format!("/api/v1/conexoes/colab/execucoes/{id}/cancelar");
    let resumo = util::sha256_hex(rota.as_bytes());

    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave_idem,
        &resumo,
        || async {
            let ex = cancelar_execucao_interna(&srv, &est, &ator.pessoa, &id).await?;
            Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "execucao": execucao_para_json(&ex),
                })),
            )
                .into_response())
        },
    )
    .await
}

// ------------------------------------------------------------------ núcleo de execução assíncrona

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultadoEsperaColab {
    Rodando,
    Concluida,
    Falhou(CodigoErroColab),
}

const fn erro_rotacionavel(cod: CodigoErroColab) -> bool {
    matches!(
        cod,
        CodigoErroColab::LoginVencido
            | CodigoErroColab::ContaPausada
            | CodigoErroColab::LimiteSessoes
            | CodigoErroColab::SemCota
            | CodigoErroColab::AceleradorIndisponivel
    )
}

#[derive(Clone)]
struct ParametrosExecucao {
    origem: OrigemExecucaoColab,
    area_id: Option<String>,
    raiz_area: Option<PathBuf>,
    conversa_id: Option<i64>,
    rotina_id: Option<String>,
    acelerador: AceleradorColab,
    high_mem: bool,
    fonte: FonteScriptColab,
    args: Vec<String>,
    entradas: Vec<ArquivoUploadColab>,
    saidas: Vec<ArquivoDownloadColab>,
    teto_total_s: u32,
    timeout_ocioso_s: u32,
    contaminada_a4: bool,
    segredos_extras: Vec<Segredo>,
    redator_conversa: Option<Arc<RedatorSegredos>>,
}

async fn iniciar_execucao_interna(
    srv: &Arc<Srv>,
    est: &Arc<EstadoColab>,
    conta: &ContaColab,
    params: ParametrosExecucao,
) -> Result<(ExecucaoRegistro, watch::Receiver<ResultadoEsperaColab>), ErroApi> {
    match conta.estado {
        EstadoContaColab::Ativa => {}
        EstadoContaColab::LoginVencido => {
            return Err(ErroApi::novo(
                401,
                "colab.login_vencido",
                "Sessão Google desta conta venceu. Reautentique em Conexões → Colab.",
                false,
            ));
        }
        EstadoContaColab::Pausada => {
            return Err(ErroApi::novo(
                403,
                "colab.conta_pausada",
                "Esta conta Colab está pausada. Retome-a antes de executar.",
                false,
            ));
        }
        EstadoContaColab::Erro | EstadoContaColab::Removendo => {
            return Err(ErroApi::novo(
                409,
                "colab.conta_indisponivel",
                "Esta conta Colab não está disponível para execução agora.",
                false,
            ));
        }
    }

    let pool = srv.banco.pool_nucleo();
    let ativas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM colab_execucoes \
          WHERE conta_id = ?1 AND estado IN ('alocando', 'rodando', 'encerrando')",
    )
    .bind(&conta.id)
    .fetch_one(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    if ativas >= i64::from(conta.max_sessoes_simultaneas) {
        return Err(ErroApi::novo(
            429,
            "colab.limite_sessoes",
            "Limite de sessões simultâneas desta conta atingido.",
            true,
        ));
    }

    // Trava de taint (_contaminado_a4) ANTES de alocar VM.
    if params.contaminada_a4 {
        let tem_arquivo = !params.entradas.is_empty()
            || !params.saidas.is_empty()
            || matches!(params.fonte, FonteScriptColab::Arquivo(_));
        if tem_arquivo {
            registrar_auditoria(
                srv.banco.pool_eventos(),
                &conta.dono_pessoa,
                Some(&conta.id),
                None,
                params.area_id.as_deref(),
                params.conversa_id,
                EventoAuditoriaColab::ConversaContaminadaBloqueada,
                Some(params.acelerador.as_str()),
                None,
                json!({ "origem": params.origem.as_str() }),
            )
            .await;
            return Err(ErroApi::novo(
                403,
                "colab.conversa_contaminada",
                "Conversa contaminada por dado externo não pode enviar/gravar arquivos locais no Colab.",
                false,
            ));
        }
    }

    // M6: abre a credencial antes da pré-alocação para bloquear também vazamento do próprio
    // `refresh_token`/`client_secret` (além dos segredos da conversa) ANTES de gravar `colab_execucoes`.
    let cred = abrir_credencial_cofre(srv, conta).await?;
    let mut segredos_pre: Vec<&Segredo> = Vec::with_capacity(params.segredos_extras.len() + 2);
    segredos_pre.push(&cred.refresh_token);
    segredos_pre.push(&cred.client_secret);
    for s in &params.segredos_extras {
        segredos_pre.push(s);
    }

    // Validação fail-closed de segredos, args e caminhos ANTES de alocar VM.
    let mut politica = PoliticaSegredosColab::nova(params.raiz_area.clone());
    politica = politica.com_pasta_bloqueada(srv.cfg.pasta_dados.clone());
    let script_sha256 = match validar_pre_alocacao(
        &politica,
        &params,
        &segredos_pre,
        params.redator_conversa.as_deref(),
    ) {
        Ok(sha) => sha,
        Err(e) => {
            if e.codigo == CodigoErroColab::SegredoBloqueado {
                registrar_auditoria(
                    srv.banco.pool_eventos(),
                    &conta.dono_pessoa,
                    Some(&conta.id),
                    None,
                    params.area_id.as_deref(),
                    params.conversa_id,
                    EventoAuditoriaColab::ArquivoBloqueadoSegredo,
                    Some(params.acelerador.as_str()),
                    None,
                    json!({ "regra": "politica_segredos_colab" }),
                )
                .await;
            }
            return Err(erro_colab_para_api(e));
        }
    };

    let exec_id = novo_id("cex")?;
    let sessao_colab = format!("cp-{}", &exec_id[4..16]);
    let entradas_json = serde_json::to_string(
        &params
            .entradas
            .iter()
            .map(|e| e.remoto.as_str())
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_owned());
    let saidas_json = serde_json::to_string(
        &params
            .saidas
            .iter()
            .map(|s| json!({ "remoto": s.remoto, "local": s.local.to_string_lossy() }))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_owned());
    let agora = util::agora_unix();

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sql_colab(&e))?;
    let ativas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM colab_execucoes \
          WHERE conta_id = ?1 AND estado IN ('alocando', 'rodando', 'encerrando')",
    )
    .bind(&conta.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    if ativas >= i64::from(conta.max_sessoes_simultaneas) {
        return Err(ErroApi::novo(
            429,
            "colab.limite_sessoes",
            "Limite de sessões simultâneas desta conta atingido.",
            true,
        ));
    }
    sqlx::query(
        "INSERT INTO colab_execucoes \
         (id, conta_id, dono_pessoa, area_id, conversa_id, rotina_id, origem, sessao_colab, \
          endpoint_remoto, acelerador, high_mem, teto_total_s, timeout_ocioso_s, script_sha256, \
          entradas_json, saidas_json, estado, codigo_saida, motivo_erro, saida_resumo, \
          contaminada, iniciada_em, encerrada_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                 'alocando', NULL, '', '', ?16, ?17, NULL, ?17)",
    )
    .bind(&exec_id)
    .bind(&conta.id)
    .bind(&conta.dono_pessoa)
    .bind(&params.area_id)
    .bind(params.conversa_id)
    .bind(&params.rotina_id)
    .bind(params.origem.as_str())
    .bind(&sessao_colab)
    .bind(params.acelerador.as_str())
    .bind(i64::from(u8::from(params.high_mem)))
    .bind(i64::from(params.teto_total_s))
    .bind(i64::from(params.timeout_ocioso_s))
    .bind(&script_sha256)
    .bind(&entradas_json)
    .bind(&saidas_json)
    .bind(i64::from(u8::from(params.contaminada_a4)))
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    tx.commit().await.map_err(|e| erro_sql_colab(&e))?;

    let execucao_inicial = obter_execucao_dono(pool, &conta.dono_pessoa, &exec_id).await?;
    emitir_sse_execucao(srv, &conta.dono_pessoa, &execucao_inicial);
    registrar_auditoria(
        srv.banco.pool_eventos(),
        &conta.dono_pessoa,
        Some(&conta.id),
        Some(&exec_id),
        params.area_id.as_deref(),
        params.conversa_id,
        EventoAuditoriaColab::ExecucaoIniciada,
        Some(params.acelerador.as_str()),
        None,
        json!({
            "origem": params.origem.as_str(),
            "sessao_colab": sessao_colab,
            "teto_total_s": params.teto_total_s,
            "timeout_ocioso_s": params.timeout_ocioso_s,
        }),
    )
    .await;

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (concluida_tx, concluida_rx) = watch::channel(ResultadoEsperaColab::Rodando);
    {
        let mut mapa = travar(&est.execucoes_vivas);
        mapa.insert(
            exec_id.clone(),
            ExecucaoViva {
                cancelar: cancel_tx,
            },
        );
    }

    let pedido = PedidoExecucaoColab {
        perfil_slug: conta.perfil_slug.clone(),
        acelerador: params.acelerador,
        high_mem: params.high_mem,
        usar_public_api: conta.usar_public_api,
        fonte: params.fonte,
        args: params.args,
        entradas: params.entradas,
        saidas: params.saidas,
        envs: Vec::new(),
        teto_total_s: params.teto_total_s,
        timeout_ocioso_s: params.timeout_ocioso_s,
        sessao_override: Some(sessao_colab),
        prazo_wall_clock_override: None,
        conversa_contaminada_a4: params.contaminada_a4,
    };

    let srv_bg = Arc::clone(srv);
    let est_bg = Arc::clone(est);
    let conta_bg = conta.clone();
    let exec_id_bg = exec_id.clone();
    let area_bg = params.area_id;
    let conv_bg = params.conversa_id;
    let rotina_bg = params.rotina_id;
    let segredos_bg = params.segredos_extras;
    let redator_conv_bg = params.redator_conversa;

    tokio::spawn(async move {
        let pool_bg = srv_bg.banco.pool_nucleo();
        let _ = sqlx::query(
            "UPDATE colab_execucoes SET estado = 'rodando', atualizado_em = ?1 \
              WHERE id = ?2 AND estado = 'alocando'",
        )
        .bind(util::agora_unix())
        .bind(&exec_id_bg)
        .execute(pool_bg)
        .await;
        if let Ok(ex_rod) = obter_execucao_dono(pool_bg, &conta_bg.dono_pessoa, &exec_id_bg).await {
            emitir_sse_execucao(&srv_bg, &conta_bg.dono_pessoa, &ex_rod);
        }

        let mut redator = RedatorColab::novo();
        redator.adicionar(cred.refresh_token.clone());
        redator.adicionar(cred.client_secret.clone());
        let segredos_refs: Vec<&Segredo> = segredos_bg.iter().collect();
        for s in &segredos_bg {
            redator.adicionar(s.clone());
        }

        // C2: persiste `endpoint_remoto` em tempo real assim que `sessions.json` recebe o endpoint,
        // garantindo que o reconciliador anti-órfão reconheça a sessão mesmo após crash/restart.
        let (ep_tx, mut ep_rx) = watch::channel::<Option<String>>(None);
        let pool_ep = pool_bg.clone();
        let eid_ep = exec_id_bg.clone();
        let task_ep = tokio::spawn(async move {
            while ep_rx.changed().await.is_ok() {
                let ep_opt = ep_rx.borrow().clone();
                if let Some(ep) = ep_opt
                    && !ep.is_empty()
                {
                    let _ = sqlx::query(
                        "UPDATE colab_execucoes SET endpoint_remoto = ?1, atualizado_em = ?2 \
                          WHERE id = ?3",
                    )
                    .bind(&ep)
                    .bind(util::agora_unix())
                    .bind(&eid_ep)
                    .execute(&pool_ep)
                    .await;
                }
            }
        });

        let inicio_ms = util::agora_unix().saturating_mul(1000);
        let res = est_bg
            .executor
            .executar_observando(
                &cred,
                &pedido,
                &politica,
                &segredos_refs,
                Some(cancel_rx),
                Some(ep_tx),
            )
            .await;
        let _ = task_ep.await;
        let fim_s = util::agora_unix();
        let dur_ms = fim_s.saturating_mul(1000).saturating_sub(inicio_ms).max(0);

        let aplicar_redacao_total = |texto: &str| -> String {
            let r1 = redator.redigir(texto);
            let r2 = match &redator_conv_bg {
                Some(rc) => rc.redigir_texto(&r1),
                None => r1,
            };
            remover_controles_m73(&r2)
        };

        let resultado_espera = match res {
            Ok(ok_res) => {
                let estado_fim = if ok_res.codigo_saida == 0 {
                    EstadoExecucaoColab::Concluida
                } else {
                    EstadoExecucaoColab::Falhou
                };
                let resumo_cercado = recercar_saida_colab_com(
                    &conta_bg.perfil_slug,
                    pedido.acelerador,
                    &ok_res.saida_cercada,
                    &redator,
                    aplicar_redacao_total,
                )
                .texto_cercado;
                let _ = sqlx::query(
                    "UPDATE colab_execucoes \
                        SET estado = ?1, endpoint_remoto = COALESCE(?2, endpoint_remoto), \
                            codigo_saida = ?3, saida_resumo = ?4, \
                            encerrada_em = ?5, atualizado_em = ?5 \
                      WHERE id = ?6",
                )
                .bind(estado_fim.as_str())
                .bind(ok_res.endpoint_remoto.as_deref())
                .bind(i64::from(ok_res.codigo_saida))
                .bind(&resumo_cercado)
                .bind(fim_s)
                .bind(&exec_id_bg)
                .execute(pool_bg)
                .await;

                let ev_aud = if ok_res.codigo_saida == 0 {
                    EventoAuditoriaColab::ExecucaoConcluida
                } else {
                    EventoAuditoriaColab::ExecucaoFalhou
                };
                registrar_auditoria(
                    srv_bg.banco.pool_eventos(),
                    &conta_bg.dono_pessoa,
                    Some(&conta_bg.id),
                    Some(&exec_id_bg),
                    area_bg.as_deref(),
                    conv_bg,
                    ev_aud,
                    Some(pedido.acelerador.as_str()),
                    Some(i64::try_from(ok_res.duracao_ms).unwrap_or(dur_ms)),
                    json!({
                        "codigo_saida": ok_res.codigo_saida,
                        "auto_stop_confirmado": ok_res.auto_stop_confirmado,
                    }),
                )
                .await;
                ResultadoEsperaColab::Concluida
            }
            Err(err) => {
                let (estado_fim, ev_aud) = match err.codigo {
                    CodigoErroColab::TimeoutTotal => (
                        EstadoExecucaoColab::TimeoutTotal,
                        EventoAuditoriaColab::ExecucaoTimeout,
                    ),
                    CodigoErroColab::TimeoutOcioso => (
                        EstadoExecucaoColab::TimeoutOcioso,
                        EventoAuditoriaColab::ExecucaoTimeout,
                    ),
                    CodigoErroColab::Cancelada => (
                        EstadoExecucaoColab::Cancelada,
                        EventoAuditoriaColab::ExecucaoCancelada,
                    ),
                    CodigoErroColab::LoginVencido => (
                        EstadoExecucaoColab::LoginVencido,
                        EventoAuditoriaColab::LoginVencido,
                    ),
                    _ => (
                        EstadoExecucaoColab::Falhou,
                        EventoAuditoriaColab::ExecucaoFalhou,
                    ),
                };
                let motivo: String = aplicar_redacao_total(&err.mensagem)
                    .chars()
                    .take(300)
                    .collect();
                // C2 + M2: preserva `endpoint_remoto`, `codigo_saida` e `saida_cercada` mesmo em erro.
                let ep_erro = err
                    .detalhes
                    .as_ref()
                    .and_then(|d| d.get("endpoint_remoto"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let cod_erro = err
                    .detalhes
                    .as_ref()
                    .and_then(|d| d.get("codigo_saida"))
                    .and_then(Value::as_i64);
                let saida_erro = err
                    .detalhes
                    .as_ref()
                    .and_then(|d| d.get("saida_cercada"))
                    .and_then(Value::as_str)
                    .map(|s| {
                        recercar_saida_colab_com(
                            &conta_bg.perfil_slug,
                            pedido.acelerador,
                            s,
                            &redator,
                            aplicar_redacao_total,
                        )
                        .texto_cercado
                    });
                let _ = sqlx::query(
                    "UPDATE colab_execucoes \
                        SET estado = ?1, \
                            endpoint_remoto = COALESCE(?2, endpoint_remoto), \
                            codigo_saida = COALESCE(?3, codigo_saida), \
                            motivo_erro = ?4, \
                            saida_resumo = COALESCE(?5, saida_resumo), \
                            encerrada_em = ?6, atualizado_em = ?6 \
                      WHERE id = ?7",
                )
                .bind(estado_fim.as_str())
                .bind(ep_erro)
                .bind(cod_erro)
                .bind(&motivo)
                .bind(saida_erro.as_deref())
                .bind(fim_s)
                .bind(&exec_id_bg)
                .execute(pool_bg)
                .await;

                if err.codigo == CodigoErroColab::LoginVencido {
                    let _ = marcar_login_vencido(
                        &srv_bg,
                        &conta_bg,
                        "invalid_grant",
                        rotina_bg.as_deref(),
                    )
                    .await;
                } else {
                    if err.codigo == CodigoErroColab::SemCota {
                        let agora_cu = util::agora_unix();
                        let _ = sqlx::query(
                            "UPDATE colab_contas \
                                SET cu_saldo = 0.0, cu_medido_em = ?1, atualizado_em = ?1 \
                              WHERE id = ?2 AND dono_pessoa = ?3",
                        )
                        .bind(agora_cu)
                        .bind(&conta_bg.id)
                        .bind(&conta_bg.dono_pessoa)
                        .execute(pool_bg)
                        .await;
                        if let Ok(atualizada) =
                            obter_conta_dono(pool_bg, &conta_bg.dono_pessoa, &conta_bg.id).await
                        {
                            emitir_sse_conta(&srv_bg, &atualizada);
                        }
                    }
                    registrar_auditoria(
                        srv_bg.banco.pool_eventos(),
                        &conta_bg.dono_pessoa,
                        Some(&conta_bg.id),
                        Some(&exec_id_bg),
                        area_bg.as_deref(),
                        conv_bg,
                        ev_aud,
                        Some(pedido.acelerador.as_str()),
                        Some(dur_ms),
                        json!({ "codigo": err.codigo.as_str() }),
                    )
                    .await;
                }
                ResultadoEsperaColab::Falhou(err.codigo)
            }
        };

        if let Ok(ex_fim) = obter_execucao_dono(pool_bg, &conta_bg.dono_pessoa, &exec_id_bg).await {
            emitir_sse_execucao(&srv_bg, &conta_bg.dono_pessoa, &ex_fim);
        }
        {
            let mut mapa = travar(&est_bg.execucoes_vivas);
            mapa.remove(&exec_id_bg);
        }
        let _ = concluida_tx.send(resultado_espera);
    });

    Ok((execucao_inicial, concluida_rx))
}

fn checar_redator_conversa(
    redator_conversa: Option<&RedatorSegredos>,
    texto: &str,
    rotulo: &str,
) -> Result<(), ErroColab> {
    if let Some(rc) = redator_conversa
        && matches!(rc.redigir_texto_cow(texto), Cow::Owned(_))
    {
        return Err(ErroColab::novo(
            CodigoErroColab::SegredoBloqueado,
            format!(
                "Bloqueado fail-closed: {rotulo} contém segredo ativo de conector da conversa."
            ),
        ));
    }
    Ok(())
}

/// M2-R2: leitura em streaming limitada a `2 MiB` na amostra de inspeção de segredos da conversa
/// (mesmo teto de `PoliticaSegredosColab::validar_conteudo_arquivo`), sem jamais carregar arquivos
/// grandes (`> 12 MiB`) inteiros em RAM e falhando fechado em erro de I/O.
fn inspecionar_arquivo_redator(
    caminho: &Path,
    redator_conversa: Option<&RedatorSegredos>,
    rotulo: &str,
    mut hasher: Option<&mut sha2::Sha256>,
) -> Result<(), ErroColab> {
    use sha2::Digest as _;
    use std::io::Read as _;

    const LIMITE_AMOSTRA_BYTES: usize = 2 * 1024 * 1024;
    let mut arq = fs::File::open(caminho).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            format!("Não foi possível abrir arquivo ({rotulo}) para inspeção: {e}"),
        )
    })?;
    let mut amostra = Vec::new();
    let mut buf = [0u8; 65_536];
    loop {
        let precisa_amostra = redator_conversa.is_some() && amostra.len() < LIMITE_AMOSTRA_BYTES;
        if hasher.is_none() && !precisa_amostra {
            break;
        }
        let max_ler = if hasher.is_some() {
            buf.len()
        } else {
            buf.len()
                .min(LIMITE_AMOSTRA_BYTES.saturating_sub(amostra.len()))
        };
        if max_ler == 0 {
            break;
        }
        let n = arq.read(&mut buf[..max_ler]).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::EntradaInvalida,
                format!("Falha de leitura ao inspecionar arquivo ({rotulo}): {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        if let Some(h) = hasher.as_deref_mut() {
            h.update(&buf[..n]);
        }
        if redator_conversa.is_some() && amostra.len() < LIMITE_AMOSTRA_BYTES {
            let falta = LIMITE_AMOSTRA_BYTES.saturating_sub(amostra.len());
            amostra.extend_from_slice(&buf[..n.min(falta)]);
        }
    }
    if redator_conversa.is_some() && amostra.iter().take(4096).filter(|&&b| b == 0).count() <= 4 {
        checar_redator_conversa(redator_conversa, &String::from_utf8_lossy(&amostra), rotulo)?;
    }
    Ok(())
}

fn validar_pre_alocacao(
    politica: &PoliticaSegredosColab,
    params: &ParametrosExecucao,
    segredos_conhecidos: &[&Segredo],
    redator_conversa: Option<&RedatorSegredos>,
) -> Result<String, ErroColab> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    match &params.fonte {
        FonteScriptColab::CodigoInline(cod) => {
            politica.validar_codigo_inline(cod, segredos_conhecidos)?;
            checar_redator_conversa(redator_conversa, cod, "codigo_python")?;
            h.update(cod.as_bytes());
        }
        FonteScriptColab::Arquivo(p) => {
            let can = politica.validar_arquivo_entrada(p)?;
            politica.validar_conteudo_arquivo(&can, segredos_conhecidos)?;
            inspecionar_arquivo_redator(&can, redator_conversa, "script_caminho", Some(&mut h))?;
        }
    }
    politica.validar_args_script(&params.args, segredos_conhecidos)?;
    for arg in &params.args {
        checar_redator_conversa(redator_conversa, arg, "args")?;
    }
    for ent in &params.entradas {
        let can = politica.validar_arquivo_entrada(&ent.local)?;
        politica.validar_conteudo_arquivo(&can, segredos_conhecidos)?;
        inspecionar_arquivo_redator(&can, redator_conversa, "entradas", None)?;
    }
    for sai in &params.saidas {
        let _ = politica.validar_arquivo_saida(&sai.local)?;
    }
    let dig = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in dig {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

async fn cancelar_execucao_interna(
    srv: &Srv,
    est: &EstadoColab,
    dono: &str,
    exec_id: &str,
) -> Result<ExecucaoRegistro, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let ex = obter_execucao_dono(pool, dono, exec_id).await?;
    if !matches!(ex.estado.as_str(), "alocando" | "rodando" | "encerrando") {
        return Ok(ex);
    }

    let sinal = {
        let mapa = travar(&est.execucoes_vivas);
        mapa.get(exec_id).map(|v| v.cancelar.clone())
    };
    if let Some(tx) = sinal {
        let _ = tx.send(true);
        let _ = sqlx::query(
            "UPDATE colab_execucoes SET estado = 'encerrando', atualizado_em = ?1 WHERE id = ?2",
        )
        .bind(util::agora_unix())
        .bind(exec_id)
        .execute(pool)
        .await;
    } else {
        // Sem processo local vivo (ex.: após reinício): só grava `'cancelada'` se o stop
        // remoto explícito em `encerrar_sessao` retornar `Ok(())` (BF-08).
        let conta = obter_conta_dono(pool, dono, &ex.conta_id).await?;
        let cred = abrir_credencial_cofre(srv, &conta).await?;
        let alvo = if !ex.endpoint_remoto.is_empty() {
            ex.endpoint_remoto.as_str()
        } else {
            ex.sessao_colab.as_str()
        };
        if let Err(e) = est
            .executor
            .encerrar_sessao(&cred, conta.usar_public_api, alvo)
            .await
        {
            if e.codigo == CodigoErroColab::LoginVencido {
                let _ = marcar_login_vencido(srv, &conta, "invalid_grant", ex.rotina_id.as_deref())
                    .await;
            }
            return Err(erro_colab_para_api(e));
        }
        let agora = util::agora_unix();
        sqlx::query(
            "UPDATE colab_execucoes \
                SET estado = 'cancelada', encerrada_em = ?1, atualizado_em = ?1 \
              WHERE id = ?2",
        )
        .bind(agora)
        .bind(exec_id)
        .execute(pool)
        .await
        .map_err(|e| erro_sql_colab(&e))?;
    }

    let atualizada = obter_execucao_dono(pool, dono, exec_id).await?;
    emitir_sse_execucao(srv, dono, &atualizada);
    registrar_auditoria(
        srv.banco.pool_eventos(),
        dono,
        Some(&atualizada.conta_id),
        Some(&atualizada.id),
        atualizada.area_id.as_deref(),
        atualizada.conversa_id,
        EventoAuditoriaColab::ExecucaoCancelada,
        Some(&atualizada.acelerador),
        None,
        json!({ "motivo": "cancelamento_explicito" }),
    )
    .await;
    Ok(atualizada)
}

// ------------------------------------------------------------------ manutenção e reconciliador anti-órfão

/// Limpa logins vencidos, pastas efêmeras antigas (> 24 h) e dispara a reconciliação inicial
/// anti-órfão no boot (em tarefa assíncrona para respeitar o prazo de `i2_manutencao`).
pub async fn ao_subir(srv: &Arc<Srv>, _nucleo: &Arc<NucleoDominio>) -> Result<(), Recusa> {
    let agora = util::agora_unix();
    let _ = expirar_logins_vencidos(srv.banco.pool_nucleo(), agora).await;
    if let Ok(est) = estado(srv) {
        let _ = limpar_pastas_efemeras_antigas(&est.dir_runtime_base);
        let srv_bg = Arc::clone(srv);
        tokio::spawn(async move {
            let _ = reconciliar_contas_candidatas(&srv_bg, true).await;
        });
    }
    Ok(())
}

/// Pulso de manutenção chamado por `i2_manutencao` (a cada 30 s).
/// - Sempre expira `colab_logins` vencidos (zerando `pkce_verifier_enc`) e poda pastas `colab-*` > 24 h.
/// - A cada 5 minutos (`300 s`), dispara o reconciliador anti-órfão (`colab sessions` → `colab stop`).
pub async fn manutencao(
    srv: &Arc<Srv>,
    _nucleo: &Arc<NucleoDominio>,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let agora_s = agora_ms / 1000;
    let mut contagens = Vec::new();
    let expirados = expirar_logins_vencidos(srv.banco.pool_nucleo(), agora_s).await;
    if expirados > 0 {
        contagens.push(("logins_expirados".to_owned(), expirados));
    }
    let Ok(est) = estado(srv) else {
        return contagens;
    };
    let pastas = limpar_pastas_efemeras_antigas(&est.dir_runtime_base);
    if pastas > 0 {
        contagens.push(("pastas_efemeras_removidas".to_owned(), pastas));
    }
    let deve_reconciliar = {
        let mut ult = travar(&est.ultima_reconciliacao);
        if agora_s.saturating_sub(*ult) >= INTERVALO_RECONCILIACAO_S {
            *ult = agora_s;
            true
        } else {
            false
        }
    };
    if deve_reconciliar {
        let podadas = podar_historico_antigo(srv.banco.pool_nucleo(), agora_s).await;
        if podadas > 0 {
            contagens.push(("execucoes_podadas".to_owned(), podadas));
        }
        let srv_bg = Arc::clone(srv);
        tokio::spawn(async move {
            let n = reconciliar_contas_candidatas(&srv_bg, false).await;
            if n > 0 {
                util::registrar(&format!(
                    "colab: reconciliador encerrou {n} sessão(ões) órfã(s)"
                ));
            }
        });
    }
    contagens
}

async fn podar_historico_antigo(pool: &SqlitePool, agora_s: i64) -> u64 {
    let corte_exec = agora_s.saturating_sub(RETENC_EXECUCOES_S);
    let exec_podadas = sqlx::query(
        "DELETE FROM colab_execucoes \
          WHERE id IN ( \
              SELECT id FROM colab_execucoes \
               WHERE encerrada_em IS NOT NULL \
                 AND encerrada_em < ?1 \
                 AND estado NOT IN ('alocando', 'rodando', 'encerrando') \
               LIMIT ?2 \
          )",
    )
    .bind(corte_exec)
    .bind(LOTE_PODA_EXECUCOES)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0);
    let corte_logins = agora_s.saturating_sub(RETENC_LOGINS_S);
    let _ = sqlx::query(
        "DELETE FROM colab_logins \
          WHERE estado IN ('concluido', 'falhou', 'cancelado', 'expirado') \
            AND atualizado_em < ?1",
    )
    .bind(corte_logins)
    .execute(pool)
    .await;
    exec_podadas
}

async fn expirar_logins_vencidos(pool: &SqlitePool, agora_s: i64) -> u64 {
    sqlx::query(
        "UPDATE colab_logins \
            SET estado = 'expirado', pkce_verifier_enc = '', \
                motivo_fim = 'expirado', atualizado_em = ?1 \
          WHERE estado IN ('aguardando_pessoa', 'trocando_codigo') AND expira_em <= ?1",
    )
    .bind(agora_s)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0)
}

fn limpar_pastas_efemeras_antigas(dir_base: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir_base) else {
        return 0;
    };
    let agora = SystemTime::now();
    let mut removidas = 0u64;
    for ent in entries.flatten() {
        let nome = ent.file_name();
        let Some(nome_str) = nome.to_str() else {
            continue;
        };
        if !nome_str.starts_with("colab-") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let Ok(modif) = meta.modified() else { continue };
        let idade = agora
            .duration_since(modif)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        if idade >= RETENC_PASTA_ORFA_S && fs::remove_dir_all(ent.path()).is_ok() {
            removidas = removidas.saturating_add(1);
        }
    }
    removidas
}

/// Reconcilia sessões órfãs de todas as contas candidatas (`CONTRATO.md §5.2`).
/// Pública para permitir teste determinístico de reconciliação em `tests/colab_integracao.rs`.
pub async fn reconciliar_contas_candidatas(srv: &Arc<Srv>, incluir_recentes_60m: bool) -> u64 {
    let Ok(est) = estado(srv) else { return 0 };
    let (cli_disp, _) = detectar_cli(&est).await;
    if !cli_disp {
        return 0;
    }
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let corte_60m = agora.saturating_sub(3600);

    // M5: destrava eventual conta presa em `removendo` por crash/desconexão (> 5 min).
    let _ = sqlx::query(
        "UPDATE colab_contas \
            SET estado = 'erro', motivo_estado = 'remocao_interrompida', atualizado_em = ?1 \
          WHERE estado = 'removendo' AND atualizado_em < ?2",
    )
    .bind(agora)
    .bind(agora.saturating_sub(300))
    .execute(pool)
    .await;

    let conta_ids: Vec<String> = if incluir_recentes_60m {
        sqlx::query_scalar(
            "SELECT DISTINCT c.id FROM colab_contas c \
               JOIN ( \
                   SELECT conta_id FROM colab_execucoes \
                    WHERE estado IN ('alocando', 'rodando', 'encerrando') \
                   UNION \
                   SELECT conta_id FROM colab_execucoes \
                    WHERE atualizado_em >= ?1 \
               ) e ON e.conta_id = c.id \
              WHERE c.estado = 'ativa'",
        )
        .bind(corte_60m)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT c.id FROM colab_contas c \
               JOIN ( \
                   SELECT conta_id FROM colab_execucoes \
                    WHERE estado IN ('alocando', 'rodando', 'encerrando') \
                   UNION \
                   SELECT conta_id FROM colab_execucoes \
                    WHERE encerrada_em IS NOT NULL AND encerrada_em >= ?1 \
               ) e ON e.conta_id = c.id \
              WHERE c.estado = 'ativa'",
        )
        .bind(corte_60m)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
    };

    let mut total_encerradas = 0u64;
    for cid in conta_ids {
        // Concorrência máxima 1 por conta.
        {
            let mut lock = travar(&est.reconciliando_conta);
            if let Some(&ini) = lock.get(&cid)
                && agora.saturating_sub(ini) < 120
            {
                continue;
            }
            lock.insert(cid.clone(), agora);
        }
        let n = reconciliar_uma_conta(srv, &est, &cid).await;
        total_encerradas = total_encerradas.saturating_add(n);
        {
            let mut lock = travar(&est.reconciliando_conta);
            lock.remove(&cid);
        }
    }
    total_encerradas
}

async fn reconciliar_uma_conta(srv: &Arc<Srv>, est: &EstadoColab, conta_id: &str) -> u64 {
    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT id, dono_pessoa, perfil_slug, apelido, area_id, chave_cofre_id, \
                identificacao_mascarada, impressao_identidade, estado, motivo_estado, \
                usar_public_api, teto_padrao_min, timeout_ocioso_padrao_s, \
                max_sessoes_simultaneas, cu_saldo, cu_taxa_hora, cu_medido_em, \
                ultima_conferencia_em, etag, criado_em, atualizado_em \
           FROM colab_contas WHERE id = ?1 AND estado = 'ativa'",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some(r) = row else { return 0 };
    let Ok(conta) = row_para_conta(&r) else {
        return 0;
    };
    let Ok(cred) = abrir_credencial_cofre(srv, &conta).await else {
        return 0;
    };

    let exec_rows = sqlx::query(
        "SELECT id, sessao_colab, endpoint_remoto, iniciada_em, teto_total_s \
           FROM colab_execucoes \
          WHERE conta_id = ?1 AND estado IN ('alocando', 'rodando', 'encerrando') \
         UNION \
         SELECT id, sessao_colab, endpoint_remoto, iniciada_em, teto_total_s \
           FROM colab_execucoes \
          WHERE conta_id = ?1 AND encerrada_em IS NOT NULL AND encerrada_em >= ?2",
    )
    .bind(&conta.id)
    .bind(util::agora_unix().saturating_sub(3600))
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let vivas_ids: Vec<String> = {
        let mapa = travar(&est.execucoes_vivas);
        mapa.keys().cloned().collect()
    };

    let mut registradas = Vec::with_capacity(exec_rows.len());
    for er in exec_rows {
        let eid: String = er.try_get("id").unwrap_or_default();
        let sc: String = er.try_get("sessao_colab").unwrap_or_default();
        let ep: String = er.try_get("endpoint_remoto").unwrap_or_default();
        let ini: i64 = er.try_get("iniciada_em").unwrap_or(0);
        let teto: i64 = er.try_get("teto_total_s").unwrap_or(1800);
        registradas.push(RegistroSessaoGerenciada {
            execucao_id: eid.clone(),
            sessao_colab: sc,
            endpoint_remoto: ep,
            iniciada_em_ms: ini.saturating_mul(1000),
            teto_total_s: u32::try_from(teto).unwrap_or(1800),
            processo_local_vivo: vivas_ids.contains(&eid),
        });
    }

    let agora = util::agora_unix();
    let res = est
        .executor
        .reconciliar_orfas(
            &cred,
            conta.usar_public_api,
            &registradas,
            agora.saturating_mul(1000),
        )
        .await;
    match res {
        Ok(rel) => {
            // Atualiza cache de sessões externas (NUNCA encerradas automaticamente).
            let externas: Vec<SessaoExternaCache> = rel
                .plano
                .externas_preservadas
                .iter()
                .filter(|s| s.origem == OrigemSessaoRemota::Externa)
                .map(|s| SessaoExternaCache {
                    conta_id: conta.id.clone(),
                    perfil_slug: conta.perfil_slug.clone(),
                    endpoint: s.endpoint.clone(),
                    acelerador: s.hardware.clone(),
                    shape: None,
                    variant: None,
                })
                .collect();
            {
                let mut ext_map = travar(&est.sessoes_externas);
                if externas.is_empty() {
                    ext_map.remove(&conta.id);
                } else {
                    ext_map.insert(conta.id.clone(), externas);
                }
            }

            // Limpa no banco execuções sem supervisor vivo cujo endpoint já desapareceu no Google.
            for eid in &rel.plano.registros_ja_encerrados {
                if !vivas_ids.contains(eid) {
                    let _ = sqlx::query(
                        "UPDATE colab_execucoes \
                            SET estado = 'orfa_encerrada', \
                                encerrada_em = COALESCE(encerrada_em, ?1), \
                                atualizado_em = ?1 \
                          WHERE id = ?2 AND estado IN ('alocando', 'rodando', 'encerrando')",
                    )
                    .bind(agora)
                    .bind(eid)
                    .execute(pool)
                    .await;
                }
            }

            let mut encerradas = 0u64;
            for acao in &rel.encerradas_ok {
                encerradas = encerradas.saturating_add(1);
                if let Some(ref eid) = acao.execucao_id {
                    // Preserva estados terminais já concluídos (ex.: `concluida`/`falhou` cujo
                    // auto-stop ficou pendente de reconciliação), só marcando `orfa_encerrada`
                    // quando a execução ainda estava em estado ativo.
                    let _ = sqlx::query(
                        "UPDATE colab_execucoes \
                            SET estado = CASE \
                                    WHEN estado IN ('alocando', 'rodando', 'encerrando') THEN 'orfa_encerrada' \
                                    ELSE estado \
                                END, \
                                endpoint_remoto = CASE \
                                    WHEN endpoint_remoto = '' THEN ?1 \
                                    ELSE endpoint_remoto \
                                END, \
                                encerrada_em = COALESCE(encerrada_em, ?2), \
                                atualizado_em = ?2 \
                          WHERE id = ?3",
                    )
                    .bind(&acao.endpoint)
                    .bind(agora)
                    .bind(eid)
                    .execute(pool)
                    .await;
                }
                emitir_sse_orfa(
                    srv,
                    &conta.dono_pessoa,
                    &conta.id,
                    &acao.endpoint,
                    acao.execucao_id.as_deref(),
                );
                registrar_auditoria(
                    srv.banco.pool_eventos(),
                    &conta.dono_pessoa,
                    Some(&conta.id),
                    acao.execucao_id.as_deref(),
                    conta.area_id.as_deref(),
                    None,
                    EventoAuditoriaColab::OrfaEncerrada,
                    None,
                    None,
                    json!({ "endpoint": acao.endpoint, "motivo": acao.motivo }),
                )
                .await;
            }
            encerradas
        }
        Err(e) => {
            if e.codigo == CodigoErroColab::LoginVencido {
                let _ = marcar_login_vencido(srv, &conta, "invalid_grant", None).await;
            }
            0
        }
    }
}

// ------------------------------------------------------------------ portas de agente (MCP & Code Mode)

struct ContextoAgenteColab {
    email: String,
    conversa_id: Option<i64>,
    funcionario_id: Option<i64>,
    origem: OrigemExecucaoColab,
    contaminado_a4: bool,
}

async fn resolver_dono_completo(
    pool: &SqlitePool,
    email_ou_pessoa: &str,
) -> Result<String, ErroApi> {
    let chave = email_ou_pessoa.trim().to_ascii_lowercase();
    if chave.is_empty() {
        return Err(ErroApi::proibido("Identidade do titular ausente."));
    }
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT pessoa, estado, escopo_acesso FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 2",
    )
    .bind(&chave)
    .fetch_all(pool)
    .await
    .map_err(|e| erro_sql_colab(&e))?;
    if rows.len() != 1 {
        return Err(ErroApi::proibido(
            "Titular da conversa não encontrado ou ambíguo para operar Google Colab.",
        ));
    }
    let (pessoa, estado, escopo) = &rows[0];
    if escopo == "so_apps" {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Contas somente apps não podem operar Google Colab.",
            false,
        ));
    }
    if estado != "ativa" {
        return Err(ErroApi::proibido("Conta humana inativa."));
    }
    Ok(pessoa.clone())
}

async fn area_e_raiz_da_conversa(
    srv: &Srv,
    dono: &str,
    email: &str,
    conversa_id: Option<i64>,
) -> (Option<String>, Option<PathBuf>) {
    let Some(cid) = conversa_id.filter(|&id| id > 0) else {
        return (None, None);
    };
    let pool = srv.banco.pool_nucleo();
    let area: Option<String> = sqlx::query_scalar::<_, String>(
        "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
           FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
          WHERE c.id = ?1 AND (lower(c.email) = lower(?2) OR lower(c.email) = lower(?3))",
    )
    .bind(cid)
    .bind(email)
    .bind(dono)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .map(|s| s.trim().to_owned())
    .filter(|s| !s.is_empty());

    let area_id = area.or_else(|| srv.nucleo().map(|n| n.area_casa.clone()));
    // C1: só resolve `raiz_area` se o titular for membro autorizado dessa área; caso contrário
    // devolve `None` e `PoliticaSegredosColab` bloqueia arquivos fail-closed (`403 colab.fora_da_area`).
    let raiz = area_id.as_deref().and_then(|aid| {
        let n = srv.nucleo()?;
        if !n.areas_srv.eh_membro_sync(dono, aid) {
            return None;
        }
        n.areas_srv
            .caminho_area_sync(aid)
            .and_then(|p| fs::canonicalize(p).ok())
    });
    (area_id, raiz)
}

async fn rotina_da_conversa(pool: &SqlitePool, conversa_id: Option<i64>) -> Option<String> {
    let cid = conversa_id.filter(|&id| id > 0)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT rotina_id FROM rotinas_execucoes \
          WHERE conversa_id = ?1 AND estado = 'rodando' ORDER BY id DESC LIMIT 1",
    )
    .bind(cid)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .map(|id| id.to_string())
}

async fn selecionar_candidatos_para_agente(
    pool: &SqlitePool,
    dono: &str,
    conta_param: Option<&str>,
    area_atual: Option<&str>,
) -> Result<Vec<ContaColab>, ErroApi> {
    let contas = listar_contas_dono(pool, dono).await?;
    let padroes = listar_padroes_dono(pool, dono).await?;
    let rows_ativas: Vec<(String, i64)> = sqlx::query_as(
        "SELECT conta_id, COUNT(*) FROM colab_execucoes \
          WHERE dono_pessoa = ?1 AND estado IN ('alocando', 'rodando', 'encerrando') \
          GROUP BY conta_id",
    )
    .bind(dono)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let sessoes_ativas: Vec<(String, u32)> = rows_ativas
        .into_iter()
        .map(|(cid, n)| (cid, u32::try_from(n.max(0)).unwrap_or(u32::MAX)))
        .collect();

    match ordenar_contas_disponiveis(
        dono,
        area_atual,
        conta_param,
        &contas,
        &padroes,
        &sessoes_ativas,
    ) {
        Ok(lista) => Ok(lista.into_iter().map(|r| r.conta.clone()).collect()),
        Err(e) => Err(erro_colab_para_api(e)),
    }
}

async fn selecionar_conta_para_agente(
    pool: &SqlitePool,
    dono: &str,
    conta_param: Option<&str>,
    area_atual: Option<&str>,
) -> Result<ContaColab, ErroApi> {
    let lista = selecionar_candidatos_para_agente(pool, dono, conta_param, area_atual).await?;
    lista.into_iter().next().ok_or_else(|| {
        ErroApi::novo(
            404,
            "colab.conta_nao_encontrada",
            "Nenhuma conta Google Colab disponível para seleção.",
            false,
        )
    })
}

async fn ator_dono_completo(srv: &Srv, dono: &str) -> Result<Ator, ErroApi> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| ErroApi::interno("Núcleo indisponível."))?;
    let conta = nucleo
        .c3
        .obter_conta(dono)
        .await
        .map_err(crate::i2_comum::erro_c3)?
        .ok_or_else(|| ErroApi::proibido("Conta humana não encontrada."))?;
    let papel = match conta.papel {
        nucleo_equipe::c3::PapelContaS4::Administrador => crate::config::Papel::Administrador,
        nucleo_equipe::c3::PapelContaS4::Usuario => crate::config::Papel::Usuario,
    };
    Ok(Ator {
        pessoa: conta.pessoa,
        nome: conta.nome,
        papel,
        tipo_ator: crate::config::TipoAtor::Pessoa,
        escopos: Vec::new(),
    })
}

async fn exigir_escrita_area_mcp(srv: &Srv, ator: &Ator, area_id: &str) -> Result<(), ErroApi> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| ErroApi::interno("Núcleo indisponível."))?;
    match nucleo.areas_srv.autorizar_ativa(ator, area_id, true).await {
        Ok(_) => Ok(()),
        Err(e) if e.status == 409 => Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Esta área está arquivada e não permite gravação de saídas.",
            false,
        )),
        Err(e) => Err(e),
    }
}

async fn despachar_agente(
    srv: &Arc<Srv>,
    actx: &ContextoAgenteColab,
    acao: &str,
    args: &Map<String, Value>,
) -> Result<(Value, Option<String>), ErroApi> {
    let est = estado(srv)?;
    garantir_backfill_padroes_iniciais(srv, &est).await;
    let pool = srv.banco.pool_nucleo();
    let dono = resolver_dono_completo(pool, &actx.email).await?;
    let (area_atual, raiz_area) =
        area_e_raiz_da_conversa(srv, &dono, &actx.email, actx.conversa_id).await;
    let conta_param = args.get("conta").and_then(Value::as_str);

    match acao {
        "contas" => {
            let contas = listar_contas_dono(pool, &dono).await?;
            let padroes = listar_padroes_dono(pool, &dono).await?;
            Ok((
                json!({
                    "ok": true,
                    "politica": PoliticaColabResumo::default(),
                    "contas": contas.iter().map(conta_para_json).collect::<Vec<_>>(),
                    "padroes_area": padroes,
                }),
                None,
            ))
        }
        "uso" => {
            let candidatos =
                selecionar_candidatos_para_agente(pool, &dono, conta_param, area_atual.as_deref())
                    .await?;
            let total = candidatos.len();
            let mut uso_final = None;
            for (idx, conta) in candidatos.into_iter().enumerate() {
                let cred = abrir_credencial_cofre(srv, &conta).await?;
                match est
                    .executor
                    .consultar_uso(&cred, conta.usar_public_api)
                    .await
                {
                    Ok(u) => {
                        uso_final = Some((conta, u));
                        break;
                    }
                    Err(e) if e.codigo == CodigoErroColab::LoginVencido => {
                        let rotina_id = rotina_da_conversa(pool, actx.conversa_id).await;
                        let _ = marcar_login_vencido(
                            srv,
                            &conta,
                            "invalid_grant",
                            rotina_id.as_deref(),
                        )
                        .await;
                        if idx + 1 < total {
                            continue;
                        }
                        return Err(erro_colab_para_api(e));
                    }
                    Err(e) => return Err(erro_colab_para_api(e)),
                }
            }
            let Some((conta, uso)) = uso_final else {
                return Err(ErroApi::novo(
                    401,
                    "colab.login_vencido",
                    "Nenhuma conta Google Colab ativa respondeu ao consultar uso.",
                    false,
                ));
            };
            Ok((
                json!({
                    "ok": true,
                    "conta_id": conta.id,
                    "perfil_slug": conta.perfil_slug,
                    "cu_saldo": uso.saldo_cu,
                    "cu_taxa_hora": uso.taxa_cu_hora,
                    "sessoes_ativas": uso.sessoes_ativas,
                }),
                None,
            ))
        }
        "sessoes" => {
            let candidatos =
                selecionar_candidatos_para_agente(pool, &dono, conta_param, area_atual.as_deref())
                    .await?;
            let total = candidatos.len();
            let mut ses_final = None;
            for (idx, conta) in candidatos.into_iter().enumerate() {
                let cred = abrir_credencial_cofre(srv, &conta).await?;
                match est
                    .executor
                    .listar_sessoes(&cred, conta.usar_public_api)
                    .await
                {
                    Ok(s) => {
                        ses_final = Some((conta, s));
                        break;
                    }
                    Err(e) if e.codigo == CodigoErroColab::LoginVencido => {
                        let rotina_id = rotina_da_conversa(pool, actx.conversa_id).await;
                        let _ = marcar_login_vencido(
                            srv,
                            &conta,
                            "invalid_grant",
                            rotina_id.as_deref(),
                        )
                        .await;
                        if idx + 1 < total {
                            continue;
                        }
                        return Err(erro_colab_para_api(e));
                    }
                    Err(e) => return Err(erro_colab_para_api(e)),
                }
            }
            let Some((conta, sessoes)) = ses_final else {
                return Err(ErroApi::novo(
                    401,
                    "colab.login_vencido",
                    "Nenhuma conta Google Colab ativa respondeu ao listar sessões.",
                    false,
                ));
            };
            Ok((
                json!({
                    "ok": true,
                    "conta_id": conta.id,
                    "perfil_slug": conta.perfil_slug,
                    "sessoes": sessoes,
                }),
                None,
            ))
        }
        "rodar" => {
            let candidatos =
                selecionar_candidatos_para_agente(pool, &dono, conta_param, area_atual.as_deref())
                    .await?;
            let acc_txt = args
                .get("acelerador")
                .and_then(Value::as_str)
                .unwrap_or("T4");
            let acelerador = AceleradorColab::parse(acc_txt).map_err(erro_colab_para_api)?;
            let high_mem = args
                .get("high_mem")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let teto_total_req = match args.get("teto_total_s") {
                Some(v) => Some(v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(
                    || {
                        ErroApi::novo(
                            400,
                            "colab.teto_invalido",
                            "teto_total_s deve ser um inteiro entre 15 e 86400 segundos.",
                            false,
                        )
                    },
                )?),
                None => None,
            };
            let timeout_ocioso_req = match args.get("timeout_ocioso_s") {
                Some(v) => Some(v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(
                    || {
                        ErroApi::novo(
                            400,
                            "colab.teto_invalido",
                            "timeout_ocioso_s deve ser um inteiro entre 10 e 3600 segundos.",
                            false,
                        )
                    },
                )?),
                None => None,
            };

            let script_caminho = args
                .get("script_caminho")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let codigo_python = args
                .get("codigo_python")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let fonte = match (codigo_python, script_caminho) {
                (Some(cod), None) => FonteScriptColab::CodigoInline(cod.to_owned()),
                (None, Some(cam)) => {
                    let p = resolver_caminho_area(raiz_area.as_deref(), cam);
                    FonteScriptColab::Arquivo(p)
                }
                _ => {
                    return Err(ErroApi::invalido(
                        "Informe exatamente um entre codigo_python ou script_caminho.",
                    ));
                }
            };

            let args_vec = parsear_args_colab(args.get("args"))?;
            let entradas = parsear_entradas_colab(args.get("entradas"), raiz_area.as_deref())?;
            let saidas = parsear_saidas_colab(args.get("saidas"), raiz_area.as_deref())?;
            let ator_mcp = if !saidas.is_empty() {
                let ator_d = ator_dono_completo(srv, &dono).await?;
                if let Some(ref aid) = area_atual {
                    exigir_escrita_area_mcp(srv, &ator_d, aid).await?;
                }
                Some(ator_d)
            } else {
                None
            };

            let rotina_id = rotina_da_conversa(pool, actx.conversa_id).await;
            let origem = if rotina_id.is_some() {
                OrigemExecucaoColab::Rotina
            } else {
                actx.origem
            };

            // M6: carrega o redator de segredos de conectores ativos da conversa/funcionário.
            let redator_conversa = match srv.nucleo() {
                Some(n) => {
                    let func_id = match actx.funcionario_id {
                        Some(f) if f > 0 => Some(f),
                        _ => match actx.conversa_id {
                            Some(cid) => sqlx::query_scalar::<_, Option<i64>>(
                                "SELECT funcionario_id FROM conversas WHERE id = ?1",
                            )
                            .bind(cid)
                            .fetch_optional(pool)
                            .await
                            .ok()
                            .flatten()
                            .flatten(),
                            None => None,
                        },
                    };
                    let conv_c = ConversaConector {
                        id: actx.conversa_id.unwrap_or(0),
                        email: actx.email.clone(),
                        funcionario_id: func_id,
                        agente: "colab".to_owned(),
                        sessao: None,
                        cwd: raiz_area
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    };
                    Some(Arc::new(n.conectores.redator_da_conversa(&conv_c).await))
                }
                None => None,
            };

            let esperar_s = args
                .get("esperar_s")
                .and_then(Value::as_u64)
                .unwrap_or(ESPERA_PADRAO_AGENTE_S)
                .min(ESPERA_MAX_AGENTE_S);

            let total_cand = candidatos.len();
            let mut escolhido: Option<(ContaColab, ExecucaoRegistro)> = None;

            for (idx, conta) in candidatos.into_iter().enumerate() {
                if let Some(ref ator_d) = ator_mcp
                    && let Some(ref aid) = conta.area_id
                    && area_atual.as_deref() != Some(aid.as_str())
                {
                    exigir_escrita_area_mcp(srv, ator_d, aid).await?;
                }
                // B1: sem clamp silencioso — valores fora de `15..=86400` retornam `400 colab.teto_invalido`.
                let teto_total_s =
                    teto_total_req.unwrap_or_else(|| conta.teto_padrao_min.saturating_mul(60));
                let timeout_ocioso_s = timeout_ocioso_req.unwrap_or(conta.timeout_ocioso_padrao_s);
                validar_tetos(teto_total_s, timeout_ocioso_s).map_err(erro_colab_para_api)?;

                let (exec_ini, mut concluida_rx) = match iniciar_execucao_interna(
                    srv,
                    &est,
                    &conta,
                    ParametrosExecucao {
                        origem,
                        area_id: area_atual.clone(),
                        raiz_area: raiz_area.clone(),
                        conversa_id: actx.conversa_id,
                        rotina_id: rotina_id.clone(),
                        acelerador,
                        high_mem,
                        fonte: fonte.clone(),
                        args: args_vec.clone(),
                        entradas: entradas.clone(),
                        saidas: saidas.clone(),
                        teto_total_s,
                        timeout_ocioso_s,
                        contaminada_a4: actx.contaminado_a4,
                        segredos_extras: Vec::new(),
                        redator_conversa: redator_conversa.clone(),
                    },
                )
                .await
                {
                    Ok(ok) => ok,
                    Err(e) if idx + 1 < total_cand && codigo_api_rotacionavel(&e.codigo) => {
                        continue;
                    }
                    Err(e) => return Err(e),
                };

                if esperar_s > 0 {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(esperar_s),
                        concluida_rx.wait_for(|&r| r != ResultadoEsperaColab::Rodando),
                    )
                    .await;
                }
                let estado_espera = *concluida_rx.borrow();
                if let ResultadoEsperaColab::Falhou(cod) = estado_espera
                    && erro_rotacionavel(cod)
                    && idx + 1 < total_cand
                {
                    continue;
                }

                let atual = obter_execucao_dono(pool, &dono, &exec_ini.id)
                    .await
                    .unwrap_or(exec_ini);
                escolhido = Some((conta, atual));
                break;
            }

            let Some((conta, atual)) = escolhido else {
                return Err(ErroApi::novo(
                    503,
                    "colab.conta_indisponivel",
                    "Nenhuma conta Google Colab disponível pôde concluir a execução.",
                    true,
                ));
            };
            let fonte_taint = format!("colab:{}", conta.perfil_slug);
            Ok((
                json!({
                    "ok": true,
                    "execucao": execucao_para_json(&atual),
                }),
                Some(fonte_taint),
            ))
        }
        "estado" => {
            let Some(exec_id) = args
                .get("execucao_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(ErroApi::invalido("Informe execucao_id."));
            };
            let ex = obter_execucao_dono(pool, &dono, exec_id).await?;
            let fonte = (!ex.saida_resumo.is_empty()).then(|| {
                let slug = if ex.perfil_slug.is_empty() {
                    "padrao"
                } else {
                    ex.perfil_slug.as_str()
                };
                format!("colab:{slug}")
            });
            Ok((
                json!({
                    "ok": true,
                    "execucao": execucao_para_json(&ex),
                }),
                fonte,
            ))
        }
        "parar" => {
            if let Some(exec_id) = args
                .get("execucao_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ex = cancelar_execucao_interna(srv, &est, &dono, exec_id).await?;
                return Ok((
                    json!({
                        "ok": true,
                        "execucao": execucao_para_json(&ex),
                    }),
                    None,
                ));
            }
            let Some(sessao) = args
                .get("sessao")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(ErroApi::invalido(
                    "Informe execucao_id ou sessao para parar.",
                ));
            };
            let conta =
                selecionar_conta_para_agente(pool, &dono, conta_param, area_atual.as_deref())
                    .await?;
            let cred = abrir_credencial_cofre(srv, &conta).await?;
            est.executor
                .encerrar_sessao(&cred, conta.usar_public_api, sessao)
                .await
                .map_err(erro_colab_para_api)?;
            Ok((
                json!({
                    "ok": true,
                    "conta_id": conta.id,
                    "sessao": sessao,
                }),
                None,
            ))
        }
        "baixar" => {
            // Somente leitura dos metadados/saída já persistidos por `rodar` (alinhado com
            // `estado`: não escreve em disco e mantém a marca de contaminação `colab:<slug>`).
            let Some(exec_id) = args
                .get("execucao_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(ErroApi::invalido(
                    "Informe execucao_id para consultar os artefatos/saída baixados.",
                ));
            };
            let ex = obter_execucao_dono(pool, &dono, exec_id).await?;
            let slug = if ex.perfil_slug.is_empty() {
                "padrao"
            } else {
                ex.perfil_slug.as_str()
            };
            let saidas: Value = serde_json::from_str(&ex.saidas_json).unwrap_or_else(|_| json!([]));
            let saida_cercada = if ex.saida_resumo.starts_with("<saida-colab ")
                && ex.saida_resumo.contains("</saida-colab>")
            {
                ex.saida_resumo.clone()
            } else {
                let acc = AceleradorColab::parse(&ex.acelerador).unwrap_or(AceleradorColab::Cpu);
                let redator = RedatorColab::novo();
                cercar_saida_colab(slug, acc, &ex.saida_resumo, &redator).texto_cercado
            };
            Ok((
                json!({
                    "ok": true,
                    "execucao_id": ex.id,
                    "saidas": saidas,
                    "saida_resumo": saida_cercada,
                }),
                Some(format!("colab:{slug}")),
            ))
        }
        outra => Err(ErroApi::invalido(&format!(
            "Ação Colab desconhecida: \"{outra}\"."
        ))),
    }
}

fn resolver_caminho_area(raiz_area: Option<&Path>, caminho: &str) -> PathBuf {
    let p = PathBuf::from(caminho);
    if p.is_absolute() {
        p
    } else if let Some(raiz) = raiz_area {
        raiz.join(p)
    } else {
        p
    }
}

/// Porta MCP da ferramenta `orq_colab` (`CONTRATO.md §7.1`).
pub struct PortaColabMcp {
    pub vinculo: VinculoSrv,
}

impl nucleo_mcp::mcp::PortaFerramentaMcp for PortaColabMcp {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        ctx: &'a nucleo_mcp::mcp::ContextoChamadaMcp,
        args: Value,
    ) -> nucleo_mcp::mcp::FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let srv = srv_do_vinculo(&self.vinculo)?;
            let Some(obj) = args.as_object() else {
                return Err(Recusa::entrada_invalida(
                    "Argumentos de orq_colab devem ser um objeto JSON.",
                ));
            };
            let acao = obj
                .get("acao")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let agora_ms = crate::nucleo::agora_ms();
            let contaminado = match srv.nucleo() {
                Some(n) => {
                    n.codemode
                        .conversa_contaminada_agora(ctx.conversa_id, agora_ms)
                        .await
                }
                None => true,
            };
            let actx = ContextoAgenteColab {
                email: ctx.email.trim().to_ascii_lowercase(),
                conversa_id: (ctx.conversa_id > 0).then_some(ctx.conversa_id),
                funcionario_id: (ctx.funcionario_id > 0).then_some(ctx.funcionario_id),
                origem: OrigemExecucaoColab::Mcp,
                contaminado_a4: contaminado,
            };
            let (valor, fonte) = despachar_agente(&srv, &actx, acao, obj)
                .await
                .map_err(erro_api_para_recusa)?;
            if let (Some(f), Some(n)) = (fonte, srv.nucleo())
                && ctx.conversa_id > 0
            {
                n.codemode
                    .registrar_contaminacao_externa(&actx.email, ctx.conversa_id, &f, agora_ms)
                    .await;
            }
            Ok(serde_json::to_string_pretty(&valor).unwrap_or_else(|_| "{}".to_owned()))
        })
    }
}

/// Despachante do módulo `orq.colab.*` no Modo Código (`CONTRATO.md §6.3, §7.2`).
pub struct DespachanteColabCodeMode {
    pub vinculo: VinculoSrv,
}

impl nucleo_codemode::codemode::DespachanteCodeMode for DespachanteColabCodeMode {
    fn chamar_modulo<'a>(
        &'a self,
        pessoa: &'a nucleo_conectores::conectores::PessoaConector,
        conversa: &'a nucleo_conectores::conectores::ConversaConector,
        chamada: nucleo_codemode::codemode::ChamadaHostModulo,
    ) -> nucleo_codemode::FuturoHost<'a> {
        Box::pin(async move {
            let srv = srv_do_vinculo(&self.vinculo)?;
            let mut args = chamada.args;
            // Ausente = contaminado (fail-closed).
            let contaminado = args
                .remove("_contaminado_a4")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let actx = ContextoAgenteColab {
                email: pessoa.email.trim().to_ascii_lowercase(),
                conversa_id: (conversa.id > 0).then_some(conversa.id),
                funcionario_id: conversa.funcionario_id,
                origem: OrigemExecucaoColab::Codemode,
                contaminado_a4: contaminado,
            };
            let (mut valor, fonte) = despachar_agente(&srv, &actx, &chamada.metodo, &args)
                .await
                .map_err(erro_api_para_recusa)?;
            if let (Some(f), Some(obj)) = (fonte, valor.as_object_mut()) {
                obj.insert("_fonte".to_owned(), Value::String(f));
            }
            Ok(valor)
        })
    }
}

fn parsear_args_colab(valor: Option<&Value>) -> Result<Vec<String>, ErroApi> {
    let Some(v) = valor.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        return Err(ErroApi::invalido("args deve ser uma lista de textos."));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(ErroApi::invalido(
                "args: cada elemento deve ser um texto válido.",
            ));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parsear_entradas_colab(
    valor: Option<&Value>,
    raiz_area: Option<&Path>,
) -> Result<Vec<ArquivoUploadColab>, ErroApi> {
    let Some(v) = valor.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        return Err(ErroApi::invalido(
            "entradas deve ser uma lista de caminhos.",
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(rel) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(ErroApi::invalido(
                "entradas: cada elemento deve ser um caminho de texto não vazio.",
            ));
        };
        let local = resolver_caminho_area(raiz_area, rel);
        let nome = local
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("entrada");
        let remoto = format!("/content/{nome}");
        out.push(ArquivoUploadColab { local, remoto });
    }
    Ok(out)
}

fn parsear_saidas_colab(
    valor: Option<&Value>,
    raiz_area: Option<&Path>,
) -> Result<Vec<ArquivoDownloadColab>, ErroApi> {
    let Some(v) = valor.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        return Err(ErroApi::invalido("saidas deve ser uma lista de objetos."));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(o) = item.as_object() else {
            return Err(ErroApi::invalido(
                "saidas: cada elemento deve ser um objeto { remoto, local }.",
            ));
        };
        let Some(rem) = o
            .get("remoto")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErroApi::invalido(
                "saidas: 'remoto' deve ser texto não vazio.",
            ));
        };
        let Some(loc) = o
            .get("local")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErroApi::invalido(
                "saidas: 'local' deve ser texto não vazio.",
            ));
        };
        out.push(ArquivoDownloadColab {
            remoto: rem.to_owned(),
            local: resolver_caminho_area(raiz_area, loc),
        });
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    #[test]
    fn bf18_validacao_estrita_args_entradas_saidas() {
        assert_eq!(parsear_args_colab(None).unwrap().len(), 0);
        assert_eq!(
            parsear_args_colab(Some(&json!(["--flag", "1"]))).unwrap(),
            vec!["--flag", "1"]
        );
        for invalido in [json!(["ok", 42]), json!("texto"), json!([null])] {
            assert_eq!(
                parsear_args_colab(Some(&invalido)).unwrap_err().status,
                StatusCode::BAD_REQUEST
            );
        }

        for invalido in [json!(["", "a"]), json!([123]), json!({"a": 1})] {
            assert_eq!(
                parsear_entradas_colab(Some(&invalido), None)
                    .unwrap_err()
                    .status,
                StatusCode::BAD_REQUEST
            );
        }

        for invalido in [
            json!([{"remoto": "/content/a.csv"}]),
            json!([{"remoto": "", "local": "out.csv"}]),
            json!(["invalido"]),
        ] {
            assert_eq!(
                parsear_saidas_colab(Some(&invalido), None)
                    .unwrap_err()
                    .status,
                StatusCode::BAD_REQUEST
            );
        }
    }
}
