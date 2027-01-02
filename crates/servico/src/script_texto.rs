#![forbid(unsafe_code)]
//! Texto por modelo, sem ferramenta, para script da agenda (item 2).
//!
//! `POST /api/v1/script/texto`, sem login no filtro (está em `c6_agenda::ROTAS_PUBLICAS` e fora
//! de `/api/v1/agenda/`, que o filtro autentica antes pelos tokens da configuração): quem
//! autentica é o token desta execução. O executor A6 cria o token antes de rodar o script, passa
//! em [`VARIAVEL`] (registrado no redator, então não sai em log) e o apaga quando o processo
//! termina. Só vale por TCP de loopback (nunca pelo soquete da borda), enquanto o script roda,
//! até [`MAX_PEDIDOS_POR_EXECUCAO`] pedidos e um por vez.
//!
//! O texto roda no executor do revisor de plugins (`revisor.perguntar` no nó): a CLI sem
//! ferramenta, sem configuração, MCP, memória nem pasta da pessoa. A conta é uma das que a pessoa
//! dona do item pode usar, pela mesma regra das sessões: as pessoais dela primeiro, depois as de
//! time ao alcance (`quem_usa = 'todos'`, administrador ou na lista de acesso), por prioridade; vale
//! a primeira que o motor diz que serve agora. Sem conta que sirva (nenhuma, nó fora, versão da
//! CLI não provada), `503 texto.sem_conta` com o motivo de cada conta. O pedido e a resposta não
//! vão para log nem evento; o log leva execução, item, conta e tokens.
//!
//! Corpo: `{"pedido": "...", "prazo_s": 300, "imagens": [{"mime": "image/png", "dados_b64": "..."}]}`
//! (`imagens` opcional; nunca caminho de arquivo; conferido pelos primeiros bytes e tetos).
//! Resposta: `{texto, agente, conta, modelo, tokens_entrada, tokens_saida, duracao_ms,
//! imagens_entregues}`.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use nucleo_fundacao::ssrf::{OpcoesPostHttp, ResolvedorSistema, requisitar_http_seguro_com};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row as _;
use zeroize::Zeroizing;

use crate::Srv;
use crate::agentes_contas::escopo_cofre_conta;
use crate::api::ErroApi;
use crate::c4_plugins::revisao::{FalhaMotorRevisor, PedidoMotorRevisor};
use crate::modelos_descoberta::{abrir_valor_cofre_candidatos, candidatos_escopo_chave};
use crate::nucleo::NucleoDominio;
use crate::nucleo::estado::ConectorTlsPinado;
use crate::seguranca::{IpCliente, Par, ViaPar};
use crate::util;

/// A rota (em `c6_agenda::ROTAS` e `ROTAS_PUBLICAS`).
pub const ROTA: &str = "/api/v1/script/texto";
/// Variável do token no ambiente do script.
pub const VARIAVEL: &str = "NUCLEO_TEXTO_TOKEN";
/// Teto do pedido (o motor aceita até 4 MiB; script de agenda não precisa disso).
pub const MAX_PEDIDO_BYTES: usize = 512 * 1024;
/// Pedidos por execução do script.
pub const MAX_PEDIDOS_POR_EXECUCAO: u32 = 30;
/// Tetos de tokens por pedido (passou: `422 texto.teto_custo`).
pub const TETO_TOKENS_ENTRADA: u64 = 200_000;
pub const TETO_TOKENS_SAIDA: u64 = 32_000;
/// Prazo de um pedido, padrão e faixa.
pub const PRAZO_PADRAO_S: u64 = 300;
pub const PRAZO_MINIMO_S: u64 = 10;
pub const PRAZO_MAXIMO_S: u64 = 600;
const PREFIXO_TOKEN: &str = "ntx_";
/// Contas conferidas por pedido.
const MAX_CONTAS: i64 = 32;
/// Modelos seguros de reserva sem ferramenta para `POST /api/v1/script/texto` no Antigravity
/// (quando todas as contas Claude elegíveis estão limitadas ou indisponíveis; usa o mesmo
/// `revisor.perguntar` com CLI provada já usado pelo roteador da Caixa em `nucleo_passo.rs`).
pub(crate) const MODELOS_RESERVA_ANTIGRAVITY: &[&str] = &[
    "gemini-helium",
    "gemini-4-neon",
    "gemini-4-hydrogen",
];

/// Modelos Claude servidos pelo próprio pool Antigravity (`grupo_cota: claude_gpt`).
const MODELOS_RESERVA_ANTIGRAVITY_CLAUDE: &[&str] = &["claude-sonnet-5-5", "claude-opus-5-5"];

/// Modelos de reserva na rota explícita DeepSeek / Lyber (somente quando solicitados pelo app;
/// `agente = "auto"` nunca gasta chave de API paga).
const MODELOS_RESERVA_LYBER: &[&str] = &[
    "lyber:cyberseek-1214",
    "lyber:deepseek-v4.1-flash-1214-abliterated",
    "lyber:deepseek-v4.1-flash-1214-fast-abliterated",
    "lyber:kimi-k31-pro-abliterated",
];
const MODELOS_RESERVA_DEEPSEEK: &[&str] = &["deepseek-official:deepseek-v4-flash"];

/// Endpoints HTTPS fechados das APIs OpenAI-compatíveis opt-in (nunca URL vinda do pedido).
const URL_LYBER_CHAT: &str = "https://api.lyber.ai/v1/chat/completions";
const URL_DEEPSEEK_CHAT: &str = "https://api.deepseek.com/chat/completions";
const MAX_CORPO_CHAT_HTTP_BYTES: usize = 512 * 1024;
const THINKING_BUDGET_LYBER_TEXTO: u64 = 8_192;

/// Lista fechada de modelos seguros aceitos na preferência explícita de `POST /api/v1/apps/{app}/texto`.
pub(crate) const MODELOS_SEGUROS_TEXTO_APP: &[&str] = &[
    "gemini-4-neon",
    "gemini-4-hydrogen",
    "gemini-helium",
    "gemini-helium-low",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "lyber:cyberseek-1214",
    "lyber:deepseek-v4.1-flash-1214-abliterated",
    "lyber:deepseek-v4.1-flash-1214-fast-abliterated",
    "lyber:kimi-k31-pro-abliterated",
    "deepseek-official:deepseek-v4-flash",
];

/// Cursor leve para distribuir pedidos de apps entre as contas Antigravity elegíveis.
static CURSOR_ANTIGRAVITY_TEXTO: AtomicUsize = AtomicUsize::new(0);
/// Cursor leve para distribuir pedidos de apps entre as contas DeepSeek/Lyber elegíveis.
static CURSOR_DEEPSEEK_TEXTO: AtomicUsize = AtomicUsize::new(0);

/// Pedido entregue ao executor HTTP OpenAI-compatível (Lyber / DeepSeek).
#[derive(Debug, Clone)]
pub struct PedidoHttpTexto {
    pub url: &'static str,
    pub variante: &'static str,
    pub modelo_api: String,
    pub corpo_json: Vec<u8>,
    pub chave_api: Zeroizing<String>,
    pub timeout_ms: u64,
}

/// Resposta crua (status + bytes) do executor HTTP OpenAI-compatível.
#[derive(Debug, Clone)]
pub struct RespostaHttpTexto {
    pub status: u16,
    pub corpo: Vec<u8>,
}

pub type FuturoHttpTexto = Pin<Box<dyn Future<Output = Result<RespostaHttpTexto, String>> + Send>>;

/// Ponto de injeção de transporte HTTP para testes de integração sem rede externa.
pub trait ExecutorHttpTexto: Send + Sync {
    fn chamar(&self, pedido: PedidoHttpTexto) -> FuturoHttpTexto;
}

static EXECUTORES_HTTP_TEXTO: LazyLock<Mutex<HashMap<PathBuf, Arc<dyn ExecutorHttpTexto>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Registra um executor HTTP falso para `pasta_dados` (uso em testes de integração).
pub fn registrar_executor_http_texto(pasta_dados: &Path, executor: Arc<dyn ExecutorHttpTexto>) {
    if let Ok(mut mapa) = EXECUTORES_HTTP_TEXTO.lock() {
        mapa.insert(pasta_dados.to_path_buf(), executor);
    }
}

fn executor_http_texto_de(pasta_dados: &Path) -> Option<Arc<dyn ExecutorHttpTexto>> {
    EXECUTORES_HTTP_TEXTO
        .lock()
        .ok()
        .and_then(|mapa| mapa.get(pasta_dados).cloned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PreferenciaAgenteTexto {
    #[default]
    Auto,
    Claude,
    Antigravity,
    Deepseek,
}

impl PreferenciaAgenteTexto {
    pub(crate) fn parsear(raw: Option<&str>) -> Result<Self, ErroApi> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Auto),
            Some(s) if s.eq_ignore_ascii_case("auto") => Ok(Self::Auto),
            Some(s) if s.eq_ignore_ascii_case("claude") => Ok(Self::Claude),
            Some(s) if s.eq_ignore_ascii_case("antigravity") => Ok(Self::Antigravity),
            Some(s) if s.eq_ignore_ascii_case("deepseek") || s.eq_ignore_ascii_case("lyber") => {
                Ok(Self::Deepseek)
            }
            Some(_) => Err(ErroApi::invalido(
                "agente inválido: use auto, antigravity, claude ou deepseek.",
            )),
        }
    }
}

pub(crate) fn validar_modelo_seguro_app(raw: Option<&str>) -> Result<Option<&'static str>, ErroApi> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    for &permitido in MODELOS_SEGUROS_TEXTO_APP {
        if s.eq_ignore_ascii_case(permitido) {
            return Ok(Some(permitido));
        }
    }
    Err(ErroApi::invalido(
        "modelo inválido: use auto, gemini-4-neon, gemini-4-hydrogen, gemini-helium, gemini-helium-low, claude-opus-5-5, claude-sonnet-5-5, lyber:cyberseek-1214, lyber:deepseek-v4.1-flash-1214-abliterated, lyber:deepseek-v4.1-flash-1214-fast-abliterated, lyber:kimi-k31-pro-abliterated ou deepseek-official:deepseek-v4-flash.",
    ))
}

pub(crate) struct PedidoTextoSemFerramenta<'a> {
    pub pessoa: &'a str,
    pub pedido: &'a str,
    pub prazo_s: u64,
    pub imagens: &'a [motor_contrato::contrato::ImagemRevisor],
    pub origem_log: &'a str,
    pub agente_preferido: PreferenciaAgenteTexto,
    pub modelo_preferido: Option<&'static str>,
    pub rotacionar_antigravity: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RespostaTextoSemFerramenta {
    pub texto: String,
    pub agente: String,
    pub conta: String,
    pub modelo: String,
    pub tokens_entrada: u64,
    pub tokens_saida: u64,
    pub duracao_ms: u64,
    pub imagens_entregues: usize,
}

struct Vaga {
    pasta_dados: PathBuf,
    execucao_id: String,
    item_id: String,
    /// Dono do item: decide as contas ao alcance.
    pessoa: String,
    usados: u32,
    ocupada: bool,
}

/// Vagas das execuções vivas, pelo resumo SHA-256 do token.
static VAGAS: LazyLock<Mutex<HashMap<[u8; 32], Vaga>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// O token de uma execução. Ao cair (o script terminou), a vaga some e o token deixa de valer.
pub struct Licenca {
    resumo: [u8; 32],
    token: Zeroizing<String>,
}

impl Licenca {
    pub fn token(&self) -> &str {
        self.token.as_str()
    }
}

impl Drop for Licenca {
    fn drop(&mut self) {
        if let Ok(mut v) = VAGAS.lock() {
            v.remove(&self.resumo);
        }
    }
}

fn resumo(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Cria o token da execução. `None` só se faltar aleatoriedade ou a trava estiver envenenada:
/// aí o script roda sem a variável e a rota recusa.
pub fn emitir(
    pasta_dados: &Path,
    execucao_id: &str,
    item_id: &str,
    pessoa: &str,
) -> Option<Licenca> {
    let bytes = util::aleatorio::<32>().ok()?;
    let token = Zeroizing::new(format!("{PREFIXO_TOKEN}{}", util::b64(&bytes)));
    let r = resumo(&token);
    let mut v = VAGAS.lock().ok()?;
    v.insert(
        r,
        Vaga {
            pasta_dados: pasta_dados.to_path_buf(),
            execucao_id: execucao_id.to_owned(),
            item_id: item_id.to_owned(),
            pessoa: pessoa.to_owned(),
            usados: 0,
            ocupada: false,
        },
    );
    Some(Licenca { resumo: r, token })
}

/// A vaga presa durante um pedido; ao cair, libera para o próximo.
struct Reserva {
    resumo: [u8; 32],
}

impl Drop for Reserva {
    fn drop(&mut self) {
        if let Ok(mut v) = VAGAS.lock()
            && let Some(x) = v.get_mut(&self.resumo)
        {
            x.ocupada = false;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Recusa {
    Token,
    Ocupada,
    Esgotada,
}

/// O que a rota precisa da vaga presa.
struct DaVaga {
    execucao_id: String,
    item_id: String,
    pessoa: String,
}

/// Confere o token (comparação em tempo constante contra todas as vagas) e prende a vaga.
fn reservar(token: &str, pasta_dados: &Path) -> Result<(Reserva, DaVaga), Recusa> {
    if !token.starts_with(PREFIXO_TOKEN) || token.len() > 128 {
        return Err(Recusa::Token);
    }
    let r = resumo(token);
    let Ok(mut v) = VAGAS.lock() else {
        return Err(Recusa::Token);
    };
    let mut achada: Option<[u8; 32]> = None;
    for k in v.keys() {
        if util::iguais(k, &r) {
            achada = Some(*k);
        }
    }
    let Some(k) = achada else {
        return Err(Recusa::Token);
    };
    let Some(vaga) = v.get_mut(&k) else {
        return Err(Recusa::Token);
    };
    if vaga.pasta_dados != pasta_dados {
        return Err(Recusa::Token);
    }
    if vaga.ocupada {
        return Err(Recusa::Ocupada);
    }
    if vaga.usados >= MAX_PEDIDOS_POR_EXECUCAO {
        return Err(Recusa::Esgotada);
    }
    vaga.ocupada = true;
    vaga.usados += 1;
    Ok((
        Reserva { resumo: k },
        DaVaga {
            execucao_id: vaga.execucao_id.clone(),
            item_id: vaga.item_id.clone(),
            pessoa: vaga.pessoa.clone(),
        },
    ))
}

/// Contas ao alcance da pessoa (a regra de `agentes_contas::conferir_alcance`), na ordem de uso:
/// `(agente, conta_id, apelido)`.
async fn contas_ao_alcance(
    pool: &sqlx::SqlitePool,
    pessoa: &str,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.provedor, c.conta_id, c.apelido FROM agentes_contas c \
          WHERE c.ciclo = 'vigente' AND c.estado_conta = 'ativa' \
            AND c.tipo IN ('login_assinatura', 'token_longo', 'chave_api') \
            AND ((c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?1) \
              OR (c.escopo_conta = 'time' AND (c.quem_usa = 'todos' \
                OR EXISTS (SELECT 1 FROM auth_contas p WHERE p.pessoa = ?1 \
                            AND p.papel = 'administrador' AND p.estado = 'ativa') \
                OR EXISTS (SELECT 1 FROM agentes_contas_acessos a \
                            WHERE a.conta_id = c.conta_id AND a.pessoa = ?1)))) \
          ORDER BY CASE c.escopo_conta WHEN 'pessoal' THEN 0 ELSE 1 END, c.prioridade, c.conta_id \
          LIMIT ?2",
    )
    .bind(pessoa)
    .bind(MAX_CONTAS)
    .fetch_all(pool)
    .await
}

/// Confere se a conta está restrita por modelo ou em limite de cota vigente (`agentes_cotas_estado`),
/// pela mesma régua de `agentes_contas::resolver_conta_automatica`.
async fn motivo_limite_conta(
    pool: &sqlx::SqlitePool,
    conta_id: &str,
    provedor: &str,
    modelo: &str,
    agora_s: i64,
) -> Result<Option<&'static str>, sqlx::Error> {
    let corte_credito = agora_s.saturating_sub(crate::agentes_limites::TTL_CREDITO_APARTE_S);
    let restrito: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_modelos_restricoes \
          WHERE conta_id = ?1 AND modelo = ?2 \
            AND ((motivo = 'credito_aparte' AND medido_em > ?3) \
              OR (motivo = 'limitado_modelo' AND volta_em > ?4)) LIMIT 1",
    )
    .bind(conta_id)
    .bind(modelo)
    .bind(corte_credito)
    .bind(agora_s)
    .fetch_optional(pool)
    .await?;
    if restrito.is_some() {
        return Ok(Some("modelo_restrito"));
    }

    let catalogo = crate::agentes_catalogo::CatalogoAgentes::global();
    let grupo_alvo = catalogo.resolver_grupo_cota(provedor, Some(modelo));
    let limitada = if grupo_alvo == "desconhecido" {
        let grupos_conhecidos = catalogo.grupos_cota(provedor);
        let limitados: Vec<String> = sqlx::query_scalar(
            "SELECT grupo_cota FROM agentes_cotas_estado \
              WHERE conta_id = ?1 AND provedor = ?2 \
                AND (estado_grupo = 'credito_aparte' \
                  OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                      AND (volta_efetiva_em IS NULL OR volta_efetiva_em > ?3)))",
        )
        .bind(conta_id)
        .bind(provedor)
        .bind(agora_s)
        .fetch_all(pool)
        .await?;
        limitados.iter().any(|g| g == "desconhecido")
            || (!grupos_conhecidos.is_empty()
                && grupos_conhecidos
                    .iter()
                    .all(|g| limitados.iter().any(|l| l == g)))
    } else {
        let limitado: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM agentes_cotas_estado \
              WHERE conta_id = ?1 AND provedor = ?2 AND grupo_cota = ?3 \
                AND (estado_grupo = 'credito_aparte' \
                  OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                      AND (volta_efetiva_em IS NULL OR volta_efetiva_em > ?4))) LIMIT 1",
        )
        .bind(conta_id)
        .bind(provedor)
        .bind(&grupo_alvo)
        .bind(agora_s)
        .fetch_optional(pool)
        .await?;
        limitado.is_some()
    };
    Ok(limitada.then_some("cota_limitada"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImagemEntrada {
    #[serde(default)]
    mime: Option<String>,
    dados_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpo {
    pedido: String,
    #[serde(default)]
    prazo_s: Option<u64>,
    #[serde(default)]
    imagens: Vec<ImagemEntrada>,
}

fn nao_autenticado() -> ErroApi {
    ErroApi::novo(
        401,
        "acesso.nao_autenticado",
        "Token de execução de script ausente, vencido ou inválido.",
        false,
    )
}

/// `POST /api/v1/script/texto`.
pub(crate) async fn pedir_texto(
    State(srv): State<Arc<Srv>>,
    ConnectInfo(par): ConnectInfo<Par>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    // Só o script da própria máquina: TCP de loopback. Pelo soquete da borda, não (o par de lá
    // também é `::1`, e o cliente é de fora).
    if par.1 != ViaPar::Tcp || !par.0.ip().is_loopback() || !ip.is_loopback() {
        return Err(nao_autenticado());
    }
    let Some(token) = crate::autenticacao::token_do_pedido(&headers) else {
        return Err(nao_autenticado());
    };
    let token = Zeroizing::new(token);
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    let (_reserva, vaga) = match reservar(&token, &nucleo.pasta_dados) {
        Ok(x) => x,
        Err(Recusa::Token) => return Err(nao_autenticado()),
        Err(Recusa::Ocupada) => {
            return Err(ErroApi::novo(
                429,
                "texto.ocupado",
                "Esta execução já tem um pedido de texto em andamento; é um por vez.",
                true,
            ));
        }
        Err(Recusa::Esgotada) => {
            return Err(ErroApi::novo(
                429,
                "texto.limite",
                &format!("Esta execução já fez {MAX_PEDIDOS_POR_EXECUCAO} pedidos de texto."),
                false,
            ));
        }
    };
    let c: Corpo = crate::i2_comum::json_corpo(&corpo)?;
    let imagens = motor_contrato::contrato::validar_imagens_revisor(
        c.imagens
            .iter()
            .map(|i| (i.mime.as_deref(), i.dados_b64.as_str())),
    )
    .map_err(|e| ErroApi::invalido(&e.to_string()))?;
    let origem_log = format!(
        "script da agenda (execução {}, item {})",
        vaga.execucao_id, vaga.item_id
    );
    let resp = executar_texto_sem_ferramenta(
        &srv,
        nucleo,
        &PedidoTextoSemFerramenta {
            pessoa: &vaga.pessoa,
            pedido: &c.pedido,
            prazo_s: c.prazo_s.unwrap_or(PRAZO_PADRAO_S),
            imagens: &imagens,
            origem_log: &origem_log,
            agente_preferido: PreferenciaAgenteTexto::Auto,
            modelo_preferido: None,
            rotacionar_antigravity: false,
        },
    )
    .await?;
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "texto": resp.texto,
            "agente": resp.agente,
            "conta": resp.conta,
            "modelo": resp.modelo,
            "tokens_entrada": resp.tokens_entrada,
            "tokens_saida": resp.tokens_saida,
            "duracao_ms": resp.duracao_ms,
            "imagens_entregues": resp.imagens_entregues,
        })),
    )
        .into_response())
}

/// Executa inferência sem ferramenta via `revisor.perguntar` (Claude Max + reserva/pool Antigravity),
/// respeitando o alcance de contas da pessoa e as cotas vigentes em `agentes_cotas_estado`.
/// Compartilhado entre `POST /api/v1/script/texto` e `POST /api/v1/apps/{app}/texto`.
pub(crate) async fn executar_texto_sem_ferramenta(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    req: &PedidoTextoSemFerramenta<'_>,
) -> Result<RespostaTextoSemFerramenta, ErroApi> {
    if req.pedido.trim().is_empty()
        || req.pedido.len() > MAX_PEDIDO_BYTES
        || req.pedido.contains('\0')
    {
        return Err(ErroApi::invalido(&format!(
            "pedido deve ter texto, até {MAX_PEDIDO_BYTES} bytes, sem byte NUL."
        )));
    }
    let prazo = req.prazo_s;
    if !(PRAZO_MINIMO_S..=PRAZO_MAXIMO_S).contains(&prazo) {
        return Err(ErroApi::invalido(&format!(
            "prazo_s deve ficar entre {PRAZO_MINIMO_S} e {PRAZO_MAXIMO_S}."
        )));
    }
    let tem_imagem = !req.imagens.is_empty();
    let sem_conta = |contas: Vec<serde_json::Value>| {
        ErroApi::novo(
            503,
            "texto.sem_conta",
            if tem_imagem {
                "Nenhuma conta serve agora para texto com imagem sem ferramenta."
            } else {
                "Nenhuma conta serve agora para texto sem ferramenta."
            },
            true,
        )
        .com_detalhes(json!({ "contas": contas }))
    };
    let motor = crate::c4_plugins::revisao::motor_de(nucleo);
    let contas = contas_ao_alcance(nucleo.pool_nucleo(), req.pessoa)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut contas_antigravity: Vec<(String, String)> = contas
        .iter()
        .filter(|(ag, _, _)| ag == "antigravity")
        .map(|(_, cid, ap)| (cid.clone(), ap.clone()))
        .collect();
    if req.rotacionar_antigravity && contas_antigravity.len() > 1 {
        let off =
            CURSOR_ANTIGRAVITY_TEXTO.fetch_add(1, Ordering::Relaxed) % contas_antigravity.len();
        contas_antigravity.rotate_left(off);
    }
    if motor.is_none() && contas_antigravity.is_empty() {
        return Err(sem_conta(Vec::new()));
    }

    let agora_s = util::agora_unix();
    let inicio = Instant::now();
    let prazo_total = Duration::from_secs(prazo);
    let mut motivos = Vec::new();
    let mut alguma_outra_falha = false;
    let mut bloqueado_por_filtro = false;

    let modelo_eh_deepseek = req
        .modelo_preferido
        .is_some_and(|m| m.starts_with("lyber:") || m.starts_with("deepseek-official:"));
    let usar_deepseek =
        !tem_imagem && (req.agente_preferido == PreferenciaAgenteTexto::Deepseek || modelo_eh_deepseek);

    if usar_deepseek {
        if let Some(resp) = tentar_deepseek_lyber_texto(
            srv,
            nucleo,
            &contas,
            req.modelo_preferido,
            req.pedido,
            prazo,
            prazo_total,
            inicio,
            agora_s,
            req.origem_log,
            req.rotacionar_antigravity,
            &mut motivos,
            &mut alguma_outra_falha,
            &mut bloqueado_por_filtro,
        )
        .await?
        {
            return Ok(resp);
        }
        if bloqueado_por_filtro && !alguma_outra_falha {
            return Err(erro_conteudo_bloqueado(motivos));
        }
        if !alguma_outra_falha {
            return Err(sem_conta(motivos));
        }
        return Err(ErroApi::novo(
            502,
            "texto.falhou",
            "Nenhuma conta elegível respondeu; tente de novo.",
            true,
        )
        .com_detalhes(json!({ "contas": motivos })));
    }

    let modelo_eh_antigravity = req
        .modelo_preferido
        .is_some_and(|m| m.starts_with("gemini-"));
    let modelo_eh_antigravity_claude = req.agente_preferido == PreferenciaAgenteTexto::Antigravity
        && req
            .modelo_preferido
            .is_some_and(|m| m.starts_with("claude-"));
    let tentar_antigravity_primeiro = !contas_antigravity.is_empty()
        && (req.agente_preferido == PreferenciaAgenteTexto::Antigravity
            || (req.agente_preferido == PreferenciaAgenteTexto::Auto && modelo_eh_antigravity));

    let modelos_antigravity = construir_modelos_antigravity(
        req.agente_preferido,
        req.modelo_preferido,
        modelo_eh_antigravity_claude,
    );

    if tentar_antigravity_primeiro
        && let Some(resp) = tentar_antigravity_texto(
            srv,
            nucleo.pool_nucleo(),
            &contas_antigravity,
            &modelos_antigravity,
            req.pedido,
            req.imagens,
            prazo,
            prazo_total,
            inicio,
            agora_s,
            req.origem_log,
            &mut motivos,
            &mut alguma_outra_falha,
            &mut bloqueado_por_filtro,
        )
        .await?
    {
        return Ok(resp);
    }

    if let Some(ref motor) = motor {
        let mut candidatas = Vec::new();
        for (agente, conta, apelido) in &contas {
            if agente == "deepseek" {
                continue;
            }
            motor.atualizar(agente, conta).await;
            match motor.descrever(agente, conta) {
                Some(d) => {
                    if tem_imagem && !motor.aceita_imagem(agente, conta) {
                        motivos.push(json!({
                            "agente": agente,
                            "conta": apelido,
                            "motivo": "revisor_sem_imagem",
                        }));
                    } else if let Some(motivo_cota) =
                        motivo_limite_conta(nucleo.pool_nucleo(), conta, agente, &d.modelo, agora_s)
                            .await
                            .map_err(|e| ErroApi::interno(&e.to_string()))?
                    {
                        motivos.push(json!({
                            "agente": agente,
                            "conta": apelido,
                            "motivo": motivo_cota,
                        }));
                    } else {
                        candidatas.push((agente.clone(), conta.clone(), apelido.clone(), d));
                    }
                }
                None => {
                    if !(tentar_antigravity_primeiro && agente == "antigravity") {
                        motivos.push(json!({
                            "agente": agente,
                            "conta": apelido,
                            "motivo": motor
                                .motivo_indisponivel(agente, conta)
                                .unwrap_or("indisponivel"),
                        }));
                    }
                }
            }
        }

        for (agente, conta, apelido, descricao) in candidatas {
            let restante = prazo_total.saturating_sub(inicio.elapsed());
            if restante.is_zero() {
                return Err(ErroApi::novo(
                    504,
                    "texto.prazo",
                    &format!("O modelo não respondeu em {prazo} s."),
                    true,
                ));
            }
            let pedido = PedidoMotorRevisor {
                agente: agente.clone(),
                conta: conta.clone(),
                modelo: descricao.modelo.clone(),
                texto: req.pedido.to_owned(),
                imagens: req.imagens.to_vec(),
                teto_tokens_entrada: TETO_TOKENS_ENTRADA,
                teto_tokens_saida: TETO_TOKENS_SAIDA,
            };
            let r = tokio::time::timeout(restante, motor.revisar(pedido)).await;
            let duracao_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
            match r {
                Err(_) => {
                    return Err(ErroApi::novo(
                        504,
                        "texto.prazo",
                        &format!("O modelo não respondeu em {prazo} s."),
                        true,
                    ));
                }
                Ok(Err(FalhaMotorRevisor::TetoCusto)) => {
                    return Err(ErroApi::novo(
                        422,
                        "texto.teto_custo",
                        &format!(
                            "A resposta passou do teto de tokens ({TETO_TOKENS_ENTRADA} de entrada, \
                             {TETO_TOKENS_SAIDA} de saída)."
                        ),
                        false,
                    ));
                }
                Ok(Err(FalhaMotorRevisor::SemSuporteImagem)) => {
                    util::registrar(&format!(
                        "texto sem ferramenta ({}): {agente} / {conta} não aceita imagem; \
                         tentando próxima conta elegível",
                        req.origem_log
                    ));
                    motivos.push(json!({
                        "agente": agente,
                        "conta": apelido,
                        "motivo": "revisor_sem_imagem",
                    }));
                }
                Ok(Err(FalhaMotorRevisor::Indisponivel)) => {
                    alguma_outra_falha = true;
                    util::registrar(&format!(
                        "texto sem ferramenta ({}): falha em {agente} / {conta}; \
                         tentando próxima conta elegível",
                        req.origem_log
                    ));
                    motivos.push(json!({
                        "agente": agente,
                        "conta": apelido,
                        "motivo": "indisponivel",
                    }));
                }
                Ok(Ok(resp)) => {
                    if resp.texto.trim().is_empty() {
                        alguma_outra_falha = true;
                        util::registrar(&format!(
                            "texto sem ferramenta ({}): {agente} / {conta} devolveu resposta vazia; \
                             tentando próxima conta elegível",
                            req.origem_log
                        ));
                        motivos.push(json!({
                            "agente": agente,
                            "conta": apelido,
                            "motivo": "resposta_vazia",
                        }));
                        continue;
                    }
                    if resp.imagens_entregues != req.imagens.len() {
                        alguma_outra_falha = true;
                        util::registrar(&format!(
                            "texto sem ferramenta ({}): {agente} / {conta} confirmou {} de {} \
                             imagem(ns); descartando resposta",
                            req.origem_log,
                            resp.imagens_entregues,
                            req.imagens.len()
                        ));
                        motivos.push(json!({
                            "agente": agente,
                            "conta": apelido,
                            "motivo": "imagem_nao_entregue",
                        }));
                        continue;
                    }
                    util::registrar(&format!(
                        "texto sem ferramenta ({}): {agente} / {conta}, {} imagem(ns), \
                         {} tokens de entrada, {} de saída, {duracao_ms} ms",
                        req.origem_log,
                        resp.imagens_entregues,
                        resp.tokens_entrada,
                        resp.tokens_saida
                    ));
                    return Ok(RespostaTextoSemFerramenta {
                        texto: resp.texto,
                        agente,
                        conta: descricao.rotulo,
                        modelo: descricao.modelo,
                        tokens_entrada: resp.tokens_entrada,
                        tokens_saida: resp.tokens_saida,
                        duracao_ms,
                        imagens_entregues: resp.imagens_entregues,
                    });
                }
            }
        }
    }

    // Reserva no Antigravity via `revisor.perguntar` (texto ou visão ACP) quando ainda não tentada.
    if !tentar_antigravity_primeiro
        && !contas_antigravity.is_empty()
        && req.agente_preferido != PreferenciaAgenteTexto::Claude
        && let Some(resp) = tentar_antigravity_texto(
            srv,
            nucleo.pool_nucleo(),
            &contas_antigravity,
            &modelos_antigravity,
            req.pedido,
            req.imagens,
            prazo,
            prazo_total,
            inicio,
            agora_s,
            req.origem_log,
            &mut motivos,
            &mut alguma_outra_falha,
            &mut bloqueado_por_filtro,
        )
        .await?
    {
        return Ok(resp);
    }

    if bloqueado_por_filtro && !alguma_outra_falha {
        return Err(erro_conteudo_bloqueado(motivos));
    }
    if !alguma_outra_falha {
        return Err(sem_conta(motivos));
    }
    Err(ErroApi::novo(
        502,
        "texto.falhou",
        "Nenhuma conta elegível respondeu; tente de novo.",
        true,
    )
    .com_detalhes(json!({ "contas": motivos })))
}

fn erro_conteudo_bloqueado(contas: Vec<serde_json::Value>) -> ErroApi {
    ErroApi::novo(
        422,
        "texto.conteudo_bloqueado",
        "O provedor selecionado bloqueou o pedido por política de conteúdo; tente outro modelo ou provedor.",
        false,
    )
    .com_detalhes(json!({ "contas": contas }))
}

fn construir_modelos_antigravity(
    agente_preferido: PreferenciaAgenteTexto,
    modelo_preferido: Option<&'static str>,
    modelo_eh_antigravity_claude: bool,
) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::with_capacity(4);
    if modelo_eh_antigravity_claude
        && agente_preferido == PreferenciaAgenteTexto::Antigravity
    {
        if let Some(m) = modelo_preferido {
            out.push(m);
        }
        for &m in MODELOS_RESERVA_ANTIGRAVITY_CLAUDE {
            if !out.contains(&m) {
                out.push(m);
            }
        }
        return out;
    }
    if let Some(m) = modelo_preferido
        && m.starts_with("gemini-")
    {
        out.push(m);
    }
    for &m in MODELOS_RESERVA_ANTIGRAVITY {
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

fn prazo_tentativa_conta(restante: Duration, contas_restantes: usize) -> Duration {
    if contas_restantes > 1 && restante > Duration::from_secs(75) {
        (restante / 2).max(Duration::from_secs(60)).min(restante)
    } else {
        restante
    }
}

fn montar_corpo_chat_openai(modelo_api: &str, variante: &str, pedido: &str) -> Result<Vec<u8>, ErroApi> {
    let mut payload = json!({
        "model": modelo_api,
        "messages": [
            {
                "role": "user",
                "content": pedido,
            }
        ],
        "max_tokens": TETO_TOKENS_SAIDA,
        "stream": false,
    });
    let usa_thinking_budget = variante == "lyber"
        && matches!(
            modelo_api,
            "cyberseek-1214"
                | "deepseek-v4.1-flash-1214-abliterated"
                | "deepseek-v4.1-flash-1214-fast-abliterated"
        );
    if usa_thinking_budget && let Some(obj) = payload.as_object_mut() {
        obj.insert("thinking_token_budget".to_owned(), json!(THINKING_BUDGET_LYBER_TEXTO));
    }
    serde_json::to_vec(&payload).map_err(|e| ErroApi::interno(&e.to_string()))
}

fn extrair_texto_chat_openai(content: &serde_json::Value) -> String {
    if let Some(s) = content.as_str() {
        return s.to_owned();
    }
    if let Some(arr) = content.as_array() {
        let mut partes = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                partes.push(s);
            } else if item["type"].as_str() == Some("text")
                && let Some(t) = item["text"].as_str()
            {
                partes.push(t);
            }
        }
        return partes.join("\n");
    }
    String::new()
}

fn parsear_resposta_chat_openai(bytes: &[u8]) -> Result<(String, u64, u64), &'static str> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "saida_invalida")?;
    let Some(msg) = v["choices"].as_array().and_then(|a| a.first()).map(|c| &c["message"]) else {
        return Err("saida_invalida");
    };
    let texto = extrair_texto_chat_openai(&msg["content"]);
    if texto.trim().is_empty() {
        return Err("resposta_vazia");
    }
    let u = &v["usage"];
    let tokens_entrada = u["prompt_tokens"]
        .as_u64()
        .or_else(|| u["input_tokens"].as_u64())
        .unwrap_or(0);
    let tokens_saida = u["completion_tokens"]
        .as_u64()
        .or_else(|| u["output_tokens"].as_u64())
        .unwrap_or(0);
    Ok((texto, tokens_entrada, tokens_saida))
}

fn classificar_erro_http_chat(status: u16, bytes: &[u8]) -> &'static str {
    if status == 429 {
        return "cota_atingida";
    }
    if matches!(status, 401 | 403) {
        return "credencial_invalida";
    }
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        let msg = v["error"]["message"]
            .as_str()
            .or_else(|| v["message"].as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if msg.contains("content safety")
            || msg.contains("content_filter")
            || msg.contains("safety filter")
            || msg.contains("prohibited")
        {
            return "conteudo_bloqueado";
        }
        if msg.contains("rate limit") || msg.contains("quota") || msg.contains("insufficient") {
            return "cota_atingida";
        }
    }
    "indisponivel"
}

fn dividir_modelo_deepseek(modelo_completo: &'static str) -> Option<(&'static str, &'static str, &'static str)> {
    if let Some(api_mod) = modelo_completo.strip_prefix("lyber:") {
        return Some(("lyber", URL_LYBER_CHAT, api_mod));
    }
    if let Some(api_mod) = modelo_completo.strip_prefix("deepseek-official:") {
        return Some(("deepseek", URL_DEEPSEEK_CHAT, api_mod));
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn tentar_deepseek_lyber_texto(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    contas_alcance: &[(String, String, String)],
    modelo_preferido: Option<&'static str>,
    pedido_texto: &str,
    prazo: u64,
    prazo_total: Duration,
    inicio: Instant,
    agora_s: i64,
    origem_log: &str,
    rotacionar: bool,
    motivos: &mut Vec<serde_json::Value>,
    alguma_outra_falha: &mut bool,
    bloqueado_por_filtro: &mut bool,
) -> Result<Option<RespostaTextoSemFerramenta>, ErroApi> {
    let mut modelos_alvo: Vec<&'static str> = Vec::new();
    if let Some(m) = modelo_preferido
        && dividir_modelo_deepseek(m).is_some()
    {
        modelos_alvo.push(m);
    } else {
        modelos_alvo.extend_from_slice(MODELOS_RESERVA_LYBER);
        modelos_alvo.extend_from_slice(MODELOS_RESERVA_DEEPSEEK);
    }

    let ids_permitidos: Vec<&str> = contas_alcance
        .iter()
        .filter(|(prov, _, _)| prov == "deepseek" || prov == "opencode")
        .map(|(_, cid, _)| cid.as_str())
        .collect();
    if ids_permitidos.is_empty() {
        return Ok(None);
    }

    let pool = nucleo.pool_nucleo();
    struct ContaChave {
        conta_id: String,
        provedor: String,
        variante: String,
        apelido: String,
        chave: Zeroizing<String>,
    }

    let mut contas_chave: Vec<ContaChave> = Vec::new();
    for conta_id in &ids_permitidos {
        let row = sqlx::query(
            "SELECT c.provedor, COALESCE(c.variante, '') AS variante, c.apelido, \
                    c.escopo_conta, COALESCE(c.dono_pessoa, '') AS dono_pessoa, \
                    k.valor_enc, COALESCE(k.escopo, '') AS chave_escopo, \
                    COALESCE(k.dono_ou_app_id, '') AS chave_dono, \
                    COALESCE(k.cofre_id, '') AS cofre_id \
               FROM agentes_contas c \
               JOIN chaves_cofre k ON k.id = c.chave_cofre_id \
              WHERE c.conta_id = ?1 AND c.tipo = 'chave_api' AND c.ciclo = 'vigente' \
                AND c.estado_conta = 'ativa' AND k.tipo_valor = 'secreto_local' \
                AND (k.expira_em IS NULL OR k.expira_em > ?2) \
              LIMIT 1",
        )
        .bind(conta_id)
        .bind(agora_s)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let Some(r) = row else {
            continue;
        };
        let provedor: String = r.try_get("provedor").unwrap_or_default();
        let variante: String = r.try_get("variante").unwrap_or_default();
        let apelido: String = r.try_get("apelido").unwrap_or_default();
        let esc_conta: String = r.try_get("escopo_conta").unwrap_or_default();
        let dono_conta: String = r.try_get("dono_pessoa").unwrap_or_default();
        let valor_enc: String = r.try_get("valor_enc").unwrap_or_default();
        let ch_esc: String = r.try_get("chave_escopo").unwrap_or_default();
        let ch_dono: String = r.try_get("chave_dono").unwrap_or_default();
        let cofre_id: String = r.try_get("cofre_id").unwrap_or_default();

        let mut cands = vec![escopo_cofre_conta(&esc_conta, Some(&dono_conta))];
        cands.extend(candidatos_escopo_chave(
            &ch_esc, &ch_dono, &cofre_id, None, None,
        ));
        let Some(chave) = abrir_valor_cofre_candidatos(srv, &valor_enc, &cands) else {
            motivos.push(json!({
                "agente": provedor,
                "conta": apelido,
                "motivo": "chave_indisponivel",
            }));
            continue;
        };
        contas_chave.push(ContaChave {
            conta_id: (*conta_id).to_owned(),
            provedor,
            variante,
            apelido,
            chave,
        });
    }

    if rotacionar && contas_chave.len() > 1 {
        let off = CURSOR_DEEPSEEK_TEXTO.fetch_add(1, Ordering::Relaxed) % contas_chave.len();
        contas_chave.rotate_left(off);
    }

    let executor_teste = executor_http_texto_de(&nucleo.pasta_dados);
    for (idx, conta) in contas_chave.iter().enumerate() {
        let Some((modelo_completo, variante_alvo, url_api, modelo_api)) =
            modelos_alvo.iter().find_map(|&m| {
                let (v, url, api_mod) = dividir_modelo_deepseek(m)?;
                let casa = conta.variante == v || (conta.variante.is_empty() && v == "deepseek");
                casa.then_some((m, v, url, api_mod))
            })
        else {
            continue;
        };

        if let Some(mot_cota) =
            motivo_limite_conta(pool, &conta.conta_id, &conta.provedor, modelo_completo, agora_s)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?
        {
            motivos.push(json!({
                "agente": conta.provedor,
                "conta": conta.apelido,
                "motivo": mot_cota,
            }));
            continue;
        }

        let restante = prazo_total.saturating_sub(inicio.elapsed());
        if restante.is_zero() {
            return Err(ErroApi::novo(
                504,
                "texto.prazo",
                &format!("O modelo não respondeu em {prazo} s."),
                true,
            ));
        }
        let contas_restantes = contas_chave.len().saturating_sub(idx);
        let prazo_tent = prazo_tentativa_conta(restante, contas_restantes);
        let timeout_ms = u64::try_from(prazo_tent.as_millis())
            .unwrap_or(prazo * 1000)
            .max(1_000);
        let corpo_json = montar_corpo_chat_openai(modelo_api, variante_alvo, pedido_texto)?;

        let r_http = if let Some(ref exec) = executor_teste {
            let ped = PedidoHttpTexto {
                url: url_api,
                variante: variante_alvo,
                modelo_api: modelo_api.to_owned(),
                corpo_json,
                chave_api: conta.chave.clone(),
                timeout_ms,
            };
            tokio::time::timeout(prazo_tent, exec.chamar(ped)).await
        } else {
            let auth = Zeroizing::new(format!("Bearer {}", conta.chave.as_str()));
            let opc = OpcoesPostHttp {
                timeout_ms,
                max_bytes_resposta: MAX_CORPO_CHAT_HTTP_BYTES,
                user_agent: "CorpPane-Texto/1.0".to_owned(),
                cabecalhos_extras: vec![
                    ("authorization".to_owned(), auth.as_str().to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                ..OpcoesPostHttp::default()
            };
            let conector = ConectorTlsPinado::sistema();
            tokio::time::timeout(prazo_tent, async move {
                requisitar_http_seguro_com(
                    "POST",
                    url_api,
                    &corpo_json,
                    &opc,
                    &ResolvedorSistema,
                    &conector,
                )
                .await
                .map(|r| RespostaHttpTexto {
                    status: r.status,
                    corpo: r.corpo,
                })
                .map_err(|e| e.mensagem)
            })
            .await
        };

        let duracao_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
        match r_http {
            Err(_) => {
                *alguma_outra_falha = true;
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, deepseek): {} / {} ({modelo_completo}) \
                     estourou prazo da tentativa ({} s)",
                    conta.provedor,
                    conta.conta_id,
                    prazo_tent.as_secs()
                ));
                motivos.push(json!({
                    "agente": conta.provedor,
                    "conta": conta.apelido,
                    "motivo": "prazo",
                }));
            }
            Ok(Err(_)) => {
                *alguma_outra_falha = true;
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, deepseek): falha de rede em {} / {} \
                     ({modelo_completo})",
                    conta.provedor, conta.conta_id
                ));
                motivos.push(json!({
                    "agente": conta.provedor,
                    "conta": conta.apelido,
                    "motivo": "indisponivel",
                }));
            }
            Ok(Ok(resp)) if (200..300).contains(&resp.status) => {
                match parsear_resposta_chat_openai(&resp.corpo) {
                    Ok((texto, tokens_entrada, tokens_saida)) => {
                        if tokens_entrada > TETO_TOKENS_ENTRADA || tokens_saida > TETO_TOKENS_SAIDA {
                            return Err(ErroApi::novo(
                                422,
                                "texto.teto_custo",
                                &format!(
                                    "A resposta passou do teto de tokens ({TETO_TOKENS_ENTRADA} de entrada, \
                                     {TETO_TOKENS_SAIDA} de saída)."
                                ),
                                false,
                            ));
                        }
                        util::registrar(&format!(
                            "texto sem ferramenta ({origem_log}, deepseek): {} / {} \
                             ({modelo_completo}), {tokens_entrada} tokens de entrada, \
                             {tokens_saida} de saída, {duracao_ms} ms",
                            conta.provedor, conta.conta_id
                        ));
                        return Ok(Some(RespostaTextoSemFerramenta {
                            texto,
                            agente: "deepseek".to_owned(),
                            conta: conta.apelido.clone(),
                            modelo: modelo_completo.to_owned(),
                            tokens_entrada,
                            tokens_saida,
                            duracao_ms,
                            imagens_entregues: 0,
                        }));
                    }
                    Err(mot) => {
                        *alguma_outra_falha = true;
                        util::registrar(&format!(
                            "texto sem ferramenta ({origem_log}, deepseek): {} / {} \
                             ({modelo_completo}) devolveu {mot}",
                            conta.provedor, conta.conta_id
                        ));
                        motivos.push(json!({
                            "agente": conta.provedor,
                            "conta": conta.apelido,
                            "motivo": mot,
                        }));
                    }
                }
            }
            Ok(Ok(resp)) => {
                let mot = classificar_erro_http_chat(resp.status, &resp.corpo);
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, deepseek): {} / {} ({modelo_completo}) \
                     respondeu HTTP {} ({mot})",
                    conta.provedor, conta.conta_id, resp.status
                ));
                motivos.push(json!({
                    "agente": conta.provedor,
                    "conta": conta.apelido,
                    "motivo": mot,
                }));
                if mot == "conteudo_bloqueado" {
                    *bloqueado_por_filtro = true;
                    break;
                }
                *alguma_outra_falha = true;
            }
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn tentar_antigravity_texto(
    srv: &Arc<Srv>,
    pool: &sqlx::SqlitePool,
    contas_antigravity: &[(String, String)],
    modelos_antigravity: &[&'static str],
    pedido_texto: &str,
    imagens: &[motor_contrato::contrato::ImagemRevisor],
    prazo: u64,
    prazo_total: Duration,
    inicio: Instant,
    agora_s: i64,
    origem_log: &str,
    motivos: &mut Vec<serde_json::Value>,
    alguma_outra_falha: &mut bool,
    bloqueado_por_filtro: &mut bool,
) -> Result<Option<RespostaTextoSemFerramenta>, ErroApi> {
    let atualizar_motivo = |motivos: &mut Vec<serde_json::Value>, apelido: &str, novo: &str| {
        if let Some(ent) = motivos.iter_mut().find(|m| {
            m["agente"].as_str() == Some("antigravity") && m["conta"].as_str() == Some(apelido)
        }) {
            ent["motivo"] = json!(novo);
        } else {
            motivos.push(json!({
                "agente": "antigravity",
                "conta": apelido,
                "motivo": novo,
            }));
        }
    };

    for (idx, (conta_id, apelido)) in contas_antigravity.iter().enumerate() {
        let perfis: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT no_id, perfil_nome, opcoes_json \
               FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND estado_local = 'pronto' \
              ORDER BY no_id",
        )
        .bind(conta_id)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let conectados: Vec<(String, String, Option<String>)> = perfis
            .into_iter()
            .filter(|(n, p, _)| !n.is_empty() && !p.is_empty() && srv.conectado(n))
            .collect();
        if conectados.is_empty() {
            atualizar_motivo(motivos, apelido, "no_fora");
            continue;
        }

        let mut escolha: Option<(String, String, &'static str)> = None;
        let mut motivo_cota_ult: Option<&'static str> = None;
        'busca_no: for (no_id, perfil_nome, opcoes_json) in conectados {
            for &cand_mod in modelos_antigravity {
                if !crate::modelos_descoberta::perfil_oferece_modelo(
                    opcoes_json.as_deref(),
                    "antigravity",
                    cand_mod,
                ) {
                    continue;
                }
                match motivo_limite_conta(pool, conta_id, "antigravity", cand_mod, agora_s)
                    .await
                    .map_err(|e| ErroApi::interno(&e.to_string()))?
                {
                    None => {
                        escolha = Some((no_id, perfil_nome, cand_mod));
                        break 'busca_no;
                    }
                    Some(m) => {
                        motivo_cota_ult = Some(m);
                    }
                }
            }
        }
        let Some((no_id, perfil_nome, modelo)) = escolha else {
            if let Some(m) = motivo_cota_ult {
                atualizar_motivo(motivos, apelido, m);
            } else {
                atualizar_motivo(motivos, apelido, "modelo_indisponivel");
            }
            continue;
        };

        let restante = prazo_total.saturating_sub(inicio.elapsed());
        if restante.is_zero() {
            return Err(ErroApi::novo(
                504,
                "texto.prazo",
                &format!("O modelo não respondeu em {prazo} s."),
                true,
            ));
        }
        let contas_restantes = contas_antigravity.len().saturating_sub(idx);
        let prazo_tent = prazo_tentativa_conta(restante, contas_restantes);
        let prazo_cmd_s = prazo_tent.as_secs().clamp(1, PRAZO_MAXIMO_S);
        let mut payload_cmd = json!({
            "perfil": perfil_nome,
            "modelo": modelo,
            "texto": pedido_texto,
            "prazo_s": prazo_cmd_s,
        });
        if !imagens.is_empty() {
            payload_cmd["imagens"] = json!(
                imagens
                    .iter()
                    .map(|img| json!({ "mime": img.mime, "dados_b64": img.dados_b64 }))
                    .collect::<Vec<_>>()
            );
        }
        let r = tokio::time::timeout(
            prazo_tent,
            crate::agentes_contas::encaminhar_no(
                srv,
                &no_id,
                "revisor.perguntar",
                payload_cmd,
                Duration::from_secs(prazo_cmd_s.saturating_add(5)),
            ),
        )
        .await;
        let duracao_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
        match r {
            Err(_) => {
                if contas_restantes <= 1 || prazo_total.saturating_sub(inicio.elapsed()).is_zero() {
                    return Err(ErroApi::novo(
                        504,
                        "texto.prazo",
                        &format!("O modelo não respondeu em {prazo} s."),
                        true,
                    ));
                }
                *alguma_outra_falha = true;
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, antigravity): {conta_id} ({modelo}) \
                     estourou prazo parcial ({prazo_cmd_s} s); tentando próxima conta"
                ));
                atualizar_motivo(motivos, apelido, "prazo");
            }
            Ok(Ok(crate::comandos::Resultado::Resposta(v))) if v["ok"] == true => {
                let res = &v["resultado"];
                let Some(texto) = res["texto"].as_str() else {
                    *alguma_outra_falha = true;
                    util::registrar(&format!(
                        "texto sem ferramenta ({origem_log}, antigravity): {conta_id} ({modelo}) \
                         sem campo texto; tentando próxima conta"
                    ));
                    atualizar_motivo(motivos, apelido, "indisponivel");
                    continue;
                };
                if texto.trim().is_empty() {
                    *alguma_outra_falha = true;
                    util::registrar(&format!(
                        "texto sem ferramenta ({origem_log}, antigravity): {conta_id} ({modelo}) \
                         devolveu resposta vazia ({duracao_ms} ms); tentando próxima conta"
                    ));
                    atualizar_motivo(motivos, apelido, "resposta_vazia");
                    continue;
                }
                let imagens_entregues = usize::try_from(
                    res["imagens_entregues"].as_u64().unwrap_or(0),
                )
                .unwrap_or(0);
                if imagens_entregues != imagens.len() {
                    *alguma_outra_falha = true;
                    util::registrar(&format!(
                        "texto sem ferramenta ({origem_log}, antigravity): antigravity / {conta_id} \
                         confirmou {imagens_entregues} de {} imagem(ns); descartando resposta",
                        imagens.len()
                    ));
                    atualizar_motivo(motivos, apelido, "imagem_nao_entregue");
                    continue;
                }
                let tokens_entrada = res["tokens_entrada"].as_u64().unwrap_or(0);
                let tokens_saida = res["tokens_saida"].as_u64().unwrap_or(0);
                if tokens_entrada > TETO_TOKENS_ENTRADA || tokens_saida > TETO_TOKENS_SAIDA {
                    return Err(ErroApi::novo(
                        422,
                        "texto.teto_custo",
                        &format!(
                            "A resposta passou do teto de tokens ({TETO_TOKENS_ENTRADA} de entrada, \
                             {TETO_TOKENS_SAIDA} de saída)."
                        ),
                        false,
                    ));
                }
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, antigravity): antigravity / {conta_id} \
                     ({modelo}), {imagens_entregues} imagem(ns), {tokens_entrada} tokens de entrada, \
                     {tokens_saida} de saída, {duracao_ms} ms"
                ));
                return Ok(Some(RespostaTextoSemFerramenta {
                    texto: texto.to_owned(),
                    agente: "antigravity".to_owned(),
                    conta: apelido.clone(),
                    modelo: modelo.to_owned(),
                    tokens_entrada,
                    tokens_saida,
                    duracao_ms,
                    imagens_entregues,
                }));
            }
            Ok(Ok(crate::comandos::Resultado::Resposta(v))) => {
                let det = &v["erro"]["detalhes"];
                let motivo_raw = det["motivo"].as_str().unwrap_or("");
                let mot = match motivo_raw {
                    "revisor_sem_modo_seguro" => {
                        if det["versao"].is_string() {
                            "versao_nao_provada"
                        } else {
                            "revisor_sem_modo_seguro"
                        }
                    }
                    "conteudo_bloqueado" => {
                        *bloqueado_por_filtro = true;
                        "conteudo_bloqueado"
                    }
                    "cota_atingida" => {
                        *alguma_outra_falha = true;
                        "cota_atingida"
                    }
                    "resposta_vazia" => {
                        *alguma_outra_falha = true;
                        "resposta_vazia"
                    }
                    "prazo" => {
                        *alguma_outra_falha = true;
                        "prazo"
                    }
                    "erro_da_cli" => {
                        *alguma_outra_falha = true;
                        "erro_da_cli"
                    }
                    "revisor_sem_imagem" => "revisor_sem_imagem",
                    _ => {
                        *alguma_outra_falha = true;
                        "indisponivel"
                    }
                };
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, antigravity): {conta_id} ({modelo}) \
                     falhou ({mot}, {duracao_ms} ms)"
                ));
                atualizar_motivo(motivos, apelido, mot);
                if mot == "conteudo_bloqueado" {
                    break;
                }
            }
            _ => {
                *alguma_outra_falha = true;
                util::registrar(&format!(
                    "texto sem ferramenta ({origem_log}, antigravity): {conta_id} ({modelo}) \
                     indisponível ({duracao_ms} ms); tentando próxima conta"
                ));
                atualizar_motivo(motivos, apelido, "indisponivel");
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod testes {
    use super::*;

    fn pasta(n: &str) -> PathBuf {
        PathBuf::from(format!("/tmp/nucleo-teste-script-texto-{n}"))
    }

    #[test]
    fn token_vale_so_com_a_licenca_viva_e_na_mesma_pasta() {
        let l = emitir(&pasta("a"), "exec-a", "item-a", "ana");
        assert!(l.is_some());
        let Some(l) = l else { return };
        let token = l.token().to_owned();
        assert!(token.starts_with(PREFIXO_TOKEN));
        assert_eq!(
            reservar(&token, &pasta("outra")).err(),
            Some(Recusa::Token),
            "outro núcleo não aceita"
        );
        let r = reservar(&token, &pasta("a"));
        assert!(r.is_ok());
        let Ok((reserva, v)) = r else { return };
        assert_eq!(
            (
                v.execucao_id.as_str(),
                v.item_id.as_str(),
                v.pessoa.as_str()
            ),
            ("exec-a", "item-a", "ana")
        );
        assert_eq!(
            reservar(&token, &pasta("a")).err(),
            Some(Recusa::Ocupada),
            "um pedido por vez"
        );
        drop(reserva);
        assert!(reservar(&token, &pasta("a")).is_ok(), "liberou ao cair");
        drop(l);
        assert_eq!(
            reservar(&token, &pasta("a")).err(),
            Some(Recusa::Token),
            "o script terminou"
        );
    }

    #[test]
    fn limite_por_execucao_e_token_mal_formado() {
        let l = emitir(&pasta("b"), "exec-b", "item-b", "ana");
        assert!(l.is_some());
        let Some(l) = l else { return };
        for _ in 0..MAX_PEDIDOS_POR_EXECUCAO {
            assert!(reservar(l.token(), &pasta("b")).is_ok());
        }
        assert_eq!(
            reservar(l.token(), &pasta("b")).err(),
            Some(Recusa::Esgotada)
        );
        assert_eq!(
            reservar("mst_outro", &pasta("b")).err(),
            Some(Recusa::Token)
        );
        let longo = format!("{PREFIXO_TOKEN}{}", "a".repeat(200));
        assert_eq!(reservar(&longo, &pasta("b")).err(), Some(Recusa::Token));
    }

    #[test]
    fn modelos_antigravity_preservam_claude_explicito_sem_cair_em_gemini() {
        let m_claude = construir_modelos_antigravity(
            PreferenciaAgenteTexto::Antigravity,
            Some("claude-sonnet-5-5"),
            true,
        );
        assert_eq!(m_claude, vec!["claude-sonnet-5-5", "claude-opus-5-5"]);

        let m_gem = construir_modelos_antigravity(
            PreferenciaAgenteTexto::Antigravity,
            Some("gemini-4-neon"),
            false,
        );
        assert_eq!(m_gem[0], "gemini-4-neon");
        assert_eq!(m_gem[1], "gemini-helium");
        assert!(m_gem.contains(&"gemini-4-hydrogen"));

        let m_padrao = construir_modelos_antigravity(
            PreferenciaAgenteTexto::Auto,
            None,
            false,
        );
        assert_eq!(m_padrao[0], "gemini-helium");
        assert_eq!(m_padrao[1], "gemini-4-neon");
        assert_eq!(m_padrao[2], "gemini-4-hydrogen");
    }

    #[test]
    fn montar_e_parsear_chat_openai_lyber_e_deepseek() {
        let corpo_cyber = montar_corpo_chat_openai("cyberseek-1214", "lyber", "oi").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&corpo_cyber).unwrap();
        assert_eq!(v["model"], "cyberseek-1214");
        assert_eq!(v["thinking_token_budget"], THINKING_BUDGET_LYBER_TEXTO);
        assert_eq!(v["max_tokens"], TETO_TOKENS_SAIDA);

        let corpo_kimi =
            montar_corpo_chat_openai("kimi-k31-pro-abliterated", "lyber", "oi").unwrap();
        let vk: serde_json::Value = serde_json::from_slice(&corpo_kimi).unwrap();
        assert!(vk.get("thinking_token_budget").is_none());

        let ok = parsear_resposta_chat_openai(
            br#"{"choices":[{"message":{"content":"{\"content\":\"ok\",\"tool_calls\":[]}"}}],"usage":{"prompt_tokens":150,"completion_tokens":24}}"#,
        )
        .unwrap();
        assert_eq!(ok.1, 150);
        assert_eq!(ok.2, 24);

        assert_eq!(
            parsear_resposta_chat_openai(
                br#"{"choices":[{"message":{"content":"   "}}],"usage":{"prompt_tokens":0,"completion_tokens":0}}"#
            ),
            Err("resposta_vazia")
        );
        assert_eq!(classificar_erro_http_chat(429, b"{}"), "cota_atingida");
        assert_eq!(
            classificar_erro_http_chat(
                400,
                br#"{"error":{"message":"blocked by content safety filter"}}"#
            ),
            "conteudo_bloqueado"
        );
    }

    #[test]
    fn prazo_tentativa_limita_conta_lenta_quando_ha_failover() {
        assert_eq!(
            prazo_tentativa_conta(Duration::from_secs(180), 4),
            Duration::from_secs(90)
        );
        assert_eq!(
            prazo_tentativa_conta(Duration::from_secs(100), 2),
            Duration::from_secs(60)
        );
        assert_eq!(
            prazo_tentativa_conta(Duration::from_secs(180), 1),
            Duration::from_secs(180)
        );
    }
}
