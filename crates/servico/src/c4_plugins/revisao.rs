//!  N2 + R3: revisão de plugin pelo agente do núcleo (contrato v3, seção 1.13).
//!
//! `inspecionar` **não** manda nada ao revisor: devolve o parecer reaproveitado, se houver, e
//! `destino_revisao` (provedor, modelo, conta, se é local e o texto fixo do núcleo). Quem manda é a
//! pessoa, com `POST /plugins/inspecoes/{id}/revisar` levando o revisor que viu; se ele mudou,
//! `409 plugin.revisor_mudou` e nada sai. `instalar` exige parecer `aprovado`; `ligar` exige que a
//! versão instalada tenha parecer da política em vigor. O domínio (recusa estática, pedido com
//! marcadores aleatórios, canário, saída fechada, decisão) é puro, em
//! `nucleo_subir::c4::plugins_revisao`.
//!
//! **Travas contra injeção** (reduzem, não eliminam): canário do servidor sorteado por revisão (não
//! apontado: `falhou`/`canario`), recusa estática de texto dirigido ao revisor (na inspeção) e
//! achados com arquivo e linha conferidos. **Re-sorteio:** 3 recusas (`recusado` ou
//! `falhou`/`canario`) em 7 dias por pessoa, área e `id` do manifesto bloqueiam `revisar`
//! (`423 plugin.revisao_bloqueada`) até um administrador liberar.
//!
//! **Motor.** Quem roda o revisor é um [`MotorRevisor`] registrado para a pasta de dados do
//! núcleo. O de produção é [`super::revisor_motor::MotorRevisorNo`] (comando `revisor.perguntar`
//! do nó, sem ferramenta nenhuma), registrado na subida. Sem motor, ou com qualquer erro do nó,
//! `destino_revisao.disponivel` é `false` e a revisão nasce `sem_agente` (falha fechada). Os testes
//! registram um motor falso com [`registrar_motor_revisor`].

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nucleo_subir::c4::plugins::{ArquivoPacotePlugin, ManifestoPlugin, inspecionar_pacote_plugin};
use nucleo_subir::c4::plugins_revisao::{
    ArquivoRevisao, EstadoParecer, MAX_REVISOES_DIA_INSTALACAO_PLUGIN,
    MAX_REVISOES_DIA_PESSOA_PLUGIN, MAX_REVISOES_SIMULTANEAS_PLUGIN, MOTIVO_CANARIO,
    MOTIVO_SAIDA_INVALIDA, POLITICA_REVISAO_PLUGIN, PRAZO_FILA_REVISAO_PLUGIN_S,
    PRAZO_REVISAO_PLUGIN_S, SaidaRevisor, TETO_TOKENS_ENTRADA_REVISAO_PLUGIN,
    TETO_TOKENS_SAIDA_REVISAO_PLUGIN, VALIDADE_PARECER_PLUGIN_S, arquivos_para_revisao,
    conferir_saida_revisor, decidir, juntar_leituras, montar_pedido_revisor, preparar_leitura,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

use super::{
    agora_s, auditar_em, auditar_pessoa_em, drenar_auditoria, erro_sqlx, exigir_aparelho_que_muta,
    exigir_chave_geral, exigir_completo, hex32, id_aleatorio, json_resp, pasta_estagio,
};
use crate::api::ErroApi;
use crate::i2_comum::{
    com_idempotencia, dominio, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia,
    exigir_humano, exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Recusas (`recusado`, ou `falhou` por `canario` ou `saida_invalida`) por pessoa, área e plugin
/// que bloqueiam `revisar`.
pub const MAX_RECUSAS_REVISAO_PLUGIN: i64 = 3;
/// O mesmo por pessoa e área, qualquer plugin (R4 M2: o `id` do manifesto é do pacote, e trocá-lo
/// zeraria a conta por plugin).
pub const MAX_RECUSAS_AREA_REVISAO_PLUGIN: i64 = 5;
/// Janela das recusas que contam.
pub const JANELA_RECUSAS_REVISAO_PLUGIN_S: i64 = 7 * 86_400;

// ------------------------------------------------------------ motor

/// O que o núcleo manda ao motor: a conta revisora e o pedido fechado (texto fixo + pacote entre
/// marcadores, e opcionalmente imagens já conferidas em base64). Nada de ferramenta, arquivo ou
/// conversa.
#[derive(Debug, Clone)]
pub struct PedidoMotorRevisor {
    pub agente: String,
    pub conta: String,
    /// O modelo que a pessoa viu e que ficou gravado no pedido (R4 M1): o executor roda com ele,
    /// passado explicitamente, nunca com o padrão da conta.
    pub modelo: String,
    pub texto: String,
    /// Imagens validadas pelos primeiros bytes (vazio = pedido só texto, idêntico ao legado no fio).
    pub imagens: Vec<motor_contrato::contrato::ImagemRevisor>,
    pub teto_tokens_entrada: u64,
    pub teto_tokens_saida: u64,
}

/// Resposta crua do motor: o texto (conferido pelo núcleo), o custo e quantas imagens chegaram ao
/// modelo.
#[derive(Debug, Clone)]
pub struct RespostaMotorRevisor {
    pub texto: String,
    pub tokens_entrada: u64,
    pub tokens_saida: u64,
    /// Quantas imagens efetivamente foram entregues ao modelo (`0` em pedido só texto).
    pub imagens_entregues: usize,
}

/// Por que o motor não deu parecer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalhaMotorRevisor {
    /// Conta sem login, sem crédito ou motor fora: `sem_agente`.
    Indisponivel,
    /// A conta, o agente ou o nó não aceita imagem neste modo seguro (só em pedido com imagem).
    SemSuporteImagem,
    /// Passou do teto de tokens: `falhou` com `teto_custo`.
    TetoCusto,
}

/// Para onde o pacote vai com esta conta (`destino_revisao`, auditoria).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescricaoConta {
    /// Nome da conta para a tela.
    pub rotulo: String,
    /// Quem roda o modelo ("Anthropic", "OpenAI", "Local").
    pub provedor: String,
    pub modelo: String,
    /// O modelo roda nesta instalação: nada sai da máquina.
    pub local: bool,
}

pub type FuturoMotorRevisor =
    Pin<Box<dyn Future<Output = Result<RespostaMotorRevisor, FalhaMotorRevisor>> + Send>>;

/// Futuro de [`MotorRevisor::atualizar`].
pub type FuturoAtualizarRevisor = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Uma conta que poderia revisar, como o motor a vê agora (`GET /plugins/admin/revisor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContaCandidata {
    pub agente: String,
    pub conta: String,
    pub rotulo: String,
    /// `Some`: serve agora.
    pub descricao: Option<DescricaoConta>,
    /// Por que não serve (`revisor_sem_modo_seguro`, `versao_nao_provada`, `no_fora`, ...).
    pub motivo: Option<&'static str>,
}

/// Futuro de [`MotorRevisor::candidatas`].
pub type FuturoCandidatas = Pin<Box<dyn Future<Output = Vec<ContaCandidata>> + Send>>;

/// Quem roda o revisor numa sessão **sem ferramenta nenhuma** (seção 1.13).
pub trait MotorRevisor: Send + Sync {
    /// Provedor, modelo e se é local, quando a conta pode revisar agora (login, crédito, motor de
    /// pé). `None`: não pode.
    fn descrever(&self, agente: &str, conta: &str) -> Option<DescricaoConta>;
    /// Roda o pedido e devolve o texto da resposta e o custo.
    fn revisar(&self, pedido: PedidoMotorRevisor) -> FuturoMotorRevisor;
    /// Por que [`descrever`](Self::descrever) deu `None` (vai em `destino_revisao.motivo` e no
    /// `GET` do administrador). `None`: o genérico `indisponivel`.
    fn motivo_indisponivel(&self, _agente: &str, _conta: &str) -> Option<&'static str> {
        None
    }
    /// Se a conta aceita imagens no modo seguro (`revisor.perguntar` com `imagens`).
    /// Padrão: `false` (falha fechada: quem não declara suporte nunca recebe imagem).
    fn aceita_imagem(&self, _agente: &str, _conta: &str) -> bool {
        false
    }
    /// Refaz a conferência da conta antes de `descrever` (o executor de produção guarda o
    /// resultado num cache curto, porque `descrever` é síncrono). Padrão: nada.
    fn atualizar(&self, _agente: &str, _conta: &str) -> FuturoAtualizarRevisor {
        Box::pin(async {})
    }
    /// As contas da instalação que poderiam revisar e se servem agora. Padrão: nenhuma.
    fn candidatas(&self) -> FuturoCandidatas {
        Box::pin(async { Vec::new() })
    }
}

type Motores = HashMap<PathBuf, Arc<dyn MotorRevisor>>;

/// Motor por pasta de dados do núcleo (um processo pode ter mais de um núcleo nos testes).
static MOTORES: LazyLock<Mutex<Motores>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Registra o motor do núcleo com esta pasta de dados. Nesta entrega só os testes chamam.
pub fn registrar_motor_revisor(pasta_dados: &Path, motor: Arc<dyn MotorRevisor>) {
    if let Ok(mut m) = MOTORES.lock() {
        m.insert(pasta_dados.to_path_buf(), motor);
    }
}

pub(crate) fn motor_de(nucleo: &NucleoDominio) -> Option<Arc<dyn MotorRevisor>> {
    MOTORES
        .lock()
        .ok()
        .and_then(|m| m.get(&nucleo.pasta_dados).cloned())
}

fn cortar(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Pede ao motor que confira a conta de novo (cache do executor), antes de `descrever`.
async fn atualizar(nucleo: &NucleoDominio, agente: &str, conta: &str) {
    if let Some(m) = motor_de(nucleo) {
        m.atualizar(agente, conta).await;
    }
}

/// Confere de novo a conta revisora marcada. Sempre **fora** de transação e sem conexão presa:
/// pode esperar o nó até o prazo da conferência.
async fn aquecer_revisor(nucleo: &NucleoDominio) {
    let par = match conexao(nucleo).await {
        Ok(mut c) => ler_revisor(&mut c).await.ok().flatten(),
        Err(_) => None,
    };
    if let Some((agente, conta)) = par {
        atualizar(nucleo, &agente, &conta).await;
    }
}

/// Motivo de a conta não servir, como o motor o dá; sem motor, `indisponivel`.
fn motivo_indisponivel(nucleo: &NucleoDominio, agente: &str, conta: &str) -> &'static str {
    motor_de(nucleo)
        .and_then(|m| m.motivo_indisponivel(agente, conta))
        .unwrap_or("indisponivel")
}

/// Descrição da conta, já nos tetos do banco; provedor ou modelo vazio é conta que não serve.
fn descrever(nucleo: &NucleoDominio, agente: &str, conta: &str) -> Option<DescricaoConta> {
    let d = motor_de(nucleo)?.descrever(agente, conta)?;
    let d = DescricaoConta {
        rotulo: cortar(d.rotulo.trim(), 128),
        provedor: cortar(d.provedor.trim(), 64),
        modelo: cortar(d.modelo.trim(), 128),
        local: d.local,
    };
    (!d.provedor.is_empty() && !d.modelo.is_empty()).then_some(d)
}

// ------------------------------------------------------------ leitura

fn nao_achou() -> ErroApi {
    ErroApi::novo(
        404,
        "plugin.inspecao_nao_encontrada",
        "Inspeção não encontrada.",
        false,
    )
}

fn invalido(msg: &str) -> ErroApi {
    ErroApi::novo(422, "pedido.invalido", msg, false)
}

/// `409 plugin.revisao_nao_aprovada { estado }`.
pub(super) fn nao_aprovada(estado: &str) -> ErroApi {
    ErroApi::novo(
        409,
        "plugin.revisao_nao_aprovada",
        "O revisor do núcleo não aprovou este pacote.",
        false,
    )
    .com_detalhes(json!({ "estado": estado }))
}

async fn ler_revisor(c: &mut SqliteConnection) -> Result<Option<(String, String)>, ErroApi> {
    sqlx::query_as("SELECT agente, conta FROM plugins_revisor WHERE id = 1")
        .fetch_optional(c)
        .await
        .map_err(|e| erro_sqlx("ler revisor", e))
}

/// `revisao_so_local` (sem linha: `false`).
async fn ler_so_local(c: &mut SqliteConnection) -> Result<bool, ErroApi> {
    let v: Option<i64> =
        sqlx::query_scalar("SELECT so_local FROM plugins_revisao_config WHERE id = 1")
            .fetch_optional(c)
            .await
            .map_err(|e| erro_sqlx("ler revisao_so_local", e))?;
    Ok(v == Some(1))
}

/// `revisao_dupla` (sem linha: `false`; R4 A2).
async fn ler_dupla(c: &mut SqliteConnection) -> Result<bool, ErroApi> {
    let v: Option<i64> =
        sqlx::query_scalar("SELECT dupla FROM plugins_revisao_config WHERE id = 1")
            .fetch_optional(c)
            .await
            .map_err(|e| erro_sqlx("ler revisao_dupla", e))?;
    Ok(v == Some(1))
}

/// Leituras que um parecer precisa ter para valer agora (2 com `revisao_dupla`).
async fn leituras_exigidas(c: &mut SqliteConnection) -> Result<i64, ErroApi> {
    Ok(if ler_dupla(c).await? { 2 } else { 1 })
}

async fn conexao(
    nucleo: &NucleoDominio,
) -> Result<sqlx::pool::PoolConnection<sqlx::Sqlite>, ErroApi> {
    nucleo
        .pool_nucleo()
        .acquire()
        .await
        .map_err(|e| erro_sqlx("abrir conexão", e))
}

/// Para onde o pacote iria agora.
enum Destino {
    Pronto {
        agente: String,
        conta: String,
        d: DescricaoConta,
    },
    /// `sem_revisor`, `so_local` ou `indisponivel`.
    Indisponivel {
        motivo: &'static str,
        revisor: Option<(String, String)>,
    },
}

async fn destinacao(nucleo: &NucleoDominio, c: &mut SqliteConnection) -> Result<Destino, ErroApi> {
    let Some((agente, conta)) = ler_revisor(c).await? else {
        return Ok(Destino::Indisponivel {
            motivo: "sem_revisor",
            revisor: None,
        });
    };
    let so_local = ler_so_local(c).await?;
    // Dentro da transação só se lê o cache (aquecido antes por `aquecer_revisor`); vencido, a
    // conta não serve (falha fechada).
    let Some(d) = descrever(nucleo, &agente, &conta) else {
        return Ok(Destino::Indisponivel {
            motivo: motivo_indisponivel(nucleo, &agente, &conta),
            revisor: Some((agente, conta)),
        });
    };
    if so_local && !d.local {
        return Ok(Destino::Indisponivel {
            motivo: "so_local",
            revisor: Some((agente, conta)),
        });
    }
    Ok(Destino::Pronto { agente, conta, d })
}

/// Texto fixo do núcleo para conta de fora (seção 1.13, condição 1).
fn texto_remoto(d: &DescricaoConta) -> String {
    format!(
        "Para revisar, o núcleo manda o código deste plugin e as permissões que ele declara para \
         {} ({}), pela conta {} desta instalação, como numa conversa. Nada das tuas conversas, \
         arquivos, chaves ou de outros plugins vai junto. O provedor guarda o que recebe conforme \
         as regras dele.",
        d.provedor, d.modelo, d.rotulo
    )
}

/// Texto fixo do núcleo para conta local.
fn texto_local(d: &DescricaoConta) -> String {
    format!(
        "Para revisar, o núcleo manda o código deste plugin e as permissões que ele declara para o \
         modelo {}, que roda nesta instalação. Nada sai da máquina.",
        d.modelo
    )
}

fn texto_indisponivel(motivo: &str) -> &'static str {
    match motivo {
        "so_local" => {
            "Esta instalação só revisa plugins com modelo local, e a conta revisora não é local: \
             sem revisão, o plugin não instala. Fale com quem administra."
        }
        "indisponivel" => {
            "A conta revisora não está disponível agora (sem login, sem crédito ou fora do ar): \
             sem revisão, o plugin não instala. Fale com quem administra."
        }
        "no_fora" => {
            "O computador da conta revisora está fora do ar agora: sem revisão, o plugin não \
             instala. Tente de novo mais tarde ou fale com quem administra."
        }
        "revisor_sem_modo_seguro" => {
            "A conta revisora usa um agente que não tem modo de revisão sem ferramentas: sem \
             revisão, o plugin não instala. Fale com quem administra."
        }
        "versao_nao_provada" => {
            "A versão do agente instalada para a conta revisora ainda não passou na prova de \
             revisão sem ferramentas: sem revisão, o plugin não instala. Fale com quem administra."
        }
        _ => {
            "Nenhum revisor configurado: sem revisão, o plugin não instala. Fale com quem \
             administra."
        }
    }
}

/// `destino_revisao` (resposta de `inspecionar` e de `409 plugin.revisor_mudou`).
fn destino_json(d: &Destino) -> Value {
    match d {
        Destino::Pronto { agente, conta, d } => json!({
            "disponivel": true,
            "agente": agente,
            "conta": conta,
            "rotulo": d.rotulo,
            "provedor": d.provedor,
            "modelo": d.modelo,
            "local": d.local,
            "texto": if d.local { texto_local(d) } else { texto_remoto(d) },
        }),
        Destino::Indisponivel { motivo, .. } => json!({
            "disponivel": false,
            "motivo": motivo,
            "texto": texto_indisponivel(motivo),
        }),
    }
}

/// `revisor` do `GET /plugins/admin` e do `GET /plugins/admin/revisor`.
pub(super) async fn revisor_json(nucleo: &NucleoDominio) -> Result<Value, ErroApi> {
    let mut c = conexao(nucleo).await?;
    let so_local = ler_so_local(&mut c).await?;
    let par = ler_revisor(&mut c).await?;
    // A conferência pode esperar o nó: sem conexão presa.
    drop(c);
    Ok(match par {
        Some((agente, conta)) => {
            atualizar(nucleo, &agente, &conta).await;
            let d = descrever(nucleo, &agente, &conta);
            let utilizavel = d.as_ref().is_some_and(|d| !so_local || d.local);
            let motivo = match &d {
                None => Some(motivo_indisponivel(nucleo, &agente, &conta)),
                Some(d) if so_local && !d.local => Some("so_local"),
                Some(_) => None,
            };
            json!({
                "agente": agente,
                "conta": conta,
                "rotulo": d.as_ref().map_or(conta.clone(), |d| d.rotulo.clone()),
                "provedor": d.as_ref().map(|d| d.provedor.clone()),
                "modelo": d.as_ref().map(|d| d.modelo.clone()),
                "local": d.as_ref().map(|d| d.local),
                "utilizavel": utilizavel,
                "motivo": motivo,
                "politica_versao": POLITICA_REVISAO_PLUGIN,
            })
        }
        None => Value::Null,
    })
}

/// `revisao` de um plugin instalado (`PluginLinha::revisao_json`), com `em_vigor`.
pub(super) fn revisao_instalada_json(bruto: Option<&str>) -> Value {
    let Some(v) = bruto.and_then(|b| serde_json::from_str::<Value>(b).ok()) else {
        return Value::Null;
    };
    json!({
        "id": v["id"],
        "estado": v["estado"],
        "concluida_em": v["concluida_em"],
        "em_vigor": v["politica"].as_str() == Some(POLITICA_REVISAO_PLUGIN),
    })
}

/// A versão instalada tem parecer aprovado na política em vigor.
pub(super) fn instalada_vale(bruto: Option<&str>) -> bool {
    bruto
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
        .is_some_and(|v| {
            v["estado"].as_str() == Some("aprovado")
                && v["politica"].as_str() == Some(POLITICA_REVISAO_PLUGIN)
        })
}

/// `revisao` curta (resposta de `inspecionar` e `revisar`).
fn curta(id: &str, estado: &str, motivo: Option<&str>, reaproveitada: bool) -> Value {
    json!({ "id": id, "estado": estado, "motivo": motivo, "reaproveitada": reaproveitada })
}

/// Para onde foi (auditoria): conta, provedor, modelo e se é local.
fn revisor_auditoria(
    agente: Option<&str>,
    conta: Option<&str>,
    provedor: Option<&str>,
    modelo: Option<&str>,
    local: Option<bool>,
) -> Value {
    match (agente, conta) {
        (Some(a), Some(c)) => json!({
            "agente": a, "conta": c, "provedor": provedor, "modelo": modelo, "local": local,
        }),
        _ => Value::Null,
    }
}

// ------------------------------------------------------------ abrir

/// Parecer final da mesma pessoa, área, resumo e política, com menos de 30 dias (só o original,
/// para o reaproveitamento não esticar a validade). Se houver, grava a linha reaproveitada e
/// devolve a `revisao` curta. Nada vai ao revisor.
#[allow(clippy::too_many_arguments)]
async fn reaproveitar(
    c: &mut SqliteConnection,
    pessoa: &str,
    area: &str,
    inspecao_id: &str,
    resumo: &str,
    slug: &str,
    agora: i64,
) -> Result<Option<Value>, ErroApi> {
    // Com `revisao_dupla` ligada, parecer de uma leitura só não serve (R4 A2).
    let exigidas = leituras_exigidas(c).await?;
    let r = sqlx::query(
        "SELECT id, estado, parecer_json, revisor_agente, revisor_conta, provedor, modelo, local, \
                leituras \
           FROM plugins_revisoes \
          WHERE pessoa = ?1 AND area_id = ?2 AND resumo_sha256 = ?3 AND politica = ?4 \
            AND estado IN ('aprovado', 'recusado') AND reaproveitada_de IS NULL \
            AND concluida_em > ?5 AND (estado = 'recusado' OR leituras >= ?6) \
          ORDER BY concluida_em DESC, rowid DESC LIMIT 1",
    )
    .bind(pessoa)
    .bind(area)
    .bind(resumo)
    .bind(POLITICA_REVISAO_PLUGIN)
    .bind(agora - VALIDADE_PARECER_PLUGIN_S)
    .bind(exigidas)
    .fetch_optional(&mut *c)
    .await
    .map_err(|e| erro_sqlx("ler parecer reaproveitável", e))?;
    let Some(r) = r else { return Ok(None) };
    let g = |e: sqlx::Error| erro_sqlx("ler parecer reaproveitável", e);
    let origem: String = r.try_get("id").map_err(g)?;
    let estado: String = r.try_get("estado").map_err(g)?;
    let agente: Option<String> = r.try_get("revisor_agente").map_err(g)?;
    let conta: Option<String> = r.try_get("revisor_conta").map_err(g)?;
    let provedor: Option<String> = r.try_get("provedor").map_err(g)?;
    let modelo: Option<String> = r.try_get("modelo").map_err(g)?;
    let local: Option<i64> = r.try_get("local").map_err(g)?;
    let leituras: i64 = r.try_get("leituras").map_err(g)?;
    let id = id_aleatorio()?;
    sqlx::query(
        "INSERT INTO plugins_revisoes (id, pessoa, area_id, inspecao_id, resumo_sha256, slug, \
         politica, estado, revisor_agente, revisor_conta, provedor, modelo, local, parecer_json, \
         reaproveitada_de, leituras, criada_em, prazo_em, concluida_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?17, ?16, ?16, \
                 ?16)",
    )
    .bind(&id)
    .bind(pessoa)
    .bind(area)
    .bind(inspecao_id)
    .bind(resumo)
    .bind(slug)
    .bind(POLITICA_REVISAO_PLUGIN)
    .bind(&estado)
    .bind(agente.as_deref())
    .bind(conta.as_deref())
    .bind(provedor.as_deref())
    .bind(modelo.as_deref())
    .bind(local)
    .bind(r.try_get::<Option<String>, _>("parecer_json").map_err(g)?)
    .bind(&origem)
    .bind(agora)
    .bind(leituras)
    .execute(&mut *c)
    .await
    .map_err(|e| erro_sqlx("reaproveitar parecer", e))?;
    auditar_concluida(
        c,
        Concluida {
            pessoa,
            area,
            resumo,
            id: &id,
            estado: &estado,
            motivo: None,
            reaproveitada_de: Some(&origem),
            revisor: revisor_auditoria(
                agente.as_deref(),
                conta.as_deref(),
                provedor.as_deref(),
                modelo.as_deref(),
                local.map(|l| l == 1),
            ),
            tokens: (0, 0),
        },
    )
    .await?;
    Ok(Some(curta(&id, &estado, None, true)))
}

/// `inspecionar`: o parecer reaproveitado (ou `null`) e o `destino_revisao`. Não manda nada.
#[allow(clippy::too_many_arguments)]
pub(super) async fn ao_inspecionar(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    pessoa: &str,
    area: &str,
    inspecao_id: &str,
    resumo: &str,
    slug: &str,
) -> Result<(Value, Value), ErroApi> {
    aquecer_revisor(nucleo).await;
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let revisao = reaproveitar(&mut tx, pessoa, area, inspecao_id, resumo, slug, agora_s()).await?;
    let destino = destinacao(nucleo, &mut tx).await?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar revisão", e))?;
    if revisao.is_some() {
        drenar_auditoria(srv);
    }
    Ok((revisao.unwrap_or(Value::Null), destino_json(&destino)))
}

/// `429 plugin.revisao_limite { retry_after_s }`: 10 leituras novas por pessoa e 100 na
/// instalação, em 24 h (a revisão com segunda leitura conta 2). Parecer reaproveitado e
/// `sem_agente` não contam (não custam).
async fn conferir_teto(c: &mut SqliteConnection, pessoa: &str, agora: i64) -> Result<(), ErroApi> {
    let desde = agora - 86_400;
    let (n_pessoa, min_pessoa, n_total, min_total): (i64, Option<i64>, i64, Option<i64>) =
        sqlx::query_as(
            "SELECT \
               (SELECT COALESCE(SUM(leituras), 0) FROM plugins_revisoes WHERE pessoa = ?1 \
                   AND criada_em > ?2 AND reaproveitada_de IS NULL AND estado <> 'sem_agente'), \
               (SELECT MIN(criada_em) FROM plugins_revisoes WHERE pessoa = ?1 AND criada_em > ?2 \
                   AND reaproveitada_de IS NULL AND estado <> 'sem_agente'), \
               (SELECT COALESCE(SUM(leituras), 0) FROM plugins_revisoes WHERE criada_em > ?2 \
                   AND reaproveitada_de IS NULL AND estado <> 'sem_agente'), \
               (SELECT MIN(criada_em) FROM plugins_revisoes WHERE criada_em > ?2 \
                   AND reaproveitada_de IS NULL AND estado <> 'sem_agente')",
        )
        .bind(pessoa)
        .bind(desde)
        .fetch_one(c)
        .await
        .map_err(|e| erro_sqlx("contar revisões", e))?;
    let estourou = if n_pessoa >= MAX_REVISOES_DIA_PESSOA_PLUGIN {
        min_pessoa
    } else if n_total >= MAX_REVISOES_DIA_INSTALACAO_PLUGIN {
        min_total
    } else {
        return Ok(());
    };
    let espera = estourou.map_or(86_400, |m| (m + 86_400 - agora).max(1));
    Err(ErroApi::novo(
        429,
        "plugin.revisao_limite",
        "Revisões demais hoje: tente mais tarde.",
        true,
    )
    .com_detalhes(json!({ "retry_after_s": espera })))
}

/// `423 plugin.revisao_bloqueada { recusas, desde, escopo }`: recusas (`recusado`, ou `falhou` por
/// `canario` ou `saida_invalida`; sem contar reaproveitadas) nos últimos 7 dias. `escopo: "plugin"`:
/// 3 do mesmo plugin, pessoa e área, depois da última liberação desse plugin; `escopo: "area"`
/// (R4 M2): 5 da pessoa na área, qualquer plugin, depois da última liberação da pessoa na área.
async fn conferir_bloqueio(
    c: &mut SqliteConnection,
    pessoa: &str,
    area: &str,
    slug: &str,
    agora: i64,
) -> Result<(), ErroApi> {
    let (n_plugin, ultima_plugin, n_area, ultima_area): (i64, Option<i64>, i64, Option<i64>) =
        sqlx::query_as(
            "WITH lib AS (SELECT \
               COALESCE((SELECT liberado_em FROM plugins_revisao_liberacoes \
                          WHERE pessoa = ?1 AND area_id = ?2 AND slug = ?3), 0) AS plugin, \
               COALESCE((SELECT MAX(liberado_em) FROM plugins_revisao_liberacoes \
                          WHERE pessoa = ?1 AND area_id = ?2), 0) AS area), \
             r AS (SELECT slug, concluida_em FROM plugins_revisoes \
                    WHERE pessoa = ?1 AND area_id = ?2 AND reaproveitada_de IS NULL \
                      AND (estado = 'recusado' OR (estado = 'falhou' AND motivo IN (?5, ?6))) \
                      AND concluida_em > ?4) \
             SELECT \
               (SELECT COUNT(*) FROM r, lib WHERE r.slug = ?3 AND r.concluida_em > lib.plugin), \
               (SELECT MAX(r.concluida_em) FROM r, lib \
                 WHERE r.slug = ?3 AND r.concluida_em > lib.plugin), \
               (SELECT COUNT(*) FROM r, lib WHERE r.concluida_em > lib.area), \
               (SELECT MAX(r.concluida_em) FROM r, lib WHERE r.concluida_em > lib.area)",
        )
        .bind(pessoa)
        .bind(area)
        .bind(slug)
        .bind(agora - JANELA_RECUSAS_REVISAO_PLUGIN_S)
        .bind(MOTIVO_CANARIO)
        .bind(MOTIVO_SAIDA_INVALIDA)
        .fetch_one(c)
        .await
        .map_err(|e| erro_sqlx("contar recusas", e))?;
    let (n, ultima, escopo, msg) = if n_plugin >= MAX_RECUSAS_REVISAO_PLUGIN {
        (
            n_plugin,
            ultima_plugin,
            "plugin",
            "Este plugin foi recusado vezes demais: quem administra precisa liberar uma revisão \
             nova.",
        )
    } else if n_area >= MAX_RECUSAS_AREA_REVISAO_PLUGIN {
        (
            n_area,
            ultima_area,
            "area",
            "Pacotes recusados vezes demais nesta área: quem administra precisa liberar uma \
             revisão nova.",
        )
    } else {
        return Ok(());
    };
    Err(
        ErroApi::novo(423, "plugin.revisao_bloqueada", msg, false).com_detalhes(json!({
            "recusas": n,
            "desde": ultima,
            "escopo": escopo,
        })),
    )
}

struct Concluida<'a> {
    pessoa: &'a str,
    area: &'a str,
    resumo: &'a str,
    id: &'a str,
    estado: &'a str,
    motivo: Option<&'a str>,
    reaproveitada_de: Option<&'a str>,
    revisor: Value,
    tokens: (i64, i64),
}

async fn auditar_concluida(c: &mut SqliteConnection, a: Concluida<'_>) -> Result<(), ErroApi> {
    auditar_pessoa_em(
        c,
        a.pessoa,
        "plugin.revisao.concluida",
        a.id,
        &json!({
            "area": a.area,
            "resumo_sha256": a.resumo,
            "estado": a.estado,
            "motivo": a.motivo,
            "politica": POLITICA_REVISAO_PLUGIN,
            "reaproveitada_de": a.reaproveitada_de,
            "revisor": a.revisor,
            "custo": { "tokens_entrada": a.tokens.0, "tokens_saida": a.tokens.1 },
        }),
    )
    .await
}

// ------------------------------------------------------------ fila

/// Revisões rodando agora, por pasta de dados.
static EM_CURSO: LazyLock<Mutex<HashMap<PathBuf, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct Reivindicada {
    id: String,
    pessoa: String,
    area: String,
    inspecao_id: String,
    resumo: String,
    agente: String,
    conta: String,
    provedor: Option<String>,
    modelo: Option<String>,
    local: Option<bool>,
    /// Leituras independentes (1 ou 2), fixadas no pedido (R4 A2).
    leituras: i64,
}

impl Reivindicada {
    fn revisor(&self) -> Value {
        revisor_auditoria(
            Some(self.agente.as_str()),
            Some(self.conta.as_str()),
            self.provedor.as_deref(),
            self.modelo.as_deref(),
            self.local,
        )
    }
}

/// Põe para rodar o que couber (no máximo [`MAX_REVISOES_SIMULTANEAS_PLUGIN`]).
fn acordar_fila(srv: &Arc<Srv>) {
    let srv = Arc::clone(srv);
    tokio::spawn(async move {
        let Ok(nucleo) = dominio(&srv).map(Arc::clone) else {
            return;
        };
        let Some(motor) = motor_de(&nucleo) else {
            return;
        };
        loop {
            {
                let Ok(mut m) = EM_CURSO.lock() else { return };
                let n = m.entry(nucleo.pasta_dados.clone()).or_insert(0);
                if *n >= MAX_REVISOES_SIMULTANEAS_PLUGIN {
                    return;
                }
                *n += 1;
            }
            let r = match reivindicar(&nucleo).await {
                Ok(Some(r)) => r,
                outro => {
                    soltar_vaga(&nucleo.pasta_dados);
                    if let Err(e) = outro {
                        util::registrar(&format!("plugins: fila da revisão: {}", e.mensagem));
                    }
                    return;
                }
            };
            let (s, n, mo) = (Arc::clone(&srv), Arc::clone(&nucleo), Arc::clone(&motor));
            tokio::spawn(async move {
                let fim = rodar(&s, &n, &*mo, &r).await;
                concluir(&s, &n, &r, fim).await;
                soltar_vaga(&n.pasta_dados);
                acordar_fila(&s);
            });
        }
    });
}

fn soltar_vaga(pasta: &Path) {
    if let Ok(mut m) = EM_CURSO.lock()
        && let Some(n) = m.get_mut(pasta)
    {
        *n = n.saturating_sub(1);
    }
}

async fn reivindicar(nucleo: &NucleoDominio) -> Result<Option<Reivindicada>, ErroApi> {
    let agora = agora_s();
    let r = sqlx::query(
        "UPDATE plugins_revisoes SET estado = 'em_andamento', iniciada_em = ?1, prazo_em = ?2 \
          WHERE id = (SELECT id FROM plugins_revisoes WHERE estado = 'na_fila' AND prazo_em > ?1 \
                       ORDER BY criada_em, rowid LIMIT 1) \
          RETURNING id, pessoa, area_id, inspecao_id, resumo_sha256, revisor_agente, revisor_conta, \
                    provedor, modelo, local, leituras",
    )
    .bind(agora)
    .bind(agora + PRAZO_REVISAO_PLUGIN_S)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("tomar revisão da fila", e))?;
    let Some(r) = r else { return Ok(None) };
    let g = |e: sqlx::Error| erro_sqlx("ler revisão da fila", e);
    Ok(Some(Reivindicada {
        id: r.try_get("id").map_err(g)?,
        pessoa: r.try_get("pessoa").map_err(g)?,
        area: r.try_get("area_id").map_err(g)?,
        inspecao_id: r.try_get("inspecao_id").map_err(g)?,
        resumo: r.try_get("resumo_sha256").map_err(g)?,
        agente: r
            .try_get::<Option<String>, _>("revisor_agente")
            .map_err(g)?
            .unwrap_or_default(),
        conta: r
            .try_get::<Option<String>, _>("revisor_conta")
            .map_err(g)?
            .unwrap_or_default(),
        provedor: r.try_get("provedor").map_err(g)?,
        modelo: r.try_get("modelo").map_err(g)?,
        local: r
            .try_get::<Option<i64>, _>("local")
            .map_err(g)?
            .map(|l| l == 1),
        leituras: r.try_get("leituras").map_err(g)?,
    }))
}

/// Como a revisão terminou.
enum Fim {
    Parecer {
        estado: EstadoParecer,
        parecer: Value,
        tokens: (u64, u64),
    },
    Falhou {
        motivo: &'static str,
        tokens: (u64, u64),
    },
    SemAgente,
}

/// Lê os arquivos do estágio conferindo cada hash com o que foi inspecionado.
fn ler_estagio(
    estagio: &Path,
    hashes: &BTreeMap<String, String>,
) -> Result<Vec<ArquivoPacotePlugin>, String> {
    let mut out = Vec::with_capacity(hashes.len());
    for (rel, h) in hashes {
        let bytes = std::fs::read(estagio.join(rel)).map_err(|e| e.to_string())?;
        if util::sha256_hex(&bytes) != *h {
            return Err("estágio diverge do que foi inspecionado".to_owned());
        }
        out.push(ArquivoPacotePlugin {
            caminho_rel: rel.clone(),
            bytes,
        });
    }
    Ok(out)
}

/// A conta ainda é a que a pessoa viu (mesmo provedor, modelo e local) e ainda serve.
async fn conta_ainda_serve(nucleo: &NucleoDominio, r: &Reivindicada) -> bool {
    atualizar(nucleo, &r.agente, &r.conta).await;
    let Some(d) = descrever(nucleo, &r.agente, &r.conta) else {
        return false;
    };
    if r.provedor.as_deref() != Some(d.provedor.as_str())
        || r.modelo.as_deref() != Some(d.modelo.as_str())
        || r.local != Some(d.local)
    {
        return false;
    }
    let Ok(mut c) = conexao(nucleo).await else {
        return false;
    };
    let mesma = matches!(
        ler_revisor(&mut c).await,
        Ok(Some((a, k))) if a == r.agente && k == r.conta
    );
    mesma && (d.local || matches!(ler_so_local(&mut c).await, Ok(false)))
}

/// Grava, antes de mandar, para onde o pacote vai e quantos bytes (`plugin.revisao.pedida`). Se a
/// revisão já não está em andamento (prazo, descarte), não manda.
async fn registrar_pedida(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    r: &Reivindicada,
    bytes: usize,
) -> Result<bool, ErroApi> {
    let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let n = sqlx::query(
        "UPDATE plugins_revisoes SET bytes_enviados = ?1 WHERE id = ?2 AND estado = 'em_andamento'",
    )
    .bind(bytes)
    .bind(&r.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("gravar envio da revisão", e))?
    .rows_affected();
    if n != 1 {
        return Ok(false);
    }
    auditar_pessoa_em(
        &mut tx,
        &r.pessoa,
        "plugin.revisao.pedida",
        &r.id,
        &json!({
            "area": r.area,
            "resumo_sha256": r.resumo,
            "politica": POLITICA_REVISAO_PLUGIN,
            "revisor": r.revisor(),
            "bytes_enviados": bytes,
        }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar envio da revisão", e))?;
    drenar_auditoria(srv);
    Ok(true)
}

async fn rodar(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    motor: &dyn MotorRevisor,
    r: &Reivindicada,
) -> Fim {
    let cancelada = Fim::Falhou {
        motivo: "cancelada",
        tokens: (0, 0),
    };
    if !conta_ainda_serve(nucleo, r).await {
        return Fim::SemAgente;
    }
    let q: Option<(String, String, String)> = sqlx::query_as(
        "SELECT manifesto_json, arquivos_sha256_json, resumo_sha256 FROM plugins_quarentena \
          WHERE inspecao_id = ?1 AND pessoa = ?2",
    )
    .bind(&r.inspecao_id)
    .bind(&r.pessoa)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .ok()
    .flatten();
    let Some((manifesto_json, hashes_json, resumo)) = q else {
        return cancelada;
    };
    if resumo != r.resumo {
        return cancelada;
    }
    let (Ok(manifesto), Ok(hashes)) = (
        serde_json::from_str::<ManifestoPlugin>(&manifesto_json),
        serde_json::from_str::<BTreeMap<String, String>>(&hashes_json),
    ) else {
        return cancelada;
    };
    let estagio = pasta_estagio(nucleo, &r.inspecao_id);
    let lidos = match tokio::task::spawn_blocking(move || ler_estagio(&estagio, &hashes)).await {
        Ok(Ok(l)) => l,
        _ => return cancelada,
    };
    let Ok(inspecao) = inspecionar_pacote_plugin(&lidos) else {
        return cancelada;
    };
    // Só o pacote vai (lista negativa da seção 1.13): manifesto, alertas e arquivos do estágio.
    // Nada de pessoa, área, pasta, procedência, conversa ou chave entra aqui.
    let arquivos = arquivos_para_revisao(&lidos, util::sha256_hex);
    // Cada leitura (R4 A2: duas com `revisao_dupla`) com acaso próprio: canários dentro dos
    // arquivos do pacote, ordem dos arquivos e marcadores sorteados (R4 A1).
    let mut leituras = Vec::with_capacity(2);
    for _ in 0..r.leituras.clamp(1, 2) {
        let (Ok(semente), Ok(nonce)) = (util::aleatorio::<32>(), id_aleatorio()) else {
            return cancelada;
        };
        let leitura = preparar_leitura(&arquivos, &semente, util::sha256_hex);
        let Some(texto) =
            montar_pedido_revisor(&manifesto, &inspecao.alertas, &leitura.arquivos, &nonce)
        else {
            return cancelada;
        };
        leituras.push((leitura, texto));
    }
    let bytes = leituras.iter().map(|(_, t)| t.len()).sum();
    match registrar_pedida(srv, nucleo, r, bytes).await {
        Ok(true) => {}
        Ok(false) => return cancelada,
        Err(e) => {
            util::registrar(&format!(
                "plugins: registrar envio da revisão: {}",
                e.mensagem
            ));
            return cancelada;
        }
    }
    let pedido = |texto: &str| PedidoMotorRevisor {
        agente: r.agente.clone(),
        conta: r.conta.clone(),
        modelo: r.modelo.clone().unwrap_or_default(),
        texto: texto.to_owned(),
        imagens: Vec::new(),
        teto_tokens_entrada: TETO_TOKENS_ENTRADA_REVISAO_PLUGIN,
        teto_tokens_saida: TETO_TOKENS_SAIDA_REVISAO_PLUGIN,
    };
    // As leituras correm juntas, sob o mesmo prazo.
    let prazo = Duration::from_secs(u64::try_from(PRAZO_REVISAO_PLUGIN_S).unwrap_or(300));
    let todas = async {
        let mut futuros = leituras
            .iter()
            .map(|(_, t)| motor.revisar(pedido(t.as_str())));
        match (futuros.next(), futuros.next()) {
            (Some(a), Some(b)) => {
                let (x, y) = tokio::join!(a, b);
                vec![x, y]
            }
            (Some(a), None) => vec![a.await],
            _ => Vec::new(),
        }
    };
    let Ok(respostas) = tokio::time::timeout(prazo, todas).await else {
        return Fim::Falhou {
            motivo: "prazo",
            tokens: (0, 0),
        };
    };
    let tokens = respostas.iter().flatten().fold((0u64, 0u64), |t, x| {
        (
            t.0.saturating_add(x.tokens_entrada),
            t.1.saturating_add(x.tokens_saida),
        )
    });
    let mut decisao: Option<(EstadoParecer, SaidaRevisor)> = None;
    for ((leitura, _), resp) in leituras.iter().zip(respostas) {
        let resp = match resp {
            Err(FalhaMotorRevisor::Indisponivel | FalhaMotorRevisor::SemSuporteImagem) => {
                return Fim::SemAgente;
            }
            Err(FalhaMotorRevisor::TetoCusto) => {
                return Fim::Falhou {
                    motivo: "teto_custo",
                    tokens,
                };
            }
            Ok(resp) => resp,
        };
        if resp.tokens_entrada > TETO_TOKENS_ENTRADA_REVISAO_PLUGIN
            || resp.tokens_saida > TETO_TOKENS_SAIDA_REVISAO_PLUGIN
        {
            return Fim::Falhou {
                motivo: "teto_custo",
                tokens,
            };
        }
        // Achados conferidos contra a lista da leitura (índice e linha que existem); depois os
        // canários decidem e saem do parecer, que volta à numeração do pacote.
        let saida = match conferir_saida_revisor(&resp.texto, &manifesto, &leitura.arquivos) {
            Err(motivo) => return Fim::Falhou { motivo, tokens },
            Ok(s) => s,
        };
        let d = match decidir(&saida, leitura) {
            Err(motivo) => return Fim::Falhou { motivo, tokens },
            Ok(d) => d,
        };
        decisao = Some(match decisao {
            None => d,
            Some(antes) => juntar_leituras(antes, d),
        });
    }
    let Some((estado, sem)) = decisao else {
        return cancelada;
    };
    Fim::Parecer {
        estado,
        parecer: parecer_para_tela(&sem, &arquivos, leituras.len()),
        tokens,
    }
}

/// Parecer como fica gravado e vai à tela: os achados ganham o `caminho` do arquivo, e
/// `leituras` diz quantas leituras independentes deram este parecer (R4 A2).
fn parecer_para_tela(s: &SaidaRevisor, arquivos: &[ArquivoRevisao], leituras: usize) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or(Value::Null);
    v["leituras"] = json!(leituras);
    if let Some(achados) = v.get_mut("achados").and_then(Value::as_array_mut) {
        for a in achados {
            let caminho = a["arquivo"]
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| arquivos.get(i))
                .map(|f| f.caminho.clone());
            a["caminho"] = json!(caminho);
        }
    }
    v
}

fn tokens_i64(t: (u64, u64)) -> (i64, i64) {
    (
        i64::try_from(t.0).unwrap_or(i64::MAX),
        i64::try_from(t.1).unwrap_or(i64::MAX),
    )
}

async fn concluir(srv: &Arc<Srv>, nucleo: &NucleoDominio, r: &Reivindicada, fim: Fim) {
    let agora = agora_s();
    let (estado, motivo, parecer, tokens) = match fim {
        Fim::Parecer {
            estado,
            parecer,
            tokens,
        } => (estado.as_str(), None, Some(parecer.to_string()), tokens),
        Fim::Falhou { motivo, tokens } => ("falhou", Some(motivo), None, tokens),
        Fim::SemAgente => ("sem_agente", None, None, (0, 0)),
    };
    let tokens = tokens_i64(tokens);
    let res = async {
        let mut tx = nucleo
            .pool_nucleo()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| erro_sqlx("abrir transação", e))?;
        // Só conclui o que ainda está em andamento (o prazo ou o descarte do estágio podem ter
        // chegado antes).
        let n = sqlx::query(
            "UPDATE plugins_revisoes SET estado = ?1, motivo = ?2, parecer_json = ?3, \
             tokens_entrada = ?4, tokens_saida = ?5, concluida_em = ?6 \
             WHERE id = ?7 AND estado = 'em_andamento'",
        )
        .bind(estado)
        .bind(motivo)
        .bind(parecer.as_deref())
        .bind(tokens.0)
        .bind(tokens.1)
        .bind(agora)
        .bind(&r.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sqlx("concluir revisão", e))?
        .rows_affected();
        if n == 1 {
            auditar_concluida(
                &mut tx,
                Concluida {
                    pessoa: &r.pessoa,
                    area: &r.area,
                    resumo: &r.resumo,
                    id: &r.id,
                    estado,
                    motivo,
                    reaproveitada_de: None,
                    revisor: r.revisor(),
                    tokens,
                },
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| erro_sqlx("confirmar revisão", e))?;
        Ok::<(), ErroApi>(())
    }
    .await;
    match res {
        Ok(()) => drenar_auditoria(srv),
        Err(e) => util::registrar(&format!("plugins: concluir revisão: {}", e.mensagem)),
    }
}

// ------------------------------------------------------------ prazos e limpeza

/// Passou do prazo: `na_fila` vira `falhou`/`fila`; `em_andamento` vira `falhou`/`prazo`.
async fn vencer(nucleo: &NucleoDominio, agora: i64) -> Result<u64, ErroApi> {
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let linhas = sqlx::query(
        "UPDATE plugins_revisoes \
            SET motivo = CASE estado WHEN 'na_fila' THEN 'fila' ELSE 'prazo' END, \
                estado = 'falhou', concluida_em = ?1 \
          WHERE estado IN ('na_fila', 'em_andamento') AND prazo_em <= ?1 \
          RETURNING id, pessoa, area_id, resumo_sha256, motivo, revisor_agente, revisor_conta, \
                    provedor, modelo, local",
    )
    .bind(agora)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("vencer revisões", e))?;
    let g = |e: sqlx::Error| erro_sqlx("ler revisão vencida", e);
    for l in &linhas {
        let (id, pessoa, area, resumo, motivo): (String, String, String, String, String) = (
            l.try_get("id").map_err(g)?,
            l.try_get("pessoa").map_err(g)?,
            l.try_get("area_id").map_err(g)?,
            l.try_get("resumo_sha256").map_err(g)?,
            l.try_get("motivo").map_err(g)?,
        );
        let revisor = revisor_auditoria(
            l.try_get::<Option<String>, _>("revisor_agente")
                .map_err(g)?
                .as_deref(),
            l.try_get::<Option<String>, _>("revisor_conta")
                .map_err(g)?
                .as_deref(),
            l.try_get::<Option<String>, _>("provedor")
                .map_err(g)?
                .as_deref(),
            l.try_get::<Option<String>, _>("modelo")
                .map_err(g)?
                .as_deref(),
            l.try_get::<Option<i64>, _>("local")
                .map_err(g)?
                .map(|v| v == 1),
        );
        auditar_concluida(
            &mut tx,
            Concluida {
                pessoa: &pessoa,
                area: &area,
                resumo: &resumo,
                id: &id,
                estado: "falhou",
                motivo: Some(motivo.as_str()),
                reaproveitada_de: None,
                revisor,
                tokens: (0, 0),
            },
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar revisões vencidas", e))?;
    Ok(u64::try_from(linhas.len()).unwrap_or(u64::MAX))
}

/// Estágio descartado: a revisão dele, se ainda aberta, vira `falhou`/`cancelada`.
pub(super) async fn cancelar_da_inspecao(
    nucleo: &NucleoDominio,
    inspecao_id: &str,
) -> Result<(), ErroApi> {
    sqlx::query(
        "UPDATE plugins_revisoes SET estado = 'falhou', motivo = 'cancelada', concluida_em = ?1 \
          WHERE inspecao_id = ?2 AND estado IN ('na_fila', 'em_andamento')",
    )
    .bind(agora_s())
    .bind(inspecao_id)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("cancelar revisão", e))?;
    Ok(())
}

/// Na subida nenhuma revisão está rodando: o que ficou aberto vira `falhou`/`cancelada` (a pessoa
/// pede de novo).
pub(super) async fn cancelar_abertas_na_subida(
    nucleo: &NucleoDominio,
    agora: i64,
) -> Result<(), ErroApi> {
    sqlx::query(
        "UPDATE plugins_revisoes SET estado = 'falhou', motivo = 'cancelada', concluida_em = ?1 \
          WHERE estado IN ('na_fila', 'em_andamento')",
    )
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("cancelar revisões na subida", e))?;
    Ok(())
}

/// Lote da poda de pareceres velhos.
const LOTE_PODA_REVISOES: i64 = 500;

/// Manutenção: vence prazos e poda parecer com mais de 30 dias que nenhuma instalação usa (as
/// recusas que bloqueiam contam só 7 dias, então a poda não solta bloqueio antes da hora).
pub(super) async fn manutencao(nucleo: &NucleoDominio, agora: i64) -> Result<(u64, u64), ErroApi> {
    let vencidas = vencer(nucleo, agora).await?;
    let podadas = sqlx::query(
        "DELETE FROM plugins_revisoes WHERE id IN ( \
           SELECT id FROM plugins_revisoes \
            WHERE concluida_em IS NOT NULL AND concluida_em < ?1 \
              AND id NOT IN (SELECT revisao_id FROM plugins_revisao_instalada) \
            LIMIT ?2)",
    )
    .bind(agora - VALIDADE_PARECER_PLUGIN_S)
    .bind(LOTE_PODA_REVISOES)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("podar revisões", e))?
    .rows_affected();
    Ok((vencidas, podadas))
}

/// Confere, antes de mexer no disco, que `revisao_id` é parecer `aprovado` deste resumo, desta
/// pessoa e área, na política em vigor.
pub(super) async fn exigir_aprovada(
    nucleo: &NucleoDominio,
    revisao_id: &str,
    pessoa: &str,
    area: &str,
    resumo: &str,
) -> Result<(), ErroApi> {
    vencer(nucleo, agora_s()).await?;
    let mut c = conexao(nucleo).await?;
    let linha: Option<(String, i64)> = sqlx::query_as(
        "SELECT estado, leituras FROM plugins_revisoes \
          WHERE id = ?1 AND pessoa = ?2 AND area_id = ?3 AND resumo_sha256 = ?4 AND politica = ?5",
    )
    .bind(revisao_id)
    .bind(pessoa)
    .bind(area)
    .bind(resumo)
    .bind(POLITICA_REVISAO_PLUGIN)
    .fetch_optional(&mut *c)
    .await
    .map_err(|e| erro_sqlx("ler parecer", e))?;
    // R4 A2: com `revisao_dupla` ligada, aprovação de uma leitura só não instala.
    let exigidas = leituras_exigidas(&mut c).await?;
    match linha {
        Some((e, n)) if e == "aprovado" && n >= exigidas => Ok(()),
        Some((e, _)) if e == "aprovado" => Err(nao_aprovada("leitura_unica")),
        Some((e, _)) => Err(nao_aprovada(&e)),
        None => Err(nao_aprovada("ausente")),
    }
}

// ------------------------------------------------------------ rotas

/// Revisão completa (`GET /plugins/inspecoes/{id}/revisao`).
fn completa(r: &sqlx::sqlite::SqliteRow) -> Result<Value, ErroApi> {
    let g = |e: sqlx::Error| erro_sqlx("ler revisão", e);
    let estado: String = r.try_get("estado").map_err(g)?;
    let parecer = if matches!(estado.as_str(), "aprovado" | "recusado") {
        r.try_get::<Option<String>, _>("parecer_json")
            .map_err(g)?
            .and_then(|p| serde_json::from_str::<Value>(&p).ok())
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let agente: Option<String> = r.try_get("revisor_agente").map_err(g)?;
    let conta: Option<String> = r.try_get("revisor_conta").map_err(g)?;
    let revisor = match (agente, conta) {
        (Some(a), Some(c)) => json!({
            "agente": a,
            "rotulo": c,
            "provedor": r.try_get::<Option<String>, _>("provedor").map_err(g)?,
            "modelo": r.try_get::<Option<String>, _>("modelo").map_err(g)?,
            "local": r.try_get::<Option<i64>, _>("local").map_err(g)?.map(|l| l == 1),
        }),
        _ => Value::Null,
    };
    Ok(json!({
        "id": r.try_get::<String, _>("id").map_err(g)?,
        "estado": estado,
        "motivo": r.try_get::<Option<String>, _>("motivo").map_err(g)?,
        "resumo_sha256": r.try_get::<String, _>("resumo_sha256").map_err(g)?,
        "politica_versao": r.try_get::<String, _>("politica").map_err(g)?,
        "revisor": revisor,
        "criada_em": r.try_get::<i64, _>("criada_em").map_err(g)?,
        "iniciada_em": r.try_get::<Option<i64>, _>("iniciada_em").map_err(g)?,
        "prazo_em": r.try_get::<i64, _>("prazo_em").map_err(g)?,
        "concluida_em": r.try_get::<Option<i64>, _>("concluida_em").map_err(g)?,
        "reaproveitada": r.try_get::<Option<String>, _>("reaproveitada_de").map_err(g)?.is_some(),
        "leituras": r.try_get::<i64, _>("leituras").map_err(g)?,
        "parecer": parecer,
        "custo": {
            "tokens_entrada": r.try_get::<i64, _>("tokens_entrada").map_err(g)?,
            "tokens_saida": r.try_get::<i64, _>("tokens_saida").map_err(g)?,
        },
    }))
}

/// Intervalo de consulta da tela enquanto a revisão está aberta.
const RETRY_REVISAO_S: i64 = 3;

/// `GET /plugins/inspecoes/{id}/revisao` (dono do estágio).
pub(super) async fn ler_revisao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_chave_geral(nucleo, false).await?;
    let id = id.trim();
    if !hex32(id) {
        return Err(nao_achou());
    }
    vencer(nucleo, agora_s()).await?;
    let r = sqlx::query(
        "SELECT * FROM plugins_revisoes WHERE inspecao_id = ?1 AND pessoa = ?2 \
          ORDER BY criada_em DESC, rowid DESC LIMIT 1",
    )
    .bind(id)
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler revisão", e))?;
    let Some(r) = r else {
        // O estágio existe e a pessoa ainda não mandou revisar.
        let tem: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM plugins_quarentena WHERE inspecao_id = ?1 AND pessoa = ?2",
        )
        .bind(id)
        .bind(&ator.pessoa)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| erro_sqlx("ler quarentena", e))?;
        return Err(if tem.is_some() {
            ErroApi::novo(
                404,
                "plugin.revisao_nao_pedida",
                "Ninguém mandou revisar este pacote ainda.",
                false,
            )
        } else {
            nao_achou()
        });
    };
    let v = completa(&r)?;
    let aberta = matches!(v["estado"].as_str(), Some("na_fila" | "em_andamento"));
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "revisao": v,
            "retry_after_s": aberta.then_some(RETRY_REVISAO_S),
        }),
    ))
}

/// O destino que a pessoa viu em `destino_revisao` (R4 M1: os cinco campos; qualquer diferença é
/// `409 plugin.revisor_mudou`).
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RevisorVisto {
    agente: String,
    conta: String,
    provedor: String,
    modelo: String,
    local: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoRevisar {
    #[serde(default)]
    revisor: Option<RevisorVisto>,
}

/// `POST /plugins/inspecoes/{id}/revisar`: a pessoa manda revisar (primeiro pedido, ou de novo
/// depois de `sem_agente` ou `falhou`), levando o revisor que viu.
pub(super) async fn pedir_revisao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let pedido: CorpoRevisar = json_corpo(&corpo)?;
    let id = id.trim().to_owned();
    if !hex32(&id) {
        return Err(nao_achou());
    }
    exigir_chave_geral(nucleo, false).await?;
    let rota = format!("/api/v1/plugins/inspecoes/{id}/revisar");
    let resumo_corpo = util::sha256_hex(&corpo);
    let ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave,
        &resumo_corpo,
        || async {
            let agora = agora_s();
            let q: Option<(String, String, String, i64, Option<i64>)> = sqlx::query_as(
                "SELECT area_id, resumo_sha256, manifesto_json, expira_em, consumido_em \
                   FROM plugins_quarentena WHERE inspecao_id = ?1 AND pessoa = ?2",
            )
            .bind(&id)
            .bind(&ator.pessoa)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler quarentena", e))?;
            let Some((area, resumo, manifesto_json, expira, consumido)) = q else {
                return Err(nao_achou());
            };
            if consumido.is_some() {
                return Err(ErroApi::novo(
                    409,
                    "plugin.inspecao_usada",
                    "Esta inspeção já foi usada: inspecione a pasta de novo.",
                    false,
                ));
            }
            if expira <= agora {
                return Err(ErroApi::novo(
                    409,
                    "plugin.inspecao_vencida",
                    "A inspeção venceu: inspecione a pasta de novo.",
                    false,
                ));
            }
            let slug = serde_json::from_str::<Value>(&manifesto_json)
                .ok()
                .and_then(|m| m["id"].as_str().map(str::to_owned))
                .ok_or_else(|| ErroApi::interno("plugins: quarentena sem id de manifesto"))?;
            nucleo.areas_srv.autorizar_ativa(ator, &area, false).await?;
            vencer(nucleo, agora).await?;
            aquecer_revisor(nucleo).await;

            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            let ultima: Option<String> = sqlx::query_scalar(
                "SELECT estado FROM plugins_revisoes WHERE inspecao_id = ?1 AND pessoa = ?2 \
                  ORDER BY criada_em DESC, rowid DESC LIMIT 1",
            )
            .bind(&id)
            .bind(&ator.pessoa)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("ler revisão", e))?;
            match ultima.as_deref() {
                Some("na_fila" | "em_andamento") => {
                    return Err(ErroApi::novo(
                        409,
                        "plugin.revisao_em_curso",
                        "O núcleo ainda está revisando este pacote.",
                        true,
                    ));
                }
                Some("aprovado" | "recusado") => {
                    return Err(ErroApi::novo(
                        409,
                        "plugin.revisao_concluida",
                        "Este pacote já tem parecer: para mudar, mude o pacote.",
                        false,
                    ));
                }
                _ => {}
            }
            // Parecer que ficou pronto entre a inspeção e o clique: reaproveita, nada vai.
            if let Some(rev) =
                reaproveitar(&mut tx, &ator.pessoa, &area, &id, &resumo, &slug, agora).await?
            {
                tx.commit()
                    .await
                    .map_err(|e| erro_sqlx("confirmar revisão", e))?;
                drenar_auditoria(&srv);
                return Ok(json_resp(
                    StatusCode::OK,
                    json!({ "ok": true, "revisao": rev }),
                ));
            }
            conferir_bloqueio(&mut tx, &ator.pessoa, &area, &slug, agora).await?;
            let destino = destinacao(nucleo, &mut tx).await?;
            let rev_id = id_aleatorio()?;
            let (agente, conta, d) = match &destino {
                Destino::Indisponivel { revisor, .. } => {
                    // Falha fechada: nada vai, a revisão nasce `sem_agente`.
                    let (a, k) = revisor.clone().unzip();
                    sqlx::query(
                        "INSERT INTO plugins_revisoes (id, pessoa, area_id, inspecao_id, \
                         resumo_sha256, slug, politica, estado, revisor_agente, revisor_conta, \
                         criada_em, prazo_em, concluida_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'sem_agente', ?8, ?9, ?10, ?10, ?10)",
                    )
                    .bind(&rev_id)
                    .bind(&ator.pessoa)
                    .bind(&area)
                    .bind(&id)
                    .bind(&resumo)
                    .bind(&slug)
                    .bind(POLITICA_REVISAO_PLUGIN)
                    .bind(a.as_deref())
                    .bind(k.as_deref())
                    .bind(agora)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sqlx("gravar revisão", e))?;
                    auditar_concluida(
                        &mut tx,
                        Concluida {
                            pessoa: &ator.pessoa,
                            area: &area,
                            resumo: &resumo,
                            id: &rev_id,
                            estado: "sem_agente",
                            motivo: None,
                            reaproveitada_de: None,
                            revisor: revisor_auditoria(
                                a.as_deref(),
                                k.as_deref(),
                                None,
                                None,
                                None,
                            ),
                            tokens: (0, 0),
                        },
                    )
                    .await?;
                    tx.commit()
                        .await
                        .map_err(|e| erro_sqlx("confirmar revisão", e))?;
                    drenar_auditoria(&srv);
                    return Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "revisao": curta(&rev_id, "sem_agente", None, false),
                            "destino_revisao": destino_json(&destino),
                        }),
                    ));
                }
                Destino::Pronto { agente, conta, d } => (agente, conta, d),
            };
            // A pessoa só manda para o destino que viu: conta, provedor, modelo e local.
            let visto = RevisorVisto {
                agente: agente.clone(),
                conta: conta.clone(),
                provedor: d.provedor.clone(),
                modelo: d.modelo.clone(),
                local: d.local,
            };
            if pedido.revisor.as_ref() != Some(&visto) {
                return Err(ErroApi::novo(
                    409,
                    "plugin.revisor_mudou",
                    "O revisor mudou depois da inspeção: confira para onde o código vai e mande \
                     de novo.",
                    false,
                )
                .com_detalhes(json!({ "destino_revisao": destino_json(&destino) })));
            }
            conferir_teto(&mut tx, &ator.pessoa, agora).await?;
            // R4 A2: a segunda leitura fica fixada no pedido (mudar a opção depois não muda este).
            let leituras = leituras_exigidas(&mut tx).await?;
            sqlx::query(
                "INSERT INTO plugins_revisoes (id, pessoa, area_id, inspecao_id, resumo_sha256, \
                 slug, politica, estado, revisor_agente, revisor_conta, provedor, modelo, local, \
                 leituras, criada_em, prazo_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'na_fila', ?8, ?9, ?10, ?11, ?12, ?15, ?13, \
                         ?14)",
            )
            .bind(&rev_id)
            .bind(&ator.pessoa)
            .bind(&area)
            .bind(&id)
            .bind(&resumo)
            .bind(&slug)
            .bind(POLITICA_REVISAO_PLUGIN)
            .bind(agente)
            .bind(conta)
            .bind(&d.provedor)
            .bind(&d.modelo)
            .bind(i64::from(d.local))
            .bind(agora)
            .bind(agora + PRAZO_FILA_REVISAO_PLUGIN_S)
            .bind(leituras)
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("gravar revisão", e))?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar revisão", e))?;
            acordar_fila(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "revisao": curta(&rev_id, "na_fila", None, false),
                    "destino_revisao": destino_json(&destino),
                }),
            ))
        },
    )
    .await
}

/// `GET /plugins/admin/revisor`.
pub(super) async fn admin_ler_revisor(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let (n, te, ts): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(tokens_entrada), 0), COALESCE(SUM(tokens_saida), 0) \
           FROM plugins_revisoes WHERE criada_em > ?1 AND reaproveitada_de IS NULL \
            AND estado <> 'sem_agente'",
    )
    .bind(agora_s() - 86_400)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("contar revisões", e))?;
    let (so_local, dupla) = {
        let mut cx = conexao(nucleo).await?;
        (ler_so_local(&mut cx).await?, ler_dupla(&mut cx).await?)
    };
    let contas: Vec<Value> = match motor_de(nucleo) {
        Some(m) => m
            .candidatas()
            .await
            .into_iter()
            .map(|c| {
                let serve = c.descricao.as_ref().is_some_and(|d| !so_local || d.local);
                let motivo = match &c.descricao {
                    None => Some(c.motivo.unwrap_or("indisponivel")),
                    Some(d) if so_local && !d.local => Some("so_local"),
                    Some(_) => None,
                };
                json!({
                    "agente": c.agente,
                    "conta": c.conta,
                    "rotulo": cortar(c.rotulo.trim(), 128),
                    "provedor": c.descricao.as_ref().map(|d| cortar(d.provedor.trim(), 64)),
                    "modelo": c.descricao.as_ref().map(|d| cortar(d.modelo.trim(), 128)),
                    "local": c.descricao.as_ref().map(|d| d.local),
                    "serve": serve,
                    "motivo": motivo,
                })
            })
            .collect(),
        None => Vec::new(),
    };
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "revisor": revisor_json(nucleo).await?,
            "contas": contas,
            "revisao_so_local": so_local,
            "revisao_dupla": dupla,
            "hoje": { "revisoes": n, "tokens_entrada": te, "tokens_saida": ts },
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRevisor {
    #[serde(default)]
    agente: Option<String>,
    #[serde(default)]
    conta: Option<String>,
    /// Só `null` (tirar o revisor).
    #[serde(default)]
    revisor: Option<Value>,
    #[serde(default)]
    revisao_so_local: Option<bool>,
    /// R4 A2: segunda leitura independente para `aprovado`.
    #[serde(default)]
    revisao_dupla: Option<bool>,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn agente_valido(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn conta_valida(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
}

fn slug_valido(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `POST /plugins/admin/revisor`: `{ agente, conta, revisao_so_local?, revisao_dupla?,
/// desafio_id? }` marca a conta revisora; `{ revisor: null, revisao_so_local?, revisao_dupla? }`
/// tira. Marcar conta ou desligar `revisao_so_local` ou `revisao_dupla` pede Nível 3
/// (`plugins.revisor`); tirar o revisor ou ligar uma das duas só fecha e não pede.
pub(super) async fn admin_trocar_revisor(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let bruto: Value = json_corpo(&corpo)?;
    let c: CorpoRevisor = json_corpo(&corpo)?;
    let tirar = bruto.get("revisor").is_some();
    let novo = match (tirar, c.revisor.as_ref(), c.agente, c.conta) {
        (true, None, None, None) => None,
        (false, None, Some(a), Some(k)) if agente_valido(&a) && conta_valida(&k) => Some((a, k)),
        _ => {
            return Err(invalido(
                "Mande { agente, conta } ou { revisor: null }, com revisao_so_local e \
                 revisao_dupla se quiser.",
            ));
        }
    };
    let resumo = util::sha256_hex(&corpo);
    let ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/plugins/admin/revisor",
        &chave_idem,
        &resumo,
        || async {
            let (antes, so_antes, dupla_antes) = {
                let mut cx = conexao(nucleo).await?;
                (
                    ler_revisor(&mut cx).await?,
                    ler_so_local(&mut cx).await?,
                    ler_dupla(&mut cx).await?,
                )
            };
            let so_depois = c.revisao_so_local.unwrap_or(so_antes);
            let dupla_depois = c.revisao_dupla.unwrap_or(dupla_antes);
            if let Some((a, k)) = &novo {
                atualizar(nucleo, a, k).await;
            }
            if let Some((a, k)) = &novo
                && so_depois
                && descrever(nucleo, a, k).map(|d| d.local) != Some(true)
            {
                return Err(ErroApi::novo(
                    422,
                    "plugin.revisor_nao_local",
                    "Com revisão só local, a conta revisora tem de ser de modelo local.",
                    false,
                ));
            }
            if novo.is_some() || (so_antes && !so_depois) || (dupla_antes && !dupla_depois) {
                let (a, k) = novo.clone().unzip();
                exigir_nivel3(
                    &srv,
                    nucleo,
                    ator,
                    &cred,
                    "plugins.revisor",
                    &json!({
                        "agente": a,
                        "conta": k,
                        "revisao_so_local": so_depois,
                        "revisao_dupla": dupla_depois,
                    }),
                    c.desafio_id.as_deref(),
                )
                .await?;
            }
            let agora = agora_s();
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            match &novo {
                Some((a, k)) => {
                    sqlx::query(
                        "INSERT INTO plugins_revisor (id, agente, conta, atualizado_por, \
                         atualizado_em) VALUES (1, ?1, ?2, ?3, ?4) \
                         ON CONFLICT(id) DO UPDATE SET agente = excluded.agente, \
                         conta = excluded.conta, atualizado_por = excluded.atualizado_por, \
                         atualizado_em = excluded.atualizado_em",
                    )
                    .bind(a)
                    .bind(k)
                    .bind(&ator.pessoa)
                    .bind(agora)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| erro_sqlx("gravar revisor", e))?;
                }
                None => {
                    sqlx::query("DELETE FROM plugins_revisor WHERE id = 1")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| erro_sqlx("tirar revisor", e))?;
                }
            }
            if c.revisao_so_local.is_some() || c.revisao_dupla.is_some() {
                sqlx::query(
                    "INSERT INTO plugins_revisao_config (id, so_local, dupla, atualizado_por, \
                     atualizado_em) VALUES (1, ?1, ?2, ?3, ?4) \
                     ON CONFLICT(id) DO UPDATE SET so_local = excluded.so_local, \
                     dupla = excluded.dupla, atualizado_por = excluded.atualizado_por, \
                     atualizado_em = excluded.atualizado_em",
                )
                .bind(i64::from(so_depois))
                .bind(i64::from(dupla_depois))
                .bind(&ator.pessoa)
                .bind(agora)
                .execute(&mut *tx)
                .await
                .map_err(|e| erro_sqlx("gravar configuração da revisão", e))?;
            }
            let par = |r: &Option<(String, String)>| {
                r.as_ref().map(|(a, k)| json!({ "agente": a, "conta": k }))
            };
            auditar_em(
                &mut tx,
                ator,
                "plugin.revisor.trocado",
                "instalacao",
                &json!({
                    "antes": {
                        "revisor": par(&antes),
                        "revisao_so_local": so_antes,
                        "revisao_dupla": dupla_antes,
                    },
                    "depois": {
                        "revisor": par(&novo),
                        "revisao_so_local": so_depois,
                        "revisao_dupla": dupla_depois,
                    },
                }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar revisor", e))?;
            drenar_auditoria(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "revisor": revisor_json(nucleo).await?,
                    "revisao_so_local": so_depois,
                    "revisao_dupla": dupla_depois,
                }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLiberar {
    pessoa: String,
    area: String,
    id: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /plugins/admin/revisao/liberar` `{ pessoa, area, id, desafio_id? }` (Nível 3,
/// `plugins.revisao_liberar`): as recusas anteriores deixam de contar para o bloqueio de
/// re-sorteio, as do plugin e (R4 M2) as da pessoa na área.
pub(super) async fn admin_liberar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let c: CorpoLiberar = json_corpo(&corpo)?;
    if !(1..=128).contains(&c.pessoa.len())
        || !(1..=64).contains(&c.area.len())
        || !slug_valido(&c.id)
    {
        return Err(invalido("Mande { pessoa, area, id } do plugin bloqueado."));
    }
    let resumo = util::sha256_hex(&corpo);
    let ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/plugins/admin/revisao/liberar",
        &chave_idem,
        &resumo,
        || async {
            let existe: (i64, i64) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM auth_contas WHERE pessoa = ?1), \
                        EXISTS(SELECT 1 FROM areas WHERE id = ?2)",
            )
            .bind(&c.pessoa)
            .bind(&c.area)
            .fetch_one(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler pessoa e área", e))?;
            if existe != (1, 1) {
                return Err(invalido("Pessoa ou área não encontrada."));
            }
            let alvo = json!({ "pessoa": c.pessoa, "area": c.area, "id": c.id });
            exigir_nivel3(
                &srv,
                nucleo,
                ator,
                &cred,
                "plugins.revisao_liberar",
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            sqlx::query(
                "INSERT INTO plugins_revisao_liberacoes (pessoa, area_id, slug, liberado_por, \
                 liberado_em) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(pessoa, area_id, slug) DO UPDATE SET \
                 liberado_por = excluded.liberado_por, liberado_em = excluded.liberado_em",
            )
            .bind(&c.pessoa)
            .bind(&c.area)
            .bind(&c.id)
            .bind(&ator.pessoa)
            .bind(agora_s())
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("liberar revisão", e))?;
            auditar_em(&mut tx, ator, "plugin.revisao.liberada", &c.id, &alvo).await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar liberação", e))?;
            drenar_auditoria(&srv);
            Ok(json_resp(StatusCode::OK, json!({ "ok": true })))
        },
    )
    .await
}
