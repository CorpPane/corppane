//! Despacho reativo de dúvidas respondidas (`C6-26.1`; lacuna T8-A da virada).
//!
//! Quando a pessoa responde na central uma dúvida de rotina com `modo = 'executar'`, o domínio
//! grava `estado = 'respondida'` (`ServicoRegras::responder_duvida`). Este módulo leva a resposta
//! até o executor da rotina (o script que manda a mensagem ao cliente ou trata o e-mail) e devolve
//! o recibo, sem depender do motor antigo:
//!
//! - **Reativo e com recuperação.** As rotas de resposta chamam [`acordar`]; o laço ([`iniciar`])
//!   acorda na hora, sem sondagem por minuto, e ainda faz uma varredura periódica, que recupera o
//!   que ficou pendente depois de queda ou reinício. Nada depende de memória volátil. Cada
//!   execução roda em tarefa própria: um executor lento não segura as outras rotinas.
//! - **Quem executa.** O item de agenda `script` da mesma conta, com
//!   `quando = evento:duvida.respondida.<origem>` (casamento exato), `dono_motor = 'novo'`, ligado,
//!   não suspenso e com aprovação Nível 3 válida. Sem item elegível o módulo **não toca** na
//!   dúvida (ela segue com o motor antigo, se houver). Com o A6 desligado
//!   (`agendador_ligado = false`) **nada é executado**: a passada só fecha o recibo de execução
//!   que já está no histórico.
//! - **Prova humana, fail-closed.** Só despacha resposta (1) cuja `resposta_via` está em
//!   [`VIAS_HUMANAS`], (2) cuja conta dona está `ativa` com escopo `completo` e (3) que tem, na
//!   trilha `eventos.db::registro`, a linha `resposta` que o domínio grava junto, com o mesmo
//!   instante e a mesma via. Faltou qualquer uma: a dúvida reabre com o motivo e nada é enviado.
//! - **Uma execução por resposta.** Três barreiras: (1) a reivindicação em `duvidas.mandando_em`
//!   (CAS numa instrução só, o mesmo protocolo do `scripts/orquestrador-respostas.mjs`: o motor
//!   antigo e este nunca pegam a mesma resposta), e só quem tem a reivindicação decide o destino
//!   de uma resposta pendente (executar, recusar ou reabrir pela central); (2) a cerca A6, com a
//!   chave de disparo `evento:duvida:<id>:<respondida_em>` sob `UNIQUE (item_id, chave_disparo)`
//!   em `agenda_execucoes_hist`, que é o livro das entregas (a fonte `duvida` dessa chave é só
//!   deste módulo); (3) a conferência final: com o disparo adquirido e antes de lançar, a dúvida
//!   tem de ser a mesma resposta, ainda sob esta reivindicação. Resposta com linha no histórico
//!   **nunca** é executada de novo: o que ficou no meio do caminho é resolvido pelo histórico
//!   (recibo tardio) ou reaberto para a pessoa conferir.
//! - **Recibo.** `ServicoRegras::aplicar_recibo_duvida`: `respondida → entregue`, ou reabertura
//!   com aviso no sino. A trilha fica em `eventos.db::registro` (`duvida-despacho` aqui;
//!   `duvida-feita` e `duvida-falhou` no recibo). Recibo tardio vale com o item em qualquer
//!   estado e com o A6 desligado: na volta para o motor antigo, o que este motor já entregou não
//!   fica esperando uma segunda execução.
//! - **Reabrir pela central.** [`reabrir_duvida_guardada`] reserva a resposta pela mesma
//!   reivindicação antes de reabrir: com execução registrada ou em andamento a reabertura é
//!   recusada, e resposta reaberta não é mais despachada.
//!
//! ## Contrato do script executor
//!
//! O script roda sob a cerca A6 de sempre (`env_clear()`, `PATH` limpo, chaves do cofre, log
//! redigido, teto de tempo, `SIGTERM` e depois `SIGKILL`), com estas variáveis a mais:
//!
//! - `NUCLEO_DUVIDA_ID`, `NUCLEO_DUVIDA_EM` (`respondida_em`, em ms) e `NUCLEO_DUVIDA_ORIGEM`;
//! - `NUCLEO_DUVIDA_JSON`: `{"tipo":"resposta-rotina","duvida":<id>,"em":<ms>,"origem":"...",
//!   "chave":"...","opcao":<índice ou -1>,"resposta":"...","dados":{...},"via":"tela"}`, o mesmo
//!   formato da fila de respostas do motor antigo.
//!
//! O prefixo `NUCLEO_` é reservado: nenhum `env_nao_secreto` ou `chaves_refs` aprovado consegue
//! forjar essas variáveis. **Sem `NUCLEO_DUVIDA_JSON`** (disparo manual ou por horário do mesmo
//! item) o script tem de sair com [`CODIGO_SAIDA_NAO_AGIU`] sem agir.
//!
//! Saída: `0` = feito (o recibo leva a última linha não vazia da saída); [`CODIGO_SAIDA_NAO_AGIU`]
//! = recusei sem agir, nada saiu (a dúvida reabre com a última linha); qualquer outro código,
//! teto estourado ou sinal = **incerto** (a dúvida reabre pedindo conferência no destino e a
//! resposta não é executada de novo). O item precisa de `concorrencia = pular_se_rodando` e não
//! pode apontar para nó remoto.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::execucao::{ChaveDisparo, OrigemDisparoC6, PoliticaConcorrencia};
use nucleo_agenda::c6::fontes_e_bastidores::{FonteAgenda, MAX_EVENTO_AGENDA_BYTES};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{ItemAgendaRegistro, RequisicaoDisparoA6, ResultadoDisparoA6};
use nucleo_arquivos_eventos::eventos::nome_evento_valido;
use nucleo_fundacao::Recusa;
use nucleo_regras::fluxo::EXECUTOR_LENTO_MS;
use nucleo_regras::regras::EntradaReciboDuvida;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::c6_executor::{
    DesfechoScriptEventoA6, EstadoExecutorA6, OpcoesExecutorA6, PREFIXO_ENV_CONTEXTO_A6,
    concluir_disparo_sem_lancar_a6, executar_script_de_evento_a6,
};
use crate::i2_comum::agora_ms;
use crate::nucleo::NucleoDominio;
use crate::{Publico, Srv};

/// Vias de resposta que valem como aprovação humana: a mesma lista branca do executor do SO
/// (`scripts/orquestrador-respostas.mjs`). No núcleo, a resposta humana grava `tela`.
pub const VIAS_HUMANAS: &[&str] = &["tela", "web", "mobile", "desktop"];

/// Código de saída com que o executor diz "recusei sem agir: nada saiu" (`EX_TEMPFAIL`).
pub const CODIGO_SAIDA_NAO_AGIU: i32 = 75;

/// Prefixo do evento que liga a origem da dúvida ao item executor (`quando` do item).
pub const PREFIXO_EVENTO_RESPONDIDA: &str = "duvida.respondida.";

/// Fonte da chave de disparo A6 (`evento:duvida:<id>:<respondida_em>`), reservada a este módulo.
const FONTE_CHAVE_DISPARO: &str = "duvida";

/// Tetos de uma passada: contas, origens por conta, dúvidas por origem e itens por evento.
const MAX_CONTAS_POR_PASSADA: i64 = 500;
const MAX_ORIGENS_POR_CONTA: i64 = 50;
const MAX_DUVIDAS_POR_ORIGEM: i64 = 40;
const MAX_ITENS_POR_EVENTO: u32 = 16;

/// Tetos do que vai ao executor por variável de ambiente (cada uma cabe com folga nos 128 KiB
/// que o Linux aceita por variável).
const MAX_RESPOSTA_BYTES: usize = 32 * 1024;
const MAX_DADOS_BYTES: usize = 16 * 1024;

/// Folga para a linha `resposta` da trilha aparecer: o domínio grava a dúvida e, em seguida, a
/// trilha. Passado isso, resposta sem trilha é recusada.
const CARENCIA_TRILHA_MS: i64 = 5_000;

/// Recusa da reabertura pela central quando a resposta já está com o executor.
const JA_PEGOU: &str =
    "A rotina já pegou essa resposta. O resultado aparece aqui quando ela terminar.";

/// Sinal que acorda o laço na hora em que uma dúvida `modo = 'executar'` é respondida.
#[derive(Debug, Default)]
pub struct SinalDespachoDuvidas {
    sinal: Notify,
}

impl SinalDespachoDuvidas {
    /// Acorda o laço. Sem ninguém esperando, a permissão fica guardada para a próxima espera:
    /// resposta dada durante uma passada não se perde.
    pub fn acordar(&self) {
        self.sinal.notify_one();
    }

    async fn esperar(&self) {
        self.sinal.notified().await;
    }
}

/// Chamada pelas rotas de resposta quando o domínio devolve `executor = true`.
pub(crate) fn acordar(srv: &Srv) {
    srv.despacho_duvidas.acordar();
}

/// Ritmo do despacho. As de produção são [`OpcoesDespachoDuvidas::default`].
#[derive(Debug, Clone)]
pub struct OpcoesDespachoDuvidas {
    /// Intervalo da varredura de recuperação quando ninguém acorda o laço.
    pub intervalo_varredura: Duration,
    /// Espera antes de tentar de novo o que foi adiado (executor ocupado ou sem vaga).
    pub intervalo_adiado: Duration,
    /// Quanto uma resposta reivindicada e sem execução registrada espera antes de reabrir.
    /// Maior que o teto do executor do motor antigo: a reivindicação pode ser dele.
    pub carencia_sem_execucao_ms: i64,
    /// Folga entre o fim de uma execução e o recibo tardio aplicado pela recuperação (dá a vez
    /// a quem rodou a execução de aplicar o próprio recibo, que sabe mais do que o histórico).
    pub carencia_recibo_s: i64,
}

impl Default for OpcoesDespachoDuvidas {
    fn default() -> Self {
        Self {
            intervalo_varredura: Duration::from_secs(15),
            intervalo_adiado: Duration::from_secs(2),
            carencia_sem_execucao_ms: 10 * 60_000,
            carencia_recibo_s: 5,
        }
    }
}

/// O que uma passada precisa. O laço monta um; os testes montam os seus.
#[derive(Clone)]
pub struct ContextoDespacho {
    pub nucleo: Arc<NucleoDominio>,
    pub executor: Arc<EstadoExecutorA6>,
    pub opcoes_a6: OpcoesExecutorA6,
    pub opcoes: OpcoesDespachoDuvidas,
    /// Espelho de `cadernos.c6_agenda.agendador_ligado`: com o A6 desligado nada é despachado.
    pub a6_ligado: bool,
    /// Para avisar a tela (`por_ti.duvida`) e acordar o laço quando o recibo entra; `None` não
    /// avisa ninguém.
    pub srv: Option<Arc<Srv>>,
}

impl ContextoDespacho {
    /// Contexto de produção: executor, opções e chave do A6 vêm do `Srv`.
    pub fn de_srv(
        srv: &Arc<Srv>,
        nucleo: Arc<NucleoDominio>,
        opcoes: OpcoesDespachoDuvidas,
    ) -> Self {
        Self {
            nucleo,
            executor: Arc::clone(&srv.executor_a6),
            opcoes_a6: OpcoesExecutorA6::de_srv(srv),
            opcoes,
            a6_ligado: srv.cfg.cadernos.c6_agenda.agendador_ligado,
            srv: Some(Arc::clone(srv)),
        }
    }
}

/// Contadores de uma passada (log e testes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResumoPassadaDuvidas {
    /// Execuções lançadas nesta passada (disparo A6 adquirido e script chamado).
    pub despachadas: u32,
    /// Recibos `entregue` aplicados (inclui o recibo tardio da recuperação).
    pub entregues: u32,
    /// Dúvidas reabertas com aviso (recusa, falha sem envio ou resultado incerto).
    pub reabertas: u32,
    /// Deixadas para a próxima passada: executor ocupado, sem vaga, corrida perdida ou erro
    /// passageiro.
    pub adiadas: u32,
    /// Com execução ou reivindicação em andamento: nada a fazer por enquanto.
    pub em_andamento: u32,
    /// Não tocadas: a rotina não tem executor elegível no novo motor.
    pub sem_executor: u32,
    pub erros: u32,
}

impl ResumoPassadaDuvidas {
    fn teve_movimento(&self) -> bool {
        self.despachadas + self.entregues + self.reabertas + self.erros > 0
    }

    fn contar(&mut self, aplicado: Aplicado) {
        match aplicado {
            Aplicado::Entregue => self.entregues += 1,
            Aplicado::Reaberta => self.reabertas += 1,
            Aplicado::SemEfeito => {}
            Aplicado::Erro => self.erros += 1,
        }
    }
}

/// O que deu a aplicação de um recibo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Aplicado {
    Entregue,
    Reaberta,
    /// A dúvida já não era mais esta resposta em `respondida`: outro recibo entrou antes.
    SemEfeito,
    Erro,
}

/// O que se sabe do envio depois de uma execução, ou da falta dela.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Veredito {
    /// O executor confirmou: recibo `entregue`.
    Feito(String),
    /// Certeza de que nada saiu: a dúvida reabre com o motivo.
    NaoAgiu(String),
    /// Pode ter saído: a dúvida reabre pedindo conferência; a resposta não é executada de novo.
    Incerto(String),
}

impl Veredito {
    fn feito(&self) -> bool {
        matches!(self, Self::Feito(_))
    }

    fn texto(&self) -> &str {
        match self {
            Self::Feito(t) | Self::NaoAgiu(t) | Self::Incerto(t) => t,
        }
    }
}

/// Nome do evento (`duvida.respondida.<origem>`) que o item executor da `origem` declara em
/// `quando`. `None` quando a origem não cabe num nome de evento: aí não existe executor possível.
pub fn evento_da_origem(origem: &str) -> Option<String> {
    let nome = format!("{PREFIXO_EVENTO_RESPONDIDA}{origem}");
    (nome.len() <= MAX_EVENTO_AGENDA_BYTES && nome_evento_valido(&nome)).then_some(nome)
}

/// Chave de disparo A6 de uma resposta: a idempotência é do par `(duvida, respondida_em)`.
pub fn chave_disparo_da_resposta(duvida: i64, respondida_em: i64) -> Option<ChaveDisparo> {
    ChaveDisparo::evento(FONTE_CHAVE_DISPARO, &format!("{duvida}:{respondida_em}")).ok()
}

/// Via como a lista branca e a trilha a comparam: sem espaços nas pontas e em minúsculas.
fn via_normalizada(via: &str) -> String {
    via.trim().to_ascii_lowercase()
}

/// Marca de uma reivindicação em `duvidas.mandando_em`: `max(agora, respondida_em)`, a régua do
/// motor antigo. A parte do relógio nunca se repete neste processo: a conferência "a marca ainda
/// é a minha" depende de duas reivindicações seguidas da mesma resposta terem marcas diferentes.
fn nova_marca(respondida_em: i64) -> i64 {
    static ULTIMO_INSTANTE: AtomicI64 = AtomicI64::new(0);
    let agora = agora_ms();
    let mut ultimo = ULTIMO_INSTANTE.load(Ordering::Relaxed);
    loop {
        let novo = agora.max(ultimo.saturating_add(1));
        match ULTIMO_INSTANTE.compare_exchange_weak(
            ultimo,
            novo,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return novo.max(respondida_em),
            Err(atual) => ultimo = atual,
        }
    }
}

/// Última linha não vazia de `texto`, cortada em `max` caracteres.
fn ultima_linha(texto: &str, max: usize) -> String {
    texto
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(max).collect())
        .unwrap_or_default()
}

/// Lê o desfecho de uma execução, ao vivo ou do histórico (`agenda_execucoes_hist.estado`).
/// `processo_lancado` é `Some(false)` quando se sabe que nada rodou e `None` quando só há o
/// histórico (que não guarda isso): na falta da certeza, o desfecho ruim é incerto.
pub fn veredito_da_execucao(
    estado: &str,
    codigo_saida: Option<i64>,
    resumo: &str,
    processo_lancado: Option<bool>,
) -> Veredito {
    let linha = ultima_linha(resumo, 240);
    if estado == "ok" {
        return Veredito::Feito(if linha.is_empty() {
            "Feito pela rotina.".to_owned()
        } else {
            linha
        });
    }
    if estado == "sem_aprovacao" {
        return Veredito::NaoAgiu(
            "Não enviado: o script executor desta rotina está sem aprovação Nível 3 válida."
                .to_owned(),
        );
    }
    if processo_lancado == Some(false) {
        return Veredito::NaoAgiu(if linha.is_empty() {
            "Não enviado: a rotina não chegou a rodar.".to_owned()
        } else {
            format!("Não enviado: a rotina não chegou a rodar. {linha}")
        });
    }
    if estado == "falhou" && codigo_saida == Some(i64::from(CODIGO_SAIDA_NAO_AGIU)) {
        return Veredito::NaoAgiu(if linha.is_empty() {
            "Não enviado: a rotina recusou a resposta sem agir.".to_owned()
        } else {
            linha
        });
    }
    let motivo = match (estado, codigo_saida) {
        ("timeout", _) => "a rotina estourou o teto de tempo".to_owned(),
        ("cancelada", _) => "a rotina foi interrompida no meio".to_owned(),
        ("rodando" | "interrompida", _) => "o serviço parou durante a execução".to_owned(),
        ("falhou", Some(c)) => format!("a rotina falhou (código {c})"),
        ("falhou", None) => "a rotina falhou".to_owned(),
        (outro, _) => format!("a execução terminou em estado {outro}"),
    };
    let mut texto = format!(
        "Resultado incerto: {motivo}. Pode ter sido enviado: confira no destino antes de responder de novo."
    );
    if !linha.is_empty() {
        texto.push_str(" Saída: ");
        texto.push_str(&linha);
    }
    Veredito::Incerto(texto)
}

fn veredito_do_desfecho(d: &DesfechoScriptEventoA6) -> Veredito {
    veredito_da_execucao(
        d.estado.as_str(),
        d.codigo_saida.map(i64::from),
        &d.resumo,
        Some(d.processo_lancado),
    )
}

/// Conta dona das dúvidas: `pessoa` é a de `auth_contas` (dona dos itens de agenda) e `email` é
/// a chave dela no domínio (`duvidas.email`), pela mesma resolução de identidade das rotas.
#[derive(Clone)]
struct Dono {
    pessoa: String,
    email: String,
}

/// Linha de `duvidas` em `respondida` que interessa ao despacho.
#[derive(Clone)]
struct DuvidaRespondida {
    id: i64,
    chave: String,
    opcoes: String,
    resposta: String,
    respondida_em: i64,
    mandando_em: i64,
    resposta_via: String,
    livre: String,
    dados: String,
}

impl DuvidaRespondida {
    /// Mesma régua do motor antigo: reivindicada quando `mandando_em >= respondida_em`.
    fn reivindicada(&self) -> bool {
        self.mandando_em != 0 && self.mandando_em >= self.respondida_em
    }
}

/// Colunas lidas de `duvidas` para uma resposta (mesma ordem de [`DuvidaRespondida`]).
type LinhaDuvida = (
    i64,
    String,
    String,
    String,
    i64,
    i64,
    String,
    String,
    String,
);

/// Colunas lidas de `agenda_execucoes_hist`: item, execução, estado, código, resumo e fim.
type LinhaExecucao = (String, String, String, Option<i64>, String, Option<i64>);

/// Linha de `agenda_execucoes_hist` da chave de disparo de uma resposta.
struct ExecucaoRegistrada {
    item_id: String,
    id: String,
    estado: String,
    codigo_saida: Option<i64>,
    resumo: String,
    fim_em: Option<i64>,
}

/// Itens `script` da conta apontados para o evento de uma origem.
#[derive(Default)]
struct ExecutoresDaOrigem {
    /// Existe item executor da rotina neste motor, em qualquer estado.
    tem_item: bool,
    /// Os que podem executar agora: `dono_motor = 'novo'`, ligado, não suspenso, conta e área em
    /// dia (`C6-05.4`).
    elegiveis: Vec<ItemAgendaRegistro>,
}

fn falha(resumo: &mut ResumoPassadaDuvidas, oque: &str) {
    resumo.erros += 1;
    crate::util::registrar(&format!("c6_despacho_duvidas: {oque}"));
}

/// Sobe o laço do despacho. `None` (nada sobe) sem o domínio aberto. Com o A6 desligado o laço
/// sobe só para fechar recibos de execução já registrada: não executa nada.
pub fn iniciar(srv: Arc<Srv>, parar: watch::Receiver<bool>) -> Option<JoinHandle<()>> {
    iniciar_com(srv, parar, OpcoesDespachoDuvidas::default())
}

/// [`iniciar`] com o ritmo dado (os testes alongam a varredura para provar que o disparo é
/// reativo, ou encurtam as carências).
pub fn iniciar_com(
    srv: Arc<Srv>,
    mut parar: watch::Receiver<bool>,
    opcoes: OpcoesDespachoDuvidas,
) -> Option<JoinHandle<()>> {
    let nucleo = Arc::clone(srv.nucleo()?);
    let ctx = ContextoDespacho::de_srv(&srv, nucleo, opcoes);
    Some(tokio::spawn(async move {
        // Execuções lançadas por este laço cujo recibo ainda não entrou.
        let mut em_voo: Vec<JoinHandle<Aplicado>> = Vec::new();
        loop {
            if *parar.borrow() {
                break;
            }
            em_voo.retain(|tarefa| !tarefa.is_finished());
            // A primeira passada é a recuperação da partida: resolve o que a queda deixou.
            let resumo = passada(&ctx, &parar, &mut em_voo).await;
            if resumo.teve_movimento() {
                crate::util::registrar(&format!(
                    "c6_despacho_duvidas: despachadas={} entregues={} reabertas={} adiadas={} erros={}",
                    resumo.despachadas,
                    resumo.entregues,
                    resumo.reabertas,
                    resumo.adiadas,
                    resumo.erros
                ));
            }
            let espera = if resumo.adiadas > 0 {
                ctx.opcoes.intervalo_adiado
            } else {
                ctx.opcoes.intervalo_varredura
            };
            tokio::select! {
                () = tokio::time::sleep(espera) => {}
                () = srv.despacho_duvidas.esperar() => {}
                mudou = parar.changed() => {
                    // Canal fechado vale como ordem de parar.
                    if mudou.is_err() || *parar.borrow() {
                        break;
                    }
                }
            }
        }
        // Desligamento: o A6 manda parar os scripts em voo; aqui só se espera o recibo de cada
        // um. O que não der tempo fica para a recuperação da próxima partida, pelo histórico.
        for tarefa in em_voo {
            let _ = tarefa.await;
        }
    }))
}

/// Uma passada completa: resolve o que ficou no meio do caminho, despacha o que está pendente e
/// **espera** as execuções que lançou, com o recibo de cada uma já aplicado. É a passada dos
/// testes e de quem precisa do resultado assentado; o laço usa a mesma passada sem esperar.
pub async fn executar_passada(
    ctx: &ContextoDespacho,
    parar: &watch::Receiver<bool>,
) -> ResumoPassadaDuvidas {
    let mut lancadas = Vec::new();
    let mut resumo = passada(ctx, parar, &mut lancadas).await;
    for tarefa in lancadas {
        match tarefa.await {
            Ok(aplicado) => resumo.contar(aplicado),
            Err(_) => resumo.erros += 1,
        }
    }
    resumo
}

/// A passada, conta por conta. Só olha contas `ativa` com escopo `completo`. As execuções
/// lançadas seguem em tarefa própria; os recibos delas saem por `lancadas`.
async fn passada(
    ctx: &ContextoDespacho,
    parar: &watch::Receiver<bool>,
    lancadas: &mut Vec<JoinHandle<Aplicado>>,
) -> ResumoPassadaDuvidas {
    let mut resumo = ResumoPassadaDuvidas::default();
    let contas: Vec<String> = match sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas \
          WHERE estado = 'ativa' AND escopo_acesso = 'completo' \
          ORDER BY pessoa ASC LIMIT ?1",
    )
    .bind(MAX_CONTAS_POR_PASSADA)
    .fetch_all(ctx.nucleo.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(e) => {
            falha(&mut resumo, &format!("contas ilegíveis ({e})"));
            return resumo;
        }
    };
    for pessoa in contas {
        if *parar.borrow() {
            break;
        }
        // Identidade ambígua não resolve ninguém (fail-closed): as dúvidas dela ficam como estão.
        let Ok(ident) = ctx.nucleo.areas_srv.resolver_identidade_sync(&pessoa) else {
            continue;
        };
        let email = ident.email.trim().to_ascii_lowercase();
        if !ident.pessoa_casca.eq_ignore_ascii_case(pessoa.trim()) || email.is_empty() {
            continue;
        }
        let dono = Dono { pessoa, email };
        tratar_dono(ctx, &dono, parar, &mut resumo, lancadas).await;
    }
    resumo
}

async fn tratar_dono(
    ctx: &ContextoDespacho,
    dono: &Dono,
    parar: &watch::Receiver<bool>,
    resumo: &mut ResumoPassadaDuvidas,
    lancadas: &mut Vec<JoinHandle<Aplicado>>,
) {
    let pool = ctx.nucleo.pool_nucleo();
    let origens: Vec<String> = match sqlx::query_scalar(
        "SELECT DISTINCT origem FROM duvidas \
          WHERE email = ?1 AND estado = 'respondida' AND modo = 'executar' AND origem != '' \
          ORDER BY origem ASC LIMIT ?2",
    )
    .bind(&dono.email)
    .bind(MAX_ORIGENS_POR_CONTA)
    .fetch_all(pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            falha(resumo, &format!("origens ilegíveis ({e})"));
            return;
        }
    };
    for origem in origens {
        // Executores só interessam com o A6 ligado. Erro na leitura vale como "nenhum"
        // (fail-closed): nesta passada só o recibo pelo histórico anda.
        let executores = if ctx.a6_ligado {
            match executores_da_origem(&ctx.nucleo, &dono.pessoa, &origem).await {
                Ok(e) => e,
                Err(oque) => {
                    falha(resumo, &oque);
                    ExecutoresDaOrigem::default()
                }
            }
        } else {
            ExecutoresDaOrigem::default()
        };
        let linhas: Vec<LinhaDuvida> = match sqlx::query_as(
            "SELECT id, chave, opcoes, resposta, respondida_em, COALESCE(mandando_em, 0), \
                        resposta_via, livre, dados \
                   FROM duvidas \
                  WHERE email = ?1 AND estado = 'respondida' AND modo = 'executar' \
                    AND origem = ?2 AND respondida_em IS NOT NULL \
                  ORDER BY id ASC LIMIT ?3",
        )
        .bind(&dono.email)
        .bind(&origem)
        .bind(MAX_DUVIDAS_POR_ORIGEM)
        .fetch_all(pool)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                falha(resumo, &format!("dúvidas ilegíveis ({e})"));
                continue;
            }
        };
        for (id, chave, opcoes, resposta, respondida_em, mandando_em, resposta_via, livre, dados) in
            linhas
        {
            if *parar.borrow() {
                return;
            }
            let duvida = DuvidaRespondida {
                id,
                chave,
                opcoes,
                resposta,
                respondida_em,
                mandando_em,
                resposta_via,
                livre,
                dados,
            };
            tratar_duvida(
                ctx,
                dono,
                &origem,
                &duvida,
                &executores,
                parar,
                resumo,
                lancadas,
            )
            .await;
        }
    }
}

/// Itens `script` da conta para o evento da `origem`: se existe algum e quais podem executar.
async fn executores_da_origem(
    nucleo: &NucleoDominio,
    pessoa: &str,
    origem: &str,
) -> Result<ExecutoresDaOrigem, String> {
    let Some(evento) = evento_da_origem(origem) else {
        return Ok(ExecutoresDaOrigem::default());
    };
    let cron_expr = format!("evento:{evento}");
    let tem_item: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agenda_itens \
                         WHERE pessoa = ?1 AND tipo = 'script' AND cron_expr = ?2)",
    )
    .bind(pessoa)
    .bind(&cron_expr)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| format!("itens do evento ilegíveis ({e})"))?;
    if tem_item == 0 {
        // Nenhum executor neste motor para a rotina: as dúvidas dela não são daqui.
        return Ok(ExecutoresDaOrigem::default());
    }
    let elegiveis = nucleo
        .c6
        .listar_itens_elegiveis_por_evento(pessoa, &evento, MAX_ITENS_POR_EVENTO)
        .await
        .map_err(|e| format!("itens elegíveis ilegíveis ({})", e.codigo))?
        .into_iter()
        .filter(|i| i.tipo == FonteAgenda::Script && i.cron_expr == cron_expr)
        .collect();
    Ok(ExecutoresDaOrigem {
        tem_item: true,
        elegiveis,
    })
}

#[allow(clippy::too_many_arguments)]
async fn tratar_duvida(
    ctx: &ContextoDespacho,
    dono: &Dono,
    origem: &str,
    d: &DuvidaRespondida,
    executores: &ExecutoresDaOrigem,
    parar: &watch::Receiver<bool>,
    resumo: &mut ResumoPassadaDuvidas,
    lancadas: &mut Vec<JoinHandle<Aplicado>>,
) {
    let Some(chave) = chave_disparo_da_resposta(d.id, d.respondida_em) else {
        falha(
            resumo,
            &format!("chave de disparo inválida (dúvida {})", d.id),
        );
        return;
    };

    // 1. Já existe execução registrada para esta resposta? O histórico manda: recibo tardio ou
    //    reabertura, nunca nova execução. Vale com o item em qualquer estado (volta de motor) e
    //    com o A6 desligado.
    match execucao_registrada(ctx.nucleo.pool_nucleo(), &dono.pessoa, chave.as_str()).await {
        Ok(Some(exec)) => {
            resolver_pelo_historico(ctx, dono, d, &exec, resumo).await;
            return;
        }
        Ok(None) => {}
        Err(e) => {
            falha(
                resumo,
                &format!("histórico ilegível (dúvida {}: {e})", d.id),
            );
            return;
        }
    }
    // Sem execução registrada só há o que fazer com o A6 ligado e com executor da rotina neste
    // motor; fora disso a dúvida não é daqui.
    if !ctx.a6_ligado || !executores.tem_item {
        return;
    }

    // 2. Reivindicada e sem execução registrada: quem pegou (este motor antes de uma queda, ou
    //    o antigo) não chegou a registrar. Não se executa de novo; passada a carência, e só se a
    //    rotina é deste motor, a dúvida reabre pedindo conferência.
    if d.reivindicada() {
        let idade_ms = agora_ms().saturating_sub(d.mandando_em);
        // Sem executor elegível a dúvida fica `em_andamento`, de propósito (decidido no,
        // DeepSeek 1214 #18). `elegiveis` vazio junta dois casos e os dois pedem esperar:
        // (a) o item é do motor antigo, que pode estar executando agora, e reabrir aqui
        //     arriscaria uma segunda execução;
        // (b) o item é deste motor, mas está desligado ou suspenso: quando religar, a carência
        //     já passou e a dúvida reabre pedindo conferência na mesma passada.
        if executores.elegiveis.is_empty() || idade_ms < ctx.opcoes.carencia_sem_execucao_ms {
            resumo.em_andamento += 1;
            return;
        }
        let veredito = Veredito::Incerto(
            "Envio não confirmado: a resposta foi pega para envio e a execução não ficou \
             registrada. Confira no destino antes de responder de novo."
                .to_owned(),
        );
        let aplicado = aplicar_recibo(ctx, dono, d, d.mandando_em, &veredito).await;
        resumo.contar(aplicado);
        return;
    }

    // 3. Pendente: só despacha com exatamente um executor elegível no novo motor.
    match executores.elegiveis.as_slice() {
        [] => resumo.sem_executor += 1,
        [item] => {
            despachar(ctx, dono, origem, d, item, &chave, parar, resumo, lancadas).await;
        }
        _ => {
            recusar_sem_enviar(
                ctx,
                dono,
                d,
                &chave,
                "Não enviado: há mais de um script executor ligado para esta rotina.".to_owned(),
                resumo,
            )
            .await;
        }
    }
}

/// Execução registrada para a chave de disparo em qualquer item da conta. A chave é da resposta
/// (`evento:duvida:<id>:<respondida_em>`), então a busca não depende do `quando` atual do item.
async fn execucao_registrada(
    pool: &SqlitePool,
    pessoa: &str,
    chave_disparo: &str,
) -> Result<Option<ExecucaoRegistrada>, sqlx::Error> {
    // `CROSS JOIN` fixa a ordem: itens da conta por fora, histórico pelo índice único
    // `(item_id, chave_disparo)` por dentro.
    let linha: Option<LinhaExecucao> = sqlx::query_as(
        "SELECT h.item_id, h.id, h.estado, h.codigo_saida, h.resumo_redigido, h.fim_em \
           FROM agenda_itens i CROSS JOIN agenda_execucoes_hist h \
          WHERE i.pessoa = ?1 AND h.item_id = i.id AND h.chave_disparo = ?2 \
          ORDER BY h.inicio_em ASC, h.id ASC LIMIT 1",
    )
    .bind(pessoa)
    .bind(chave_disparo)
    .fetch_optional(pool)
    .await?;
    Ok(linha.map(
        |(item_id, id, estado, codigo_saida, resumo, fim_em)| ExecucaoRegistrada {
            item_id,
            id,
            estado,
            codigo_saida,
            resumo,
            fim_em,
        },
    ))
}

async fn resolver_pelo_historico(
    ctx: &ContextoDespacho,
    dono: &Dono,
    d: &DuvidaRespondida,
    exec: &ExecucaoRegistrada,
    resumo: &mut ResumoPassadaDuvidas,
) {
    let agora_s = agora_ms() / 1000;
    if exec.estado == "rodando" {
        // Viva: o lease do item ainda é desta execução e não venceu. Senão é órfã de uma queda.
        match ctx.nucleo.c6.obter_lease(&exec.item_id).await {
            Ok(Some(l))
                if l.ativo
                    && l.execucao_id.as_deref() == Some(exec.id.as_str())
                    && l.lease_expira_em.is_some_and(|expira| expira > agora_s) =>
            {
                resumo.em_andamento += 1;
                return;
            }
            Ok(_) => {}
            Err(e) => {
                falha(
                    resumo,
                    &format!("lease ilegível (dúvida {}: {})", d.id, e.codigo),
                );
                return;
            }
        }
    } else if exec
        .fim_em
        .is_some_and(|fim| agora_s < fim.saturating_add(ctx.opcoes.carencia_recibo_s))
    {
        resumo.em_andamento += 1;
        return;
    }
    let veredito = veredito_da_execucao(&exec.estado, exec.codigo_saida, &exec.resumo, None);
    let aplicado = aplicar_recibo(ctx, dono, d, d.mandando_em, &veredito).await;
    resumo.contar(aplicado);
}

/// Reivindica a resposta `(duvida, respondida_em)` gravando `marca` em `duvidas.mandando_em`.
/// Uma instrução só, atômica no SQLite: a resposta tem de estar livre pela régua do motor antigo
/// (`mandando_em` nulo, zero ou anterior à resposta), sem execução registrada para a chave em
/// nenhum item da conta e, com `exigir_conta`, com a conta dona `ativa` e de escopo `completo`
/// naquele instante. `false` = não levou (corrida perdida, resposta mudou, já executada ou conta
/// fora): quem chama não faz mais nada com a resposta.
async fn reivindicar(
    pool: &SqlitePool,
    dono: &Dono,
    duvida: i64,
    respondida_em: i64,
    chave_disparo: &str,
    marca: i64,
    exigir_conta: bool,
) -> Result<bool, sqlx::Error> {
    let feito = sqlx::query(
        "UPDATE duvidas SET mandando_em = ?1 \
          WHERE id = ?2 AND email = ?3 AND modo = 'executar' AND estado = 'respondida' \
            AND respondida_em = ?4 \
            AND (mandando_em IS NULL OR mandando_em = 0 OR mandando_em < respondida_em) \
            AND NOT EXISTS ( \
                SELECT 1 FROM agenda_itens i \
                 WHERE i.pessoa = ?5 \
                   AND EXISTS (SELECT 1 FROM agenda_execucoes_hist h \
                                WHERE h.item_id = i.id AND h.chave_disparo = ?6)) \
            AND (?7 = 0 OR EXISTS ( \
                SELECT 1 FROM auth_contas c \
                 WHERE c.pessoa = ?5 AND c.estado = 'ativa' AND c.escopo_acesso = 'completo'))",
    )
    .bind(marca)
    .bind(duvida)
    .bind(&dono.email)
    .bind(respondida_em)
    .bind(&dono.pessoa)
    .bind(chave_disparo)
    .bind(i64::from(exigir_conta))
    .execute(pool)
    .await?;
    Ok(feito.rows_affected() == 1)
}

/// Devolve a reivindicação de `marca` quando nada foi lançado: a resposta volta a ficar livre.
async fn soltar_reivindicacao(pool: &SqlitePool, dono: &Dono, duvida: i64, marca: i64) {
    if let Err(e) = sqlx::query(
        "UPDATE duvidas SET mandando_em = NULL WHERE id = ?1 AND email = ?2 AND mandando_em = ?3",
    )
    .bind(duvida)
    .bind(&dono.email)
    .bind(marca)
    .execute(pool)
    .await
    {
        // Fica reivindicada: fail-closed. A carência reabre para a pessoa conferir.
        crate::util::registrar(&format!(
            "c6_despacho_duvidas: reivindicação não devolvida (dúvida {duvida}: {e})"
        ));
    }
}

/// Tira do lease do item a chave desta resposta que a cerca A6 enfileirou (`EnfileiradoUm`): o
/// laço do A6 a rodaria sem o contexto da resposta. Só apaga se a fila ainda for esta chave.
async fn desenfileirar(pool: &SqlitePool, item_id: &str, chave_disparo: &str) {
    if let Err(e) = sqlx::query(
        "UPDATE agenda_leases \
            SET disparo_enfileirado_chave = NULL, disparo_enfileirado_em = NULL \
          WHERE item_id = ?1 AND disparo_enfileirado_chave = ?2",
    )
    .bind(item_id)
    .bind(chave_disparo)
    .execute(pool)
    .await
    {
        // Fica na fila: o script sem `NUCLEO_DUVIDA_JSON` sai com o código de "não agi" e o
        // histórico reabre a dúvida.
        crate::util::registrar(&format!(
            "c6_despacho_duvidas: chave não tirada da fila (item {item_id}: {e})"
        ));
    }
}

/// Tira a marca de uma reivindicação que já cumpriu o papel: só quando a dúvida deixou de ser
/// esta resposta em `respondida`. Enquanto ela espera recibo, a marca fica (é o que impede o
/// motor antigo de pegar, na volta, uma resposta que este motor já executou).
async fn limpar_marca(pool: &SqlitePool, dono: &Dono, d: &DuvidaRespondida, marca: i64) {
    if marca == 0 {
        return;
    }
    if let Err(e) = sqlx::query(
        "UPDATE duvidas SET mandando_em = NULL \
          WHERE id = ?1 AND email = ?2 AND mandando_em = ?3 \
            AND NOT (estado = 'respondida' AND respondida_em = ?4)",
    )
    .bind(d.id)
    .bind(&dono.email)
    .bind(marca)
    .bind(d.respondida_em)
    .execute(pool)
    .await
    {
        // Marca velha não reivindica resposta nova (`mandando_em < respondida_em`): só registra.
        crate::util::registrar(&format!(
            "c6_despacho_duvidas: marca não limpa (dúvida {}: {e})",
            d.id
        ));
    }
}

/// A dúvida ainda é esta resposta, em `respondida`, sob a reivindicação de `marca`?
async fn reivindicacao_e_minha(
    pool: &SqlitePool,
    dono: &Dono,
    d: &DuvidaRespondida,
    marca: i64,
) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM duvidas \
          WHERE id = ?1 AND email = ?2 AND modo = 'executar' AND estado = 'respondida' \
            AND respondida_em = ?3 AND mandando_em = ?4",
    )
    .bind(d.id)
    .bind(&dono.email)
    .bind(d.respondida_em)
    .bind(marca)
    .fetch_one(pool)
    .await?;
    Ok(n == 1)
}

/// Recusas antes de qualquer reivindicação: nada foi nem será enviado por esta resposta.
fn recusa_antes_de_despachar(d: &DuvidaRespondida, item: &ItemAgendaRegistro) -> Option<String> {
    if item.no_id.is_some() || item.concorrencia != PoliticaConcorrencia::PularSeRodando {
        return Some(
            "Não enviado: o script executor desta rotina precisa rodar no servidor e com \
             concorrência pular_se_rodando."
                .to_owned(),
        );
    }
    if !VIAS_HUMANAS.contains(&via_normalizada(&d.resposta_via).as_str()) {
        let via: String = d
            .resposta_via
            .chars()
            .filter(|c| !c.is_control())
            .take(24)
            .collect();
        return Some(format!(
            "Resposta recusada: via \"{via}\" não é aprovação humana. Nada foi enviado."
        ));
    }
    if d.resposta.trim().is_empty() {
        return Some("Resposta vazia. Nada foi enviado.".to_owned());
    }
    if opcao_da_resposta(d).is_none() && d.livre.is_empty() {
        return Some("Essa rotina só executa as respostas prontas. Nada foi enviado.".to_owned());
    }
    if d.resposta.len() > MAX_RESPOSTA_BYTES || d.dados.len() > MAX_DADOS_BYTES {
        return Some(
            "Não enviado: a resposta ou os dados da rotina passam do tamanho aceito pelo executor."
                .to_owned(),
        );
    }
    None
}

/// Índice da resposta pronta escolhida (`None` = texto livre), pela mesma leitura do domínio.
fn opcao_da_resposta(d: &DuvidaRespondida) -> Option<usize> {
    serde_json::from_str::<Vec<Value>>(&d.opcoes)
        .unwrap_or_default()
        .iter()
        .position(|o| o.as_str() == Some(d.resposta.as_str()))
}

/// Variáveis de contexto entregues ao script (todas no prefixo reservado).
fn env_da_resposta(origem: &str, d: &DuvidaRespondida) -> Vec<(String, String)> {
    let opcao = opcao_da_resposta(d)
        .and_then(|i| i64::try_from(i).ok())
        .unwrap_or(-1);
    // Como no motor antigo: `dados` que não é objeto vai como objeto vazio.
    let dados: Value = serde_json::from_str(&d.dados)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let carga = json!({
        "tipo": "resposta-rotina",
        "duvida": d.id,
        "em": d.respondida_em,
        "origem": origem,
        "chave": d.chave,
        "opcao": opcao,
        "resposta": d.resposta,
        "dados": dados,
        "via": via_normalizada(&d.resposta_via),
    });
    vec![
        (format!("{PREFIXO_ENV_CONTEXTO_A6}ID"), d.id.to_string()),
        (
            format!("{PREFIXO_ENV_CONTEXTO_A6}EM"),
            d.respondida_em.to_string(),
        ),
        (
            format!("{PREFIXO_ENV_CONTEXTO_A6}ORIGEM"),
            origem.to_owned(),
        ),
        (format!("{PREFIXO_ENV_CONTEXTO_A6}JSON"), carga.to_string()),
    ]
}

/// O que a trilha de auditoria diz da resposta.
enum ProvaTrilha {
    /// Há a linha `resposta` do domínio com o mesmo instante e a mesma via.
    Confere,
    /// Ainda não há linha e a resposta é de agora há pouco: o domínio pode estar gravando.
    Aguardar,
    /// A trilha não sustenta a resposta: recusa com o motivo.
    Diverge(String),
}

/// Segunda prova de autoria: o domínio grava em `eventos.db::registro`, junto com a resposta, a
/// linha `resposta` com o mesmo instante (`em = respondida_em`), o mesmo alvo e a via de quem
/// respondeu. Resposta posta na tabela por outro caminho não tem essa linha.
async fn prova_na_trilha(
    pool_eventos: &SqlitePool,
    dono: &Dono,
    d: &DuvidaRespondida,
) -> Result<ProvaTrilha, sqlx::Error> {
    let vias: Vec<String> = sqlx::query_scalar(
        "SELECT via FROM registro \
          WHERE acao = 'resposta' AND em = ?1 AND alvo = ?2 AND email = ?3 LIMIT 8",
    )
    .bind(d.respondida_em)
    .bind(d.id.to_string())
    .bind(&dono.email)
    .fetch_all(pool_eventos)
    .await?;
    let via = via_normalizada(&d.resposta_via);
    if vias.iter().any(|v| via_normalizada(v) == via) {
        return Ok(ProvaTrilha::Confere);
    }
    if !vias.is_empty() {
        return Ok(ProvaTrilha::Diverge(
            "Resposta recusada: a trilha de auditoria registra outra via para esta resposta. \
             Nada foi enviado."
                .to_owned(),
        ));
    }
    if agora_ms().saturating_sub(d.respondida_em) < CARENCIA_TRILHA_MS {
        return Ok(ProvaTrilha::Aguardar);
    }
    Ok(ProvaTrilha::Diverge(
        "Resposta recusada: a trilha de auditoria não tem o registro desta resposta. \
         Nada foi enviado."
            .to_owned(),
    ))
}

/// Recusa uma resposta pendente sem enviar nada. Reivindica antes, como todo destino dado a uma
/// resposta pendente: se outro já a pegou, a decisão é dele.
async fn recusar_sem_enviar(
    ctx: &ContextoDespacho,
    dono: &Dono,
    d: &DuvidaRespondida,
    chave: &ChaveDisparo,
    motivo: String,
    resumo: &mut ResumoPassadaDuvidas,
) {
    let pool = ctx.nucleo.pool_nucleo();
    let marca = nova_marca(d.respondida_em);
    match reivindicar(
        pool,
        dono,
        d.id,
        d.respondida_em,
        chave.as_str(),
        marca,
        false,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            resumo.adiadas += 1;
            return;
        }
        Err(e) => {
            falha(
                resumo,
                &format!("reivindicação falhou (dúvida {}: {e})", d.id),
            );
            resumo.adiadas += 1;
            return;
        }
    }
    let aplicado = aplicar_recibo(ctx, dono, d, marca, &Veredito::NaoAgiu(motivo)).await;
    if aplicado == Aplicado::Erro {
        // Nada foi enviado: a resposta volta a ficar livre e a próxima passada recusa de novo.
        soltar_reivindicacao(pool, dono, d.id, marca).await;
    }
    resumo.contar(aplicado);
}

#[allow(clippy::too_many_arguments)]
async fn despachar(
    ctx: &ContextoDespacho,
    dono: &Dono,
    origem: &str,
    d: &DuvidaRespondida,
    item: &ItemAgendaRegistro,
    chave: &ChaveDisparo,
    parar: &watch::Receiver<bool>,
    resumo: &mut ResumoPassadaDuvidas,
    lancadas: &mut Vec<JoinHandle<Aplicado>>,
) {
    if let Some(motivo) = recusa_antes_de_despachar(d, item) {
        recusar_sem_enviar(ctx, dono, d, chave, motivo, resumo).await;
        return;
    }
    match prova_na_trilha(ctx.nucleo.pool_eventos(), dono, d).await {
        Ok(ProvaTrilha::Confere) => {}
        Ok(ProvaTrilha::Aguardar) => {
            resumo.adiadas += 1;
            return;
        }
        Ok(ProvaTrilha::Diverge(motivo)) => {
            recusar_sem_enviar(ctx, dono, d, chave, motivo, resumo).await;
            return;
        }
        Err(e) => {
            falha(resumo, &format!("trilha ilegível (dúvida {}: {e})", d.id));
            resumo.adiadas += 1;
            return;
        }
    }
    // O executor atende uma resposta por vez. Com o item rodando (outra resposta da rotina, ou
    // o próprio item por horário), esta espera a vez sem ser reivindicada.
    match ctx.nucleo.c6.obter_lease(&item.id).await {
        Ok(Some(l))
            if l.ativo
                && l.lease_expira_em
                    .is_some_and(|expira| expira > agora_ms() / 1000) =>
        {
            resumo.adiadas += 1;
            return;
        }
        Ok(_) => {}
        Err(e) => {
            falha(
                resumo,
                &format!("lease ilegível (dúvida {}: {})", d.id, e.codigo),
            );
            resumo.adiadas += 1;
            return;
        }
    }
    if *parar.borrow() {
        resumo.adiadas += 1;
        return;
    }
    // Vaga antes da reivindicação: sem vaga a dúvida fica intocada para a próxima passada.
    let Some(vaga) = ctx.executor.tentar_vaga() else {
        resumo.adiadas += 1;
        return;
    };

    // Barreira 1: a reivindicação. Quem não leva não faz mais nada com a resposta.
    let pool = ctx.nucleo.pool_nucleo();
    let marca = nova_marca(d.respondida_em);
    match reivindicar(
        pool,
        dono,
        d.id,
        d.respondida_em,
        chave.as_str(),
        marca,
        true,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            resumo.adiadas += 1;
            return;
        }
        Err(e) => {
            falha(
                resumo,
                &format!("reivindicação falhou (dúvida {}: {e})", d.id),
            );
            resumo.adiadas += 1;
            return;
        }
    }

    // Barreira 2: a cerca A6. Numa transação imediata: item ainda `dono_motor = 'novo'`, ligado,
    // não suspenso, conta e área em dia; lease do item; linha única `(item_id, chave_disparo)`
    // no histórico; selo Nível 3. Nada é lançado sem `Adquirido`.
    let redator = RedatorSegredos::novo();
    let req = RequisicaoDisparoA6 {
        item_id: &item.id,
        detentor_id: &ctx.opcoes_a6.detentor_id,
        chave_disparo: chave,
        origem_disparo: OrigemDisparoC6::Evento,
        juntados: 1,
        sessao_id: None,
        agora_s: agora_ms() / 1000,
        lease_ttl_s: ctx.opcoes_a6.lease_ttl_s,
        limpar_enfileirado: false,
        chave_aprovacao: Some(&ctx.nucleo.chave_aprovacao),
    };
    let disparo = match ctx.nucleo.c6.adquirir_disparo_a6(&req, &redator).await {
        Ok(ResultadoDisparoA6::Adquirido(disparo)) => disparo,
        Ok(ResultadoDisparoA6::BloqueadoSemAprovacao { .. }) => {
            // O A6 já gravou `sem_aprovacao` (126), suspendeu o item e avisou os administradores.
            let veredito = veredito_da_execucao("sem_aprovacao", None, "", Some(false));
            let aplicado = aplicar_recibo(ctx, dono, d, marca, &veredito).await;
            resumo.contar(aplicado);
            return;
        }
        Ok(ResultadoDisparoA6::JaDisparadoNoSlot) => {
            // Já há execução desta resposta no item: a reivindicação fica e a próxima passada
            // resolve pelo histórico.
            resumo.em_andamento += 1;
            return;
        }
        Ok(ResultadoDisparoA6::EnfileiradoUm { .. }) => {
            // Só com a política do item trocada depois da conferência: a cerca guardou a chave
            // desta resposta no lease, para o laço do A6 rodar depois sem o contexto. Tira a
            // chave da fila (só se ainda for a desta resposta), devolve a reivindicação e tenta na
            // próxima passada. Se o laço já a tiver levado, o histórico resolve (o script sem
            // `NUCLEO_DUVIDA_JSON` sai com o código de "não agi").
            desenfileirar(pool, &item.id, chave.as_str()).await;
            soltar_reivindicacao(pool, dono, d.id, marca).await;
            resumo.adiadas += 1;
            return;
        }
        Ok(
            ResultadoDisparoA6::PuladoJaRodando
            | ResultadoDisparoA6::CancelarAnteriorRequerido { .. },
        ) => {
            // Executor ocupado: nada foi lançado nem registrado para esta chave. Devolve a
            // reivindicação e tenta na próxima passada.
            soltar_reivindicacao(pool, dono, d.id, marca).await;
            resumo.adiadas += 1;
            return;
        }
        Err(e) => {
            // Item deixou de ser elegível (volta de motor, suspensão, conta) ou erro passageiro:
            // nada foi lançado nem registrado. Devolve a reivindicação.
            soltar_reivindicacao(pool, dono, d.id, marca).await;
            if matches!(
                e.codigo.as_str(),
                "agenda.dono_motor_nao_novo" | "agenda.item_suspenso_ou_desligado"
            ) {
                resumo.sem_executor += 1;
            } else {
                falha(
                    resumo,
                    &format!("cerca A6 recusou (dúvida {}: {})", d.id, e.codigo),
                );
                resumo.adiadas += 1;
            }
            return;
        }
    };

    // Barreira 3: a conferência final. Com a linha do histórico já gravada (dali em diante
    // ninguém mais reivindica esta resposta), a dúvida tem de ser a mesma resposta, sob esta
    // reivindicação. Se alguém a tirou das mãos deste motor no intervalo, o disparo é fechado
    // sem lançar: a linha `falhou` com o código de "não agi" conta a história para o recibo.
    let minha = match reivindicacao_e_minha(pool, dono, d, marca).await {
        Ok(minha) => minha,
        Err(e) => {
            falha(
                resumo,
                &format!("conferência final falhou (dúvida {}: {e})", d.id),
            );
            false
        }
    };
    if !minha {
        concluir_disparo_sem_lancar_a6(
            &ctx.nucleo,
            item,
            &disparo,
            CODIGO_SAIDA_NAO_AGIU,
            "Não enviado: a resposta saiu das mãos da rotina antes do envio. Responda de novo.",
        )
        .await;
        resumo.adiadas += 1;
        return;
    }
    if *parar.borrow() {
        // O serviço está parando: a ordem de parada do A6 pode já ter passado pelas execuções em
        // voo e esta não a receberia. Fecha sem lançar; o recibo reabre a dúvida.
        concluir_disparo_sem_lancar_a6(
            &ctx.nucleo,
            item,
            &disparo,
            CODIGO_SAIDA_NAO_AGIU,
            "Não enviado: o serviço estava reiniciando. Responda de novo.",
        )
        .await;
        resumo.adiadas += 1;
        return;
    }

    anotar_despacho(
        ctx,
        dono,
        d,
        origem,
        &item.id,
        &disparo.execucao_id,
        chave.as_str(),
    )
    .await;
    resumo.despachadas += 1;

    // A execução e o recibo seguem em tarefa própria: a passada não espera o executor. Se a
    // tarefa cair antes do recibo, a recuperação o aplica pelo histórico.
    let ctx_tarefa = ctx.clone();
    let dono_tarefa = dono.clone();
    let duvida_tarefa = d.clone();
    let item_tarefa = item.clone();
    let env = env_da_resposta(origem, d);
    lancadas.push(tokio::spawn(async move {
        let desfecho = executar_script_de_evento_a6(
            Arc::clone(&ctx_tarefa.nucleo),
            Arc::clone(&ctx_tarefa.executor),
            ctx_tarefa.opcoes_a6.clone(),
            item_tarefa,
            disparo,
            env,
            vaga,
        )
        .await;
        let aplicado = aplicar_recibo(
            &ctx_tarefa,
            &dono_tarefa,
            &duvida_tarefa,
            marca,
            &veredito_do_desfecho(&desfecho),
        )
        .await;
        // A próxima resposta da mesma rotina esperava este executor.
        if let Some(srv) = &ctx_tarefa.srv {
            srv.despacho_duvidas.acordar();
        }
        aplicado
    }));
}

/// Trilha do despacho em `eventos.db::registro`, em ms como as demais linhas de dúvida. O
/// histórico do A6 é o livro das entregas; esta linha liga a dúvida a ele.
async fn anotar_despacho(
    ctx: &ContextoDespacho,
    dono: &Dono,
    d: &DuvidaRespondida,
    origem: &str,
    item_id: &str,
    execucao_id: &str,
    chave_disparo: &str,
) {
    let detalhe: String =
        format!("executor {origem} · item {item_id} · execução {execucao_id} · {chave_disparo}")
            .chars()
            .take(300)
            .collect();
    if let Err(e) = sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, 'rotina', 'duvida-despacho', ?2, ?3, ?4)",
    )
    .bind(&dono.email)
    .bind(d.id.to_string())
    .bind(detalhe)
    .bind(agora_ms())
    .execute(ctx.nucleo.pool_eventos())
    .await
    {
        crate::util::registrar(&format!(
            "c6_despacho_duvidas: trilha do despacho não gravada (dúvida {}: {e})",
            d.id
        ));
    }
}

/// Aplica o recibo pelo domínio (`respondida → entregue`, ou reabre com aviso no sino). O CAS
/// em `estado = 'respondida' AND respondida_em = ?` faz de quem chega depois um no-op. `marca` é
/// a reivindicação que cobria a resposta (0 = nenhuma): sai junto com a resposta de `respondida`.
async fn aplicar_recibo(
    ctx: &ContextoDespacho,
    dono: &Dono,
    d: &DuvidaRespondida,
    marca: i64,
    veredito: &Veredito,
) -> Aplicado {
    let t = agora_ms();
    // `via = servidor` devolve a linha de `pessoas` sem mexer nela; o recibo só usa o e-mail.
    let quem = PessoaAgenda {
        email: dono.email.clone(),
        nome: String::new(),
        via: "servidor".to_owned(),
        usuario: String::new(),
        eh_ponte: false,
    };
    // Pela instância do núcleo (a que tem o sino de verdade), não por `regras_vivas()`.
    let regras = &ctx.nucleo.regras;
    let pes = match regras.tocar_pessoa(&quem, t).await {
        Ok(p) => p,
        Err(e) => {
            crate::util::registrar(&format!(
                "c6_despacho_duvidas: pessoa ilegível (dúvida {}: {})",
                d.id, e.mensagem
            ));
            return Aplicado::Erro;
        }
    };
    let recibo = EntradaReciboDuvida {
        duvida: d.id,
        em: d.respondida_em,
        ok: veredito.feito(),
        texto: veredito.texto().to_owned(),
    };
    let aplicado = match regras.aplicar_recibo_duvida(&pes, &recibo, t).await {
        Ok(true) if veredito.feito() => Aplicado::Entregue,
        Ok(true) => Aplicado::Reaberta,
        // A dúvida mudou no caminho (outro recibo entrou antes): nada a fazer.
        Ok(false) => Aplicado::SemEfeito,
        Err(e) => {
            crate::util::registrar(&format!(
                "c6_despacho_duvidas: recibo não aplicado (dúvida {}: {})",
                d.id, e.mensagem
            ));
            Aplicado::Erro
        }
    };
    // Só limpa se a dúvida já não é esta resposta em `respondida` (a própria instrução confere):
    // com o recibo por aplicar, a marca fica.
    limpar_marca(ctx.nucleo.pool_nucleo(), dono, d, marca).await;
    let tipo = match aplicado {
        Aplicado::Entregue => "entregue",
        Aplicado::Reaberta => "reaberta",
        Aplicado::SemEfeito | Aplicado::Erro => return aplicado,
    };
    if let Some(srv) = &ctx.srv {
        srv.avisar(
            "por_ti.duvida",
            json!({ "tipo": tipo, "id": d.id.to_string() }),
            Publico::Pessoa(dono.pessoa.clone()),
        );
    }
    aplicado
}

/// Reabre pela central uma dúvida `respondida` de rotina (`POST .../duvidas/{id}/reabrir`),
/// fechando a corrida com o despacho: a reabertura **reserva a resposta pela mesma
/// reivindicação** antes de chamar o domínio. Com execução registrada, ou com a resposta nas
/// mãos do executor deste motor, a reabertura é recusada (`409`): senão a pessoa responderia de
/// novo enquanto o primeiro envio ainda sai. Reivindicação que não é deste motor (o antigo, numa
/// rotina sem executor elegível aqui) não muda nada: o domínio decide como sempre decidiu.
///
/// Roda em tarefa própria: se o pedido HTTP cair no meio, a reserva não fica para trás.
pub(crate) async fn reabrir_duvida_guardada(
    srv: &Arc<Srv>,
    nucleo: &Arc<NucleoDominio>,
    pessoa: PessoaAgenda,
    conta: String,
    duvida: i64,
) -> Result<(), Recusa> {
    let srv = Arc::clone(srv);
    let nucleo = Arc::clone(nucleo);
    tokio::spawn(async move { reabrir_reservando(&srv, &nucleo, &pessoa, conta, duvida).await })
        .await
        .unwrap_or_else(|_| {
            Err(Recusa::erro_interno(
                "A reabertura da dúvida foi interrompida.",
            ))
        })
}

/// Resposta de rotina esperando o executor: `(origem, respondida_em)`; `None` se a dúvida não
/// está nesse estado (aí a recusa certa é a do domínio).
async fn resposta_esperando_rotina(
    pool: &SqlitePool,
    email: &str,
    duvida: i64,
) -> Result<Option<(String, i64)>, Recusa> {
    sqlx::query_as(
        "SELECT origem, respondida_em FROM duvidas \
          WHERE id = ?1 AND email = ?2 AND modo = 'executar' AND estado = 'respondida' \
            AND respondida_em IS NOT NULL",
    )
    .bind(duvida)
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler a dúvida: {e}")))
}

/// Existe item `script` deste motor (`dono_motor = 'novo'`, em qualquer estado) para a rotina?
async fn item_novo_da_origem(
    pool: &SqlitePool,
    pessoa: &str,
    origem: &str,
) -> Result<bool, Recusa> {
    let Some(evento) = evento_da_origem(origem) else {
        return Ok(false);
    };
    let existe: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agenda_itens \
                         WHERE pessoa = ?1 AND tipo = 'script' AND cron_expr = ?2 \
                           AND dono_motor = 'novo')",
    )
    .bind(pessoa)
    .bind(format!("evento:{evento}"))
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o executor da rotina: {e}")))?;
    Ok(existe != 0)
}

/// Marca de reivindicação atual da dúvida (`duvidas.mandando_em`), se houver.
async fn marca_atual(pool: &SqlitePool, email: &str, duvida: i64) -> Result<Option<i64>, Recusa> {
    sqlx::query_scalar::<_, Option<i64>>(
        "SELECT mandando_em FROM duvidas WHERE id = ?1 AND email = ?2",
    )
    .bind(duvida)
    .bind(email)
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler a dúvida: {e}")))
}

async fn reabrir_reservando(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &PessoaAgenda,
    conta: String,
    duvida: i64,
) -> Result<(), Recusa> {
    let regras = nucleo.regras_vivas().await?;
    let t = agora_ms();
    if !pessoa.tela_com_login() {
        // Quem não pode reabrir recebe a recusa do domínio, sem reserva nenhuma.
        return regras.reabrir_duvida(pessoa, duvida, t).await;
    }
    let pool = nucleo.pool_nucleo();
    let dono = Dono {
        pessoa: conta,
        email: pessoa.email.trim().to_ascii_lowercase(),
    };
    let Some((origem, respondida_em)) =
        resposta_esperando_rotina(pool, &dono.email, duvida).await?
    else {
        return regras.reabrir_duvida(pessoa, duvida, t).await;
    };
    // Cedo demais: o domínio recusa pelo mesmo relógio (`t`), sem reserva nenhuma.
    if t.saturating_sub(respondida_em) < EXECUTOR_LENTO_MS {
        return regras.reabrir_duvida(pessoa, duvida, t).await;
    }
    let Some(chave) = chave_disparo_da_resposta(duvida, respondida_em) else {
        return Err(Recusa::erro_interno("Chave de disparo da dúvida inválida."));
    };

    let marca = nova_marca(respondida_em);
    let reservada = reivindicar(
        pool,
        &dono,
        duvida,
        respondida_em,
        chave.as_str(),
        marca,
        false,
    )
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao reservar a reabertura: {e}")))?;
    if reservada {
        // Com a reserva ninguém despacha esta resposta: o domínio reabre e a reserva sai.
        let res = regras.reabrir_duvida(pessoa, duvida, t).await;
        soltar_reivindicacao(pool, &dono, duvida, marca).await;
        if res.is_err() {
            // Não reabriu: a resposta segue pendente e o despacho pode tê-la visto reservada.
            srv.despacho_duvidas.acordar();
        }
        return res;
    }

    // Não reservou: a resposta mudou, já tem execução registrada ou alguém a reivindicou.
    let ainda = resposta_esperando_rotina(pool, &dono.email, duvida).await?;
    if ainda.map(|(_, em_agora)| em_agora) != Some(respondida_em) {
        return regras.reabrir_duvida(pessoa, duvida, t).await;
    }
    let registrada = execucao_registrada(pool, &dono.pessoa, chave.as_str())
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o histórico da rotina: {e}")))?;
    if registrada.is_some() {
        return Err(Recusa::conflito(JA_PEGOU));
    }
    if srv.cfg.cadernos.c6_agenda.agendador_ligado {
        let executores = executores_da_origem(nucleo, &dono.pessoa, &origem)
            .await
            .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o executor da rotina: {e}")))?;
        if !executores.elegiveis.is_empty() {
            // Reivindicada e a rotina é deste motor: o despacho resolve (envia, ou reabre sozinho
            // passada a carência).
            return Err(Recusa::conflito(JA_PEGOU));
        }
        // Item deste motor fora de elegível só por um instante (desligado e religado) não abre
        // brecha: reivindicação recente de rotina com item `dono_motor = 'novo'`, em qualquer
        // estado, também é do despacho. Passada a carência, a pessoa pode reabrir (senão um item
        // desligado de vez prenderia a resposta).
        let marca_recente = item_novo_da_origem(pool, &dono.pessoa, &origem).await?
            && marca_atual(pool, &dono.email, duvida)
                .await?
                .is_some_and(|m| {
                    agora_ms().saturating_sub(m)
                        < OpcoesDespachoDuvidas::default().carencia_sem_execucao_ms
                });
        if marca_recente {
            return Err(Recusa::conflito(JA_PEGOU));
        }
    }
    // Segunda olhada no histórico, já com os executores lidos: um despacho que levou a cerca A6
    // entre a primeira olhada e a leitura dos executores deixou a linha gravada. Depois daqui,
    // só um item que deixou de ser elegível e voltou a ser no mesmo instante escaparia; e mesmo
    // assim a barreira 3 do despacho vê a dúvida reaberta e fecha o disparo sem lançar.
    let registrada = execucao_registrada(pool, &dono.pessoa, chave.as_str())
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o histórico da rotina: {e}")))?;
    if registrada.is_some() {
        return Err(Recusa::conflito(JA_PEGOU));
    }
    // Reivindicada por quem não é deste motor: reabrir segue como sempre foi.
    regras.reabrir_duvida(pessoa, duvida, t).await
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn evento_da_origem_so_aceita_nome_de_evento_valido() {
        assert_eq!(
            evento_da_origem("suporte-nota-plantao").as_deref(),
            Some("duvida.respondida.suporte-nota-plantao")
        );
        assert_eq!(
            evento_da_origem("email-processar").as_deref(),
            Some("duvida.respondida.email-processar")
        );
        for ruim in [
            "",
            "Com Espaco",
            "MAIUSCULA",
            "a*",
            "a..b",
            "x/y",
            "-comeca",
        ] {
            assert_eq!(evento_da_origem(ruim), None, "origem {ruim:?}");
        }
        assert_eq!(evento_da_origem(&"a".repeat(80)), None);
    }

    #[test]
    fn chave_de_disparo_e_do_par_duvida_e_respondida_em() {
        let a = chave_disparo_da_resposta(41, 1_765_000_000_123).map(ChaveDisparo::into_string);
        assert_eq!(a.as_deref(), Some("evento:duvida:41:1765000000123"));
        let b = chave_disparo_da_resposta(41, 1_765_000_000_124).map(ChaveDisparo::into_string);
        assert_ne!(a, b, "nova resposta da mesma dúvida é outra chave");
    }

    #[test]
    fn veredito_so_e_feito_com_saida_zero() {
        assert_eq!(
            veredito_da_execucao(
                "ok",
                Some(0),
                "ruído\nEnviado e confirmado no fio.\n\n",
                None
            ),
            Veredito::Feito("Enviado e confirmado no fio.".to_owned())
        );
        assert_eq!(
            veredito_da_execucao("ok", Some(0), "", Some(true)),
            Veredito::Feito("Feito pela rotina.".to_owned())
        );
        assert!(matches!(
            veredito_da_execucao("falhou", Some(75), "O rascunho mudou; não mandei nada.", None),
            Veredito::NaoAgiu(t) if t == "O rascunho mudou; não mandei nada."
        ));
        assert!(matches!(
            veredito_da_execucao("sem_aprovacao", Some(126), "", None),
            Veredito::NaoAgiu(_)
        ));
        assert!(matches!(
            veredito_da_execucao("falhou", None, "cwd fora da área", Some(false)),
            Veredito::NaoAgiu(_)
        ));
    }

    #[test]
    fn veredito_incerto_nunca_afirma_que_nada_saiu() {
        for (estado, codigo, lancado) in [
            ("falhou", Some(1), Some(true)),
            ("falhou", Some(1), None),
            ("falhou", None, None),
            ("timeout", Some(124), Some(true)),
            ("cancelada", None, Some(true)),
            ("interrompida", None, None),
            ("rodando", None, None),
            ("vazia", Some(0), None),
            ("pulada_atraso", None, None),
        ] {
            let v = veredito_da_execucao(estado, codigo, "", lancado);
            let Veredito::Incerto(texto) = v else {
                unreachable!("{estado} deveria ser incerto");
            };
            assert!(texto.contains("confira no destino"), "{texto}");
        }
    }

    fn duvida(resposta: &str, via: &str, opcoes: &str, livre: &str) -> DuvidaRespondida {
        DuvidaRespondida {
            id: 7,
            chave: "fio-1".to_owned(),
            opcoes: opcoes.to_owned(),
            resposta: resposta.to_owned(),
            respondida_em: 1_000,
            mandando_em: 0,
            resposta_via: via.to_owned(),
            livre: livre.to_owned(),
            dados: r#"{"igsid":"x","mid":"m1"}"#.to_owned(),
        }
    }

    #[test]
    fn reivindicada_segue_a_regua_do_motor_antigo() {
        let mut d = duvida("Enviar", "tela", r#"["Enviar"]"#, "");
        assert!(!d.reivindicada());
        d.mandando_em = 999;
        assert!(
            !d.reivindicada(),
            "reivindicação de resposta anterior não vale"
        );
        d.mandando_em = 1_000;
        assert!(d.reivindicada());
        d.mandando_em = 1_001;
        assert!(d.reivindicada());
    }

    #[test]
    fn marca_nunca_se_repete_e_cobre_a_resposta() {
        let agora = agora_ms();
        let a = nova_marca(0);
        let b = nova_marca(0);
        let c = nova_marca(0);
        assert!(a >= agora, "a marca parte do relógio");
        assert!(
            b > a && c > b,
            "marcas seguidas são diferentes: {a} {b} {c}"
        );
        // Resposta com instante à frente do relógio: a marca cobre a resposta (régua do motor
        // antigo: reivindicada quando `mandando_em >= respondida_em`).
        let futuro = agora + 3_600_000;
        assert_eq!(nova_marca(futuro), futuro);
        // E o instante futuro de uma resposta não empurra as marcas das outras.
        assert!(nova_marca(0) < futuro);
    }

    #[test]
    fn ambiente_leva_a_carga_no_prefixo_reservado() {
        let d = duvida("Enviar", " Tela ", r#"["Descartar","Enviar"]"#, "");
        let env = env_da_resposta("suporte-nota-plantao", &d);
        assert!(env.iter().all(|(k, _)| k.starts_with("NUCLEO_DUVIDA_")));
        let carga: Value = env
            .iter()
            .find(|(k, _)| k == "NUCLEO_DUVIDA_JSON")
            .and_then(|(_, v)| serde_json::from_str(v).ok())
            .unwrap_or(Value::Null);
        assert_eq!(carga["tipo"], "resposta-rotina");
        assert_eq!(carga["duvida"], 7);
        assert_eq!(carga["em"], 1_000);
        assert_eq!(carga["opcao"], 1);
        assert_eq!(carga["dados"]["mid"], "m1");
        assert_eq!(carga["via"], "tela", "a via vai normalizada");

        let mut livre = duvida("texto meu", "tela", r#"["Enviar"]"#, "Responder");
        livre.dados = "[1,2]".to_owned();
        let env = env_da_resposta("suporte-nota-plantao", &livre);
        let carga: Value = env
            .iter()
            .find(|(k, _)| k == "NUCLEO_DUVIDA_JSON")
            .and_then(|(_, v)| serde_json::from_str(v).ok())
            .unwrap_or(Value::Null);
        assert_eq!(carga["opcao"], -1);
        assert_eq!(
            carga["dados"],
            json!({}),
            "dados que não é objeto vai vazio"
        );
    }

    #[test]
    fn resumo_conta_o_recibo_de_cada_execucao() {
        let mut r = ResumoPassadaDuvidas::default();
        assert!(!r.teve_movimento());
        r.contar(Aplicado::SemEfeito);
        assert_eq!(r, ResumoPassadaDuvidas::default());
        r.contar(Aplicado::Entregue);
        r.contar(Aplicado::Reaberta);
        r.contar(Aplicado::Erro);
        assert_eq!((r.entregues, r.reabertas, r.erros), (1, 1, 1));
        assert!(r.teve_movimento());
    }
}
