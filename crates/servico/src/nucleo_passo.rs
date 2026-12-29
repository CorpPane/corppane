//! Loop periódico cooperativo (`passo()`) dos serviços de domínio N2.
//!
//! Executa em tarefa Tokio própria com encerramento gracioso via `watch::Receiver<bool>`,
//! sem nunca bloquear threads HTTP e sem vazar tarefas no desligamento.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue};
use nucleo_agenda::agendados::{
    OpcoesMandarAgendado, PessoaAgenda, ResultadoDisparoAgendado, TipoRecusaAgendado,
};
use nucleo_mcp::jev_orq::{
    ConversaJev, EntradaRotearJev, FuncionarioJev, StartupJev, rotear_com_jev,
};
use nucleo_mcp::prompt::{
    AnexoPrompt, CandidataPrompt, EntradaMontarPedido, FuncionarioPrompt,
    SISTEMA as SISTEMA_ROTEADOR, corta_espacos, esquema_decisao, ler_decisao, montar_pedido,
};
use nucleo_regras::fluxo::RECENTE_MS;
use nucleo_regras::regras::{
    DecisaoRoteadorPayload, EntradaDecisao, LinhaPessoa, OpcoesExecucaoItem, ResultadoEntregaItem,
    normalizar_classe_modo_item,
};
use nucleo_subir::release::{
    DadosLoteNasceu, EntradaAprovarLote, OrdemSubidaLote, validar_agente_sessao,
};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::autenticacao::Ator;
use crate::banco::SESSOES;
use crate::config::{Papel, TipoAtor};
use crate::nucleo::estado::{
    MAX_ENTREGAS_PARALELAS_CAIXA, MAX_TENTATIVAS_ENTREGA_CAIXA, NucleoDominio, agora_ms,
};
use crate::{Srv, api, util};

#[path = "eventos_do_registro.rs"]
pub mod eventos_do_registro;

const MAX_AGENDADOS_POR_PASSO: i64 = 50;
const MAX_PESSOAS_ROTEAR_POR_PASSO: i64 = 50;
const MAX_PENDENTES_POR_PESSOA_PASSO: usize = 4;
const MAX_ENTREGAS_POR_PESSOA_PASSO: usize = 4;
/// Teto de drenos consecutivos sem dormir quando a Caixa tem fila acumulada.
const MAX_DRENOS_SEGUIDOS_CAIXA: usize = 16;
/// : respostas de dúvida levadas por pessoa em um passo.
const MAX_DUVIDAS_POR_PESSOA_PASSO: usize = 8;
const RECUPERAR_ENTREGANDO_MS: i64 = 5 * 60 * 1000;
const RECENTE_CAIXA_MS: i64 = 15 * 60 * 1000;
const PRAZO_ROTEADOR_LLM: Duration = Duration::from_secs(30);
const PRAZO_ENTREGA_CAIXA: Duration = Duration::from_secs(15);
const PRAZO_ENTREGA_CAIXA_NOVA: Duration = Duration::from_secs(60);
const MAX_SAIDA_ROTEADOR_CLI_BYTES: u64 = 256 * 1024;
const TETO_RESPOSTA_CAIXA: usize = 4 * 1024 * 1024;
/// G8: intervalo entre tentativas de um agendado de conversa que não foi entregue (conversa
/// em turno, sessão desconhecida aqui, nó fora ou envio recusado). Com a entrega ligada
/// (parte 2), o caso comum é a conversa em turno: 2 min põe o lembrete logo depois que o
/// turno acaba, sem martelar (no máximo 30 tentativas por hora por agendado).
const INTERVALO_CONVERSA_RETIDA_MS: i64 = 2 * 60 * 1000;
/// G8: teto de entregas de conversa por passo. Cada entrega espera o nó até o prazo da
/// entrega (no servidor, menor que o prazo do comando: `api::EnviadorAgendadoSrv`); com um
/// nó lento, o resto do lote fica intocado para o próximo passo.
const MAX_ENTREGAS_CONVERSA_POR_PASSO: usize = 10;
/// G8: orçamento de tempo das entregas de um passo. Passado, os de conversa que faltam ficam
/// intocados para o passo seguinte, e rotinas, risco e conectores do mesmo passo não esperam
/// mais que isso (mais uma entrega em curso) por causa de um nó lento.
const ORCAMENTO_ENTREGAS: Duration = Duration::from_secs(20);
/// G8: agendado de conversa em `mandando` há mais que isto ficou órfão (o processo caiu entre
/// o CAS e a volta, ou o fechamento falhou depois da entrega aceita). Folgado: bem maior que
/// o prazo de uma entrega e que o do comando (`prazo_comando_s`, 30 s por padrão), e o passo
/// é uma tarefa só, então nenhuma entrega dele está em curso quando a recuperação roda.
const RECUPERAR_MANDANDO_MS: i64 = 10 * 60 * 1000;
/// G8: recusa que a pessoa pode desfazer (conta bloqueada, `409`) é retentada como passageira
/// até o agendado estar vencido há tanto tempo; depois, encerra como permanente.
const TETO_BLOQUEADA_MS: i64 = 24 * 60 * 60 * 1000;
/// Fatia R: prazo do dreno de retornos guardados dentro de um passo.
const PRAZO_RETORNOS: Duration = Duration::from_secs(30);
/// R-WIRE: prazo do dreno da fila de trocas dentro de um passo.
const PRAZO_FILA_TROCAS: Duration = Duration::from_secs(30);

/// G8 parte 2: o que aconteceu com a entrega de um agendado de conversa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntregaConversa {
    /// O nó aceitou o `sessao.enviar` (ou confirmou um já aceito pela mesma chave): o
    /// agendado fecha (`mandado`, ou o próximo `quando` se repete).
    Aceita,
    /// O nó aceitou e só guardou: a fila da sessão está parada de propósito (P-2 do motor) e
    /// nada roda até a pessoa soltar. A ocorrência fecha como na aceita, para não entrar de
    /// novo, mas a conversa não vira `trabalhando` e o relatório conta à parte.
    Guardada(String),
    /// Passageira (conversa em turno, sessão desconhecida aqui, nó fora, nó ainda
    /// processando, limite, 5xx, prazo da entrega): volta para `agendado` e é tentada de novo
    /// a cada `INTERVALO_CONVERSA_RETIDA_MS`, sem fim; entra só na contagem do relatório.
    Retida(String),
    /// Recusa que a pessoa pode desfazer (conta bloqueada, provedor desligado no nó: `409`):
    /// passageira enquanto o agendado está vencido há menos de `TETO_BLOQUEADA_MS`; depois,
    /// permanente.
    Bloqueada(String),
    /// Permanente (dono ou área, provedor sem rotinas, sessão fechada ou em erro, pedido
    /// inválido): o agendado encerra (ou, se repete, pula a ocorrência), como a Caixa faz com
    /// a recusa 4xx permanente, com o motivo na trilha e uma linha em `erros`.
    Recusada(String),
}

/// G8 parte 2: o agendado de conversa que o passo pede para entregar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedidoEntregaConversa {
    pub agendado_id: i64,
    /// O `quando` desta ocorrência: com o id, faz a chave de idempotência da entrega.
    pub quando: i64,
    /// Dono do agendado (e-mail do domínio N2).
    pub email: String,
    /// `conversas.sessao`: a sessão da casca.
    pub sessao: String,
    pub texto: String,
    pub como_pessoa: bool,
    pub de_agente: bool,
    /// Avulso ou evento único: o agendado dispara só esta vez. Série (`repetir > 0`) e rotina
    /// contínua (`evento_sempre`) vêm com `false` (`agendados::volta_a_disparar`). Com
    /// `de_agente`, é o lembrete que a conversa deixou para si mesma; sem isto, é rotina.
    pub ocorrencia_unica: bool,
}

pub type FutEntrega<'a> = Pin<Box<dyn Future<Output = EntregaConversa> + Send + 'a>>;

/// G8 parte 2: quem entrega o texto do agendado na conversa. No servidor é o `Srv`, pela
/// mesma `sessao.enviar` da rota HTTP (`api::EnviadorAgendadoSrv`); nos testes, um falso.
pub trait EnviadorConversa: Send + Sync {
    fn entregar<'a>(&'a self, pedido: &'a PedidoEntregaConversa) -> FutEntrega<'a>;
}

/// Pedido para o roteador LLM reserva (usado quando o JEV não decide e `eu.modelo != "jev"`).
#[derive(Debug, Clone)]
pub struct PedidoRoteadorLlm {
    pub sistema: String,
    pub prompt: String,
    pub esquema: Value,
    pub modelo: String,
    pub esforco: String,
    pub email: String,
    pub area_trabalho: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroRoteadorLlm {
    /// Limite, login, saldo ou indisponibilidade passageira deste degrau: a escada segue para o
    /// próximo modelo e, se nenhum decidir, o item fica `pendente` para nova tentativa.
    Adiado(String),
    /// Este degrau falhou de vez (modelo inválido, erro inesperado): a escada segue para o
    /// próximo modelo e, se nenhum decidir nem estiver só adiado, o item vai para `erro`.
    Permanente(String),
}

pub type FutRoteadorLlm<'a> =
    Pin<Box<dyn Future<Output = Result<String, ErroRoteadorLlm>> + Send + 'a>>;

/// Porta do roteador LLM para o fallback de `crates/mcp/src/prompt.rs`.
pub trait PortaRoteadorLlm: Send + Sync {
    fn decidir<'a>(&'a self, pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a>;
}

/// Ordem completa de entrega de um item `decidido` da Caixa (regras + opções persistidas em v95).
#[derive(Debug, Clone)]
pub enum PedidoEntregaItemCaixa {
    Abrir {
        item_id: i64,
        email: String,
        area_trabalho: String,
        origem_item: String,
        agente: String,
        sessao: String,
        titulo: String,
        texto: String,
        cwd: String,
        conversa: i64,
        como_pessoa: bool,
        opcoes: OpcoesExecucaoItem,
    },
    Nova {
        item_id: i64,
        email: String,
        area_trabalho: String,
        origem_item: String,
        texto: String,
        titulo: String,
        agente: String,
        modelo: String,
        esforco: String,
        conta: String,
        cwd: String,
        permissao: Vec<String>,
        conversa: i64,
        funcionario_id: Option<i64>,
        area: String,
        como_pessoa: bool,
        forcado: bool,
        opcoes: OpcoesExecucaoItem,
    },
}

/// : a resposta que a pessoa deu na tela a uma dúvida de conversa, pronta para ir à sessão
/// que perguntou (`ServicoRegras::entregar_duvida` já reservou a entrega e montou o texto).
#[derive(Debug, Clone)]
pub struct PedidoEntregaDuvidaCaixa {
    pub duvida_id: i64,
    pub email: String,
    pub sessao: String,
    pub texto: String,
    pub como_pessoa: bool,
}

/// Resultado do despacho de um item da Caixa para o motor de sessões ou PC pareado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoDespachoCaixa {
    Entregue {
        sessao: String,
        agente: Option<String>,
        cwd: Option<String>,
        aviso: Option<String>,
    },
    /// Sessão foi aberta no nó (200 com `sessao` válida), mas o `primeiro_pedido` veio nulo ou em
    /// erro: o laço vincula `conversas.sessao` (evitando sessão órfã) e devolve o item para reenvio.
    SessaoAbertaSemPedido {
        sessao: String,
        agente: Option<String>,
        cwd: Option<String>,
        erro: String,
        passageiro: bool,
    },
    /// A sessão vinculada à conversa não existe mais neste servidor: dispara `destino_sumiu`.
    SessaoSumida(String),
    Passageiro(String),
    Permanente(String),
}

/// Classe de uma falha do CLI do roteador, portada de `classificarErroRoteador` (`roteador.mjs`),
/// mais a sobrecarga passageira da API. Quem decide o que fazer com cada uma é a escada de
/// modelos em `drenar_caixa_pendentes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClasseErroRoteador {
    /// Login vencido, verificação pendente ou assinatura bloqueada: a conta inteira está fora.
    Auth,
    /// Limite só daquele modelo ("Switch to another model").
    LimiteModelo,
    /// Chave ou conta sem saldo.
    Credito,
    /// Limite da conta (semana, 5 h, cota, taxa).
    Conta,
    /// O modelo recusa `--effort`: repete a chamada sem o esforço.
    Esforco,
    /// Modelo inválido ou sem acesso nesta conta.
    ModeloInvalido,
    /// O executável não rodou.
    Indisponivel,
    /// API sobrecarregada ou fora por instantes.
    Sobrecarga,
    /// Erro inesperado (JSON torto, teto de turnos, saída vazia).
    Outro,
}

impl ClasseErroRoteador {
    /// Verdadeiro quando esperar resolve (limite, login, saldo, sobrecarga): o pedido fica
    /// `pendente` se nenhum degrau da escada decidir.
    pub fn adiavel(self) -> bool {
        matches!(
            self,
            Self::Auth
                | Self::LimiteModelo
                | Self::Credito
                | Self::Conta
                | Self::Indisponivel
                | Self::Sobrecarga
        )
    }
}

fn acha_bytes(palheiro: &[u8], de: usize, agulha: &[u8]) -> Option<usize> {
    if agulha.is_empty() {
        return None;
    }
    palheiro
        .get(de..)?
        .windows(agulha.len())
        .position(|w| w == agulha)
        .map(|i| i + de)
}

/// `\bN\b`: o número aparece sem letra, dígito ou `_` colado (não casa `duration_ms: 4290`).
fn tem_numero_isolado(t: &[u8], numero: &str) -> bool {
    let n = numero.as_bytes();
    let palavra = |b: Option<&u8>| b.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let mut de = 0usize;
    while let Some(i) = acha_bytes(t, de, n) {
        let fim = i + n.len();
        let antes = i.checked_sub(1).and_then(|a| t.get(a));
        if !palavra(antes) && !palavra(t.get(fim)) {
            return true;
        }
        de = fim;
    }
    false
}

/// `a.*b` na mesma linha, com `b` começando até `alcance` bytes depois do fim de `a`.
fn tem_em_ordem(t: &[u8], a: &str, b: &[&str], alcance: usize) -> bool {
    let mut de = 0usize;
    while let Some(i) = acha_bytes(t, de, a.as_bytes()) {
        let ini = i + a.len();
        let fim_linha = t
            .get(ini..)
            .and_then(|r| r.iter().position(|c| *c == b'\n'))
            .map_or(t.len(), |p| ini + p);
        let fim = fim_linha.min(ini.saturating_add(alcance));
        if let Some(janela) = t.get(ini..fim)
            && b.iter()
                .any(|x| acha_bytes(janela, 0, x.as_bytes()).is_some())
        {
            return true;
        }
        de = ini;
    }
    false
}

/// Classifica o texto de uma falha do CLI (a mensagem, nunca o envelope JSON inteiro, que traz
/// `session_id` e durações e casaria número por acaso).
pub fn classificar_erro_roteador(texto: &str) -> ClasseErroRoteador {
    let baixo = texto.to_lowercase();
    let t = baixo.as_bytes();
    let tem = |p: &str| acha_bytes(t, 0, p.as_bytes()).is_some();
    let algum = |ps: &[&str]| ps.iter().any(|p| acha_bytes(t, 0, p.as_bytes()).is_some());

    if algum(&[
        "can't use your claude subscription",
        "claude.ai/settings/billing",
        "oauth_not_allowed_for_organization",
        "oauth_org_not_allowed",
        "account_on_hold",
    ]) || tem_em_ordem(t, "claude subscription", &["payment is past due"], 80)
    {
        return ClasseErroRoteador::Auth;
    }
    if algum(&[
        "requires usage credits",
        "fable limit",
        "switch to another model",
    ]) {
        return ClasseErroRoteador::LimiteModelo;
    }
    if algum(&[
        "credit balance is too low",
        "insufficient balance",
        "insufficient_balance",
        "insufficient-balance",
        "insufficientbalance",
        "balance exhausted",
        "payment required",
    ]) || tem_numero_isolado(t, "402")
    {
        return ClasseErroRoteador::Credito;
    }
    if algum(&[
        "usage limit reached",
        "limit reached",
        "out of usage",
        "usage_limit",
        "rate limit",
        "rate_limit",
        "rate-limit",
        "ratelimit",
        "quota reached",
        "quota exceeded",
        "resource_exhausted",
        "resource exhausted",
    ]) || tem_em_ordem(t, "hit your ", &["limit"], 80)
        || tem_em_ordem(t, "reached your ", &["limit"], 80)
        || tem_numero_isolado(t, "429")
    {
        return ClasseErroRoteador::Conta;
    }
    if tem("--effort is not supported") {
        return ClasseErroRoteador::Esforco;
    }
    if algum(&["invalid model selection", "unknown model"])
        || tem_em_ordem(
            t,
            "model",
            &["not supported", "not found", "not available"],
            100,
        )
    {
        return ClasseErroRoteador::ModeloInvalido;
    }
    if algum(&[
        "verification required",
        "failed to authenticate",
        "authentication_error",
        "authentication required",
        "not logged in",
        "oauth token has expired",
        "token could not be refreshed",
        "not signed in",
        "missing_credential",
        "invalid api key",
        "invalid_api_key",
        "invalid-api-key",
        "invalidapikey",
    ]) || tem_numero_isolado(t, "401")
        || tem_numero_isolado(t, "403")
    {
        return ClasseErroRoteador::Auth;
    }
    if algum(&["enoent", "não consegui rodar"]) {
        return ClasseErroRoteador::Indisponivel;
    }
    if algum(&["overloaded", "temporarily unavailable"])
        || tem_numero_isolado(t, "529")
        || tem_numero_isolado(t, "503")
        || tem_numero_isolado(t, "502")
    {
        return ClasseErroRoteador::Sobrecarga;
    }
    ClasseErroRoteador::Outro
}

/// As variáveis da sessão de um agente não passam para o CLI sem tela (`DA_SESSAO` no oráculo):
/// importam quando o serviço nasce de dentro de uma conversa.
pub fn variavel_da_sessao_de_agente(nome: &str) -> bool {
    matches!(
        nome,
        "CLAUDECODE"
            | "CLAUDE_PID"
            | "CLAUDE_EFFORT"
            | "CLAUDE_AGENT_SDK_VERSION"
            | "AGY_GEMINI_DIR"
    ) || nome.strip_prefix("CLAUDE_CODE_").is_some_and(|resto| {
        matches!(
            resto,
            "ENTRYPOINT"
                | "SESSION_ID"
                | "CHILD_SESSION"
                | "MESSAGING_SOCKET"
                | "MESSAGING_TOKEN"
                | "EMIT_SESSION_STATE_EVENTS"
                | "SESSION_ATTENDED"
                | "EXECPATH"
                | "EXECUTABLE"
                | "ARTIFACT"
                | "ARTIFACT_AUTO_OPEN"
        )
    }) || nome.starts_with("ANTIGRAVITY_")
        || nome.starts_with("GEMINI_CLI_")
}

/// Linha de comando do `claude` roteador, a mesma do oráculo (`chamarClaude`): sem ferramenta,
/// sem MCP, sem `CLAUDE.md` nem skills do host (`--safe-mode`); só o modelo, a conta e o esquema
/// da resposta. Não leva `--max-turns`: a saída estruturada gasta mais de um turno, e com teto
/// de 1 o CLI sai com `error_max_turns` e sem decisão (R2).
pub fn linha_de_comando_claude(
    esquema: &str,
    sistema: &str,
    modelo: &str,
    esforco: Option<&str>,
) -> Vec<String> {
    let mut a: Vec<String> = vec!["-p".to_owned()];
    if !modelo.trim().is_empty() {
        a.push("--model".to_owned());
        a.push(modelo.trim().to_owned());
    }
    if let Some(e) = esforco.map(str::trim).filter(|e| !e.is_empty()) {
        a.push("--effort".to_owned());
        a.push(e.to_owned());
    }
    a.extend(
        [
            "--output-format",
            "json",
            "--json-schema",
            esquema,
            "--no-session-persistence",
            "--safe-mode",
            "--strict-mcp-config",
            "--tools",
            "",
            "--system-prompt",
            sistema,
        ]
        .map(str::to_owned),
    );
    a
}

/// Linha de comando do `codex` roteador, a mesma do oráculo (`chamarCodex`): efêmero, sem a
/// configuração nem as regras do usuário, só leitura, esquema por arquivo e a última mensagem
/// gravada em `arq_saida`. O pedido vai pela entrada padrão (`-`).
pub fn linha_de_comando_codex(arq_esquema: &Path, arq_saida: &Path, modelo: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "exec",
        "--ephemeral",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--ignore-rules",
        "-s",
        "read-only",
        "--output-schema",
    ]
    .map(str::to_owned)
    .to_vec();
    a.push(arq_esquema.to_string_lossy().into_owned());
    a.push("-o".to_owned());
    a.push(arq_saida.to_string_lossy().into_owned());
    if !modelo.trim().is_empty() {
        a.push("-m".to_owned());
        a.push(modelo.trim().to_owned());
    }
    a.push("-".to_owned());
    a
}

/// Implementação de produção de [`PortaRoteadorLlm`] via CLI local (`claude -p` / `codex exec`).
///
/// O texto do pedido pode vir de fora (app, rotina, e-mail): o CLI roda numa pasta vazia, sem as
/// variáveis da sessão de um agente e sem nada do host (MCP, `CLAUDE.md`, skills, regras).
pub struct RoteadorLlmCli {
    claude_bin: Option<PathBuf>,
    codex_bin: Option<PathBuf>,
    pasta: PathBuf,
    sequencia: AtomicU64,
}

struct SaidaCli {
    codigo: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Apaga os arquivos de apoio da chamada, inclusive quando o prazo derruba a chamada no meio.
struct ApagaAoSair(Vec<PathBuf>);

impl Drop for ApagaAoSair {
    fn drop(&mut self) {
        for arq in &self.0 {
            let _ = std::fs::remove_file(arq);
        }
    }
}

type FalhaCli = (ClasseErroRoteador, String);

fn criar_pasta_privada(pasta: &Path) -> std::io::Result<()> {
    let mut construtor = std::fs::DirBuilder::new();
    construtor.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        construtor.mode(0o700);
    }
    construtor.create(pasta)
}

fn falha_cli(texto: String) -> FalhaCli {
    (classificar_erro_roteador(&texto), texto)
}

/// Erro declarado no envelope JSON do CLI (`is_error`), lido como `prompt::ler_decisao` lê.
fn erro_do_envelope(saida: &str) -> Option<String> {
    let j: Value = serde_json::from_str(saida).ok()?;
    if !j.get("is_error").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    let msg = j
        .get("result")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| j.get("subtype").and_then(Value::as_str))
        .unwrap_or("o Claude devolveu erro");
    Some(corta_espacos(msg, 300))
}

impl RoteadorLlmCli {
    /// A pasta de trabalho fica na pasta temporária, por processo; o servidor usa
    /// [`RoteadorLlmCli::com_pasta`] para pôr na pasta de dados dele.
    pub fn novo(claude_bin: Option<PathBuf>, codex_bin: Option<PathBuf>) -> Self {
        Self {
            claude_bin,
            codex_bin,
            pasta: std::env::temp_dir()
                .join(format!("corppane-roteador-llm-{}", std::process::id())),
            sequencia: AtomicU64::new(0),
        }
    }

    /// Troca a pasta de trabalho: o CLI roda em `<pasta>/vazia` e os arquivos de apoio do Codex
    /// ficam em `<pasta>/apoio`.
    #[must_use]
    pub fn com_pasta(mut self, pasta: PathBuf) -> Self {
        self.pasta = pasta;
        self
    }

    fn pasta_vazia(&self) -> Result<PathBuf, FalhaCli> {
        let vazia = self.pasta.join("vazia");
        criar_pasta_privada(&vazia).map_err(|e| {
            (
                ClasseErroRoteador::Indisponivel,
                format!("Falha ao preparar a pasta do roteador CLI: {e}"),
            )
        })?;
        Ok(vazia)
    }

    async fn rodar(
        bin: &Path,
        args: &[String],
        entrada: &str,
        cwd: &Path,
        sem_navegador: bool,
    ) -> Result<SaidaCli, FalhaCli> {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (nome, _) in std::env::vars_os() {
            if nome.to_str().is_some_and(variavel_da_sessao_de_agente) {
                cmd.env_remove(&nome);
            }
        }
        if sem_navegador {
            cmd.env("NO_BROWSER", "1");
        }
        let mut filho = cmd.spawn().map_err(|e| {
            (
                ClasseErroRoteador::Indisponivel,
                format!("Falha ao iniciar o roteador CLI: {e}"),
            )
        })?;
        if let Some(mut stdin) = filho.stdin.take() {
            let _ = stdin.write_all(entrada.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let stdout_h = filho.stdout.take();
        let stderr_h = filho.stderr.take();
        let (out_bytes, err_bytes, status) = tokio::join!(
            async move {
                match stdout_h {
                    Some(r) => ler_limitado(r).await,
                    None => Vec::new(),
                }
            },
            async move {
                match stderr_h {
                    Some(r) => ler_limitado(r).await,
                    None => Vec::new(),
                }
            },
            filho.wait(),
        );
        Ok(SaidaCli {
            codigo: status.ok().and_then(|s| s.code()),
            stdout: String::from_utf8_lossy(&out_bytes).trim().to_owned(),
            stderr: String::from_utf8_lossy(&err_bytes).trim().to_owned(),
        })
    }

    /// Como o oráculo: havendo saída, ela vale mesmo com código de saída diferente de zero (o
    /// envelope diz se é erro); sem saída, o erro é o código mais o começo do `stderr`.
    fn ler_saida(nome: &str, s: &SaidaCli) -> Result<String, FalhaCli> {
        let codigo = s
            .codigo
            .map_or_else(|| "sinal".to_owned(), |c| c.to_string());
        if s.stdout.is_empty() {
            let detalhe = if s.stderr.is_empty() {
                "sem saída".to_owned()
            } else {
                corta_espacos(&s.stderr, 300)
            };
            return Err(falha_cli(format!(
                "o {nome} saiu com código {codigo}: {detalhe}"
            )));
        }
        if let Some(msg) = erro_do_envelope(&s.stdout) {
            return Err(falha_cli(msg));
        }
        if s.codigo != Some(0) && serde_json::from_str::<Value>(&s.stdout).is_err() {
            let detalhe = if s.stderr.is_empty() {
                corta_espacos(&s.stdout, 300)
            } else {
                corta_espacos(&s.stderr, 300)
            };
            return Err(falha_cli(format!(
                "o {nome} saiu com código {codigo}: {detalhe}"
            )));
        }
        Ok(s.stdout.clone())
    }

    async fn decidir_claude(
        &self,
        pedido: &PedidoRoteadorLlm,
        modelo: &str,
    ) -> Result<String, FalhaCli> {
        let Some(bin) = self.claude_bin.as_deref() else {
            return Err((
                ClasseErroRoteador::Outro,
                "O executável do Claude não está neste servidor.".to_owned(),
            ));
        };
        let cwd = self.pasta_vazia()?;
        let esquema = serde_json::to_string(&pedido.esquema).unwrap_or_default();
        let esforco = Some(pedido.esforco.trim()).filter(|e| !e.is_empty());
        let args = linha_de_comando_claude(&esquema, &pedido.sistema, modelo, esforco);
        let saida = Self::rodar(bin, &args, &pedido.prompt, &cwd, false).await?;
        match Self::ler_saida("Claude", &saida) {
            // O modelo recusa `--effort`: repete uma vez sem o esforço, como o oráculo.
            Err((ClasseErroRoteador::Esforco, _)) if esforco.is_some() => {
                let args = linha_de_comando_claude(&esquema, &pedido.sistema, modelo, None);
                let saida = Self::rodar(bin, &args, &pedido.prompt, &cwd, false).await?;
                Self::ler_saida("Claude", &saida)
            }
            r => r,
        }
    }

    async fn decidir_codex(
        &self,
        pedido: &PedidoRoteadorLlm,
        modelo: &str,
    ) -> Result<String, FalhaCli> {
        let Some(bin) = self.codex_bin.as_deref() else {
            return Err((
                ClasseErroRoteador::Outro,
                "O executável do Codex não está neste servidor.".to_owned(),
            ));
        };
        let cwd = self.pasta_vazia()?;
        let apoio = self.pasta.join("apoio");
        criar_pasta_privada(&apoio).map_err(|e| {
            (
                ClasseErroRoteador::Indisponivel,
                format!("Falha ao preparar a pasta do roteador CLI: {e}"),
            )
        })?;
        let marca = format!(
            "{}-{}",
            std::process::id(),
            self.sequencia.fetch_add(1, Ordering::Relaxed)
        );
        let arq_esquema = apoio.join(format!("codex-esquema-{marca}.json"));
        let arq_saida = apoio.join(format!("codex-saida-{marca}.json"));
        let _limpeza = ApagaAoSair(vec![arq_esquema.clone(), arq_saida.clone()]);
        std::fs::write(
            &arq_esquema,
            serde_json::to_string(&pedido.esquema).unwrap_or_default(),
        )
        .map_err(|e| {
            (
                ClasseErroRoteador::Indisponivel,
                format!("Falha ao gravar o esquema do roteador CLI: {e}"),
            )
        })?;
        let args = linha_de_comando_codex(&arq_esquema, &arq_saida, modelo);
        let entrada = format!("{}\n\n{}", pedido.sistema, pedido.prompt);
        let saida = Self::rodar(bin, &args, &entrada, &cwd, true).await?;
        // A última mensagem gravada pelo `-o` é a resposta; sem ela, vale a saída padrão.
        let do_arquivo = std::fs::read_to_string(&arq_saida)
            .map(|t| t.trim().to_owned())
            .unwrap_or_default();
        let texto = if do_arquivo.is_empty() {
            Self::ler_saida("Codex", &saida)?
        } else {
            do_arquivo
        };
        // JSON cru da decisão vira `structured_output`; prosa em volta do JSON vai em `result`,
        // de onde `prompt::ler_decisao` tira o bloco `{...}`.
        match serde_json::from_str::<Value>(&texto) {
            Ok(v) if v.get("structured_output").is_some() || v.get("result").is_some() => Ok(texto),
            Ok(v) if v.get("destino").is_some() => {
                Ok(json!({ "structured_output": v }).to_string())
            }
            _ => Ok(json!({ "result": texto }).to_string()),
        }
    }
}

/// Executável do roteador só quando a variável aponta para ele: o `claude`/`codex` do
/// `PATH` e do `HOME` do servico não decidem mais nada sozinhos. A reserva de produção é a conta
/// do agente no nó ([`RoteadorNo`]).
fn executavel_explicito(variavel: &str) -> Option<PathBuf> {
    let raw = std::env::var(variavel).ok()?;
    let p = PathBuf::from(raw.trim());
    p.is_file().then_some(p)
}

/// Carrega o [`RoteadorLlmCli`] só com `ORQ_ROTEADOR_CLAUDE_BIN` ou `ORQ_ROTEADOR_CODEX_BIN`
/// apontando para o executável. Sem nenhuma das duas, `None`: a reserva do roteador é a
/// conta do agente no nó ([`RoteadorNo`]). A pasta de trabalho do CLI fica em
/// `<pasta_dados>/roteador-llm`.
pub fn carregar_roteador_llm_ambiente(pasta_dados: &Path) -> Option<Arc<dyn PortaRoteadorLlm>> {
    if std::env::var("ORQ_ROTEADOR_LLM_DESATIVADO")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "sim"))
    {
        return None;
    }
    let claude = executavel_explicito("ORQ_ROTEADOR_CLAUDE_BIN");
    let codex = executavel_explicito("ORQ_ROTEADOR_CODEX_BIN");
    if claude.is_none() && codex.is_none() {
        return None;
    }
    Some(Arc::new(
        RoteadorLlmCli::novo(claude, codex).com_pasta(pasta_dados.join("roteador-llm")),
    ))
}

async fn ler_limitado<R: tokio::io::AsyncRead + Unpin>(leitor: R) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = leitor
        .take(MAX_SAIDA_ROTEADOR_CLI_BYTES)
        .read_to_end(&mut out)
        .await;
    out
}

impl PortaRoteadorLlm for RoteadorLlmCli {
    fn decidir<'a>(&'a self, pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        Box::pin(async move {
            // `codex/gpt-5.4` escolhe o agente; modelo sem barra é do Claude.
            let (agente, modelo) = match pedido.modelo.split_once('/') {
                Some((ag, m)) => (ag.trim().to_ascii_lowercase(), m.trim().to_owned()),
                None => ("claude".to_owned(), pedido.modelo.trim().to_owned()),
            };
            let res = match agente.as_str() {
                "claude" => self.decidir_claude(pedido, &modelo).await,
                "codex" => self.decidir_codex(pedido, &modelo).await,
                // Agente que este servidor não roda como roteador (Antigravity, Grok): o degrau
                // falha e a escada segue para as reservas do Claude, em vez de o modelo padrão
                // da conta decidir no lugar do escolhido na tela.
                outro => Err((
                    ClasseErroRoteador::Outro,
                    format!("O agente \"{outro}\" não roda como roteador neste servidor."),
                )),
            };
            res.map_err(|(classe, msg)| {
                if classe.adiavel() {
                    ErroRoteadorLlm::Adiado(msg)
                } else {
                    ErroRoteadorLlm::Permanente(msg)
                }
            })
        })
    }
}

// ── Reserva do roteador pela conta do agente no nó ────────────────────────────────

/// Prazo da pergunta no nó: termina antes do [`PRAZO_ROTEADOR_LLM`] do degrau.
const PRAZO_ROTEADOR_NO_S: u64 = 25;

/// Agente e modelo de um degrau: `agente/modelo`, ou só o modelo (do Claude).
pub fn agente_e_modelo_do_degrau(degrau: &str) -> (String, String) {
    match degrau.split_once('/') {
        Some((ag, m)) => (ag.trim().to_ascii_lowercase(), m.trim().to_owned()),
        None => ("claude".to_owned(), degrau.trim().to_owned()),
    }
}

/// Quem decidiu, para o motivo gravado: `opus (conta Fulano)`. Só o apelido da conta, nunca
/// segredo; sem apelido, o id da conta.
pub fn rotulo_quem_decidiu(modelo: &str, apelido_conta: &str) -> String {
    let conta = apelido_conta.trim();
    if conta.is_empty() {
        modelo.to_owned()
    } else {
        format!("{modelo} (conta {})", corta_espacos(conta, 40))
    }
}

/// Texto fechado da pergunta ao nó: o sistema do roteador, o pedido montado e o esquema. O nó
/// roda a CLI sem ferramenta, sem configuração e sem sessão (`revisor.perguntar`).
fn texto_pergunta_roteador(pedido: &PedidoRoteadorLlm) -> String {
    format!(
        "{}\n\n{}\n\nResponda só com um objeto JSON que siga este esquema, sem texto antes nem depois:\n{}",
        pedido.sistema, pedido.prompt, pedido.esquema
    )
}

/// Envelope que [`ler_decisao`] entende, com `quem` para o motivo.
pub fn envelope_resposta_no(texto: &str, quem: &str) -> String {
    json!({ "type": "result", "is_error": false, "result": texto, "quem": quem }).to_string()
}

/// `quem` do envelope (o [`RoteadorNo`] põe a conta); sem ele, o próprio modelo do degrau.
pub fn quem_decidiu_saida(saida: &str, modelo_degrau: &str) -> String {
    serde_json::from_str::<Value>(saida)
        .ok()
        .and_then(|v| v.get("quem").and_then(Value::as_str).map(str::to_owned))
        .filter(|q| !q.trim().is_empty())
        .unwrap_or_else(|| agente_e_modelo_do_degrau(modelo_degrau).1)
}

/// Lê o erro de `revisor.perguntar` (nunca traz o pedido nem a resposta): o degrau falha e a
/// escada segue; sem cota, login ou nó fora é passageiro, o resto falha de vez.
pub fn erro_do_no_para_roteador(erro: &Value, modelo: &str) -> ErroRoteadorLlm {
    let d = &erro["detalhes"];
    let motivo = d["motivo"].as_str().unwrap_or_default();
    let codigo = erro["codigo"].as_str().unwrap_or_default();
    if motivo == "revisor_sem_modo_seguro" {
        let versao = d["versao"].as_str().map(str::to_owned);
        return ErroRoteadorLlm::Permanente(match versao {
            Some(v) => format!("{modelo}: a CLI {v} do nó não passou na prova de modo seguro"),
            None => format!("{modelo}: o agente não tem modo seguro no nó"),
        });
    }
    let texto = format!(
        "{modelo}: {}",
        if motivo.is_empty() { codigo } else { motivo }
    );
    if codigo.starts_with("perfil.")
        || matches!(motivo, "erro_da_cli" | "saiu_com_erro" | "prazo")
        || codigo == "no_desconectado"
    {
        ErroRoteadorLlm::Adiado(texto)
    } else {
        ErroRoteadorLlm::Permanente(texto)
    }
}

/// Reserva do roteador pela conta do agente no nó: a mesma escolha de conta das
/// conversas ([`crate::agentes_contas::resolver_conta_automatica`]: regra, fila, cota do grupo,
/// verificação, login e perfil pronto) e a pergunta sem ferramenta `revisor.perguntar` (modo
/// seguro provado por versão da CLI; fora da lista o nó recusa e o degrau falha fechado).
/// Nada do pedido vai para log; a conta não é marcada sem cota por erro desta pergunta.
pub struct RoteadorNo {
    srv: Arc<Srv>,
    pool: sqlx::SqlitePool,
}

impl RoteadorNo {
    pub fn novo(srv: Arc<Srv>, pool: sqlx::SqlitePool) -> Self {
        Self { srv, pool }
    }

    /// Nós conectados em que alguma conta do provedor tem perfil pronto, em ordem estável.
    async fn nos_do_provedor(&self, provedor: &str) -> Vec<String> {
        let nos: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.no_id FROM agentes_contas_perfis p \
               JOIN agentes_contas c ON c.conta_id = p.conta_id \
              WHERE c.provedor = ?1 AND p.estado_local = 'pronto' \
              ORDER BY p.no_id",
        )
        .bind(provedor)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        nos.into_iter().filter(|n| self.srv.conectado(n)).collect()
    }

    async fn apelido(&self, conta_id: &str) -> String {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT apelido FROM agentes_contas WHERE conta_id = ?1",
        )
        .bind(conta_id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten()
        .flatten()
        .filter(|a| !a.trim().is_empty())
        .unwrap_or_else(|| conta_id.to_owned())
    }
}

impl PortaRoteadorLlm for RoteadorNo {
    fn decidir<'a>(&'a self, pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        Box::pin(async move {
            let (agente, modelo) = agente_e_modelo_do_degrau(&pedido.modelo);
            let Some(n) = self.srv.nucleo() else {
                return Err(ErroRoteadorLlm::Adiado("Núcleo desligado.".to_owned()));
            };
            let pessoa = match n.areas_srv.resolver_identidade_sync(&pedido.email) {
                Ok(id) => id.pessoa_casca,
                Err(e) => return Err(ErroRoteadorLlm::Permanente(e.mensagem)),
            };
            let mut ultimo = ErroRoteadorLlm::Adiado(format!(
                "{modelo}: nenhuma conta de {agente} com perfil pronto num nó conectado"
            ));
            for no in self.nos_do_provedor(&agente).await {
                let conta = match crate::agentes_contas::resolver_conta_automatica(
                    &self.pool,
                    &pessoa,
                    &no,
                    &agente,
                    Some(&modelo),
                )
                .await
                {
                    Ok(c) => c,
                    Err(_) => {
                        ultimo = ErroRoteadorLlm::Adiado(format!(
                            "{modelo}: nenhuma conta de {agente} serve agora (cota, login ou verificação)"
                        ));
                        continue;
                    }
                };
                let r = crate::agentes_contas::encaminhar_no(
                    &self.srv,
                    &no,
                    "revisor.perguntar",
                    json!({
                        "perfil": conta.perfil_nome,
                        "modelo": modelo,
                        "texto": texto_pergunta_roteador(pedido),
                        "prazo_s": PRAZO_ROTEADOR_NO_S,
                    }),
                    Duration::from_secs(PRAZO_ROTEADOR_NO_S + 3),
                )
                .await;
                match r {
                    Ok(crate::comandos::Resultado::Resposta(v)) if v["ok"] == true => {
                        let Some(texto) = v["resultado"]["texto"].as_str() else {
                            return Err(ErroRoteadorLlm::Permanente(format!(
                                "{modelo}: o nó respondeu sem texto"
                            )));
                        };
                        let apelido = self.apelido(&conta.conta_id).await;
                        return Ok(envelope_resposta_no(
                            texto,
                            &rotulo_quem_decidiu(&modelo, &apelido),
                        ));
                    }
                    Ok(crate::comandos::Resultado::Resposta(v)) => {
                        ultimo = erro_do_no_para_roteador(&v["erro"], &modelo);
                        // Sem modo seguro vale para o agente inteiro: outro nó dá o mesmo.
                        if matches!(ultimo, ErroRoteadorLlm::Permanente(_)) {
                            return Err(ultimo);
                        }
                    }
                    Ok(crate::comandos::Resultado::EmAndamento { .. }) => {
                        ultimo = ErroRoteadorLlm::Adiado(format!(
                            "{modelo}: o nó não respondeu a tempo"
                        ));
                    }
                    Err(e) => {
                        ultimo = ErroRoteadorLlm::Adiado(format!("{modelo}: {}", e.codigo));
                    }
                }
            }
            Err(ultimo)
        })
    }
}

pub type FutEntregaCaixa<'a> = Pin<Box<dyn Future<Output = ResultadoDespachoCaixa> + Send + 'a>>;

/// Porta de entrega automática de itens da Caixa (`EntregadorCaixaSrv` em produção; mock em testes).
pub trait EntregadorItemCaixa: Send + Sync {
    fn entregar<'a>(
        &'a self,
        pedido: &'a PedidoEntregaItemCaixa,
        agora: i64,
    ) -> FutEntregaCaixa<'a>;

    /// : manda a resposta de uma dúvida à sessão da conversa. O padrão não entrega (a
    /// dúvida segue `respondida` e o passo tenta de novo depois da reserva de 2 min).
    fn entregar_duvida<'a>(
        &'a self,
        pedido: &'a PedidoEntregaDuvidaCaixa,
        agora: i64,
    ) -> FutEntregaCaixa<'a> {
        let _ = (pedido, agora);
        Box::pin(async {
            ResultadoDespachoCaixa::Passageiro(
                "Este entregador não leva resposta de dúvida.".to_owned(),
            )
        })
    }
}

/// Relatório resumido de uma rodada do `passo()` cooperativo.
#[derive(Debug, Default, Clone)]
pub struct RelatorioPasso {
    pub agendados_promovidos: u64,
    pub agendados_disparados: usize,
    /// G8 parte 2: agendados de conversa entregues (e fechados) neste passo.
    pub agendados_conversa_entregues: usize,
    /// Agendados de conversa que o nó só guardou (fila da sessão parada de propósito): a
    /// ocorrência fechou, e o texto espera na fila até a pessoa soltar.
    pub agendados_conversa_guardados: usize,
    /// G8 parte 2: agendados de conversa encerrados (ou com a ocorrência pulada) neste passo
    /// por recusa permanente da entrega.
    pub agendados_conversa_encerrados: usize,
    /// G8 parte 2: agendados de conversa órfãos em `mandando` devolvidos para `agendado`.
    pub agendados_mandando_recuperados: u64,
    /// G8: agendados de conversa vencidos que seguem `agendado` depois do passo (não
    /// entregues: conversa em turno, sem sessão, nó fora, recusa ou sem enviador), tentados
    /// no máximo a cada `INTERVALO_CONVERSA_RETIDA_MS`; aviso agregado, fora de `erros`.
    pub agendados_conversa_retidos: u64,
    pub rotinas_ok: bool,
    pub risco_ok: bool,
    pub conectores_ok: bool,
    pub chrome_expirados: usize,
    pub nuvem_ok: bool,
    pub desktop_ok: bool,
    /// Computadores fora do ar avisados no sino neste passo (um aviso por queda).
    pub computadores_avisados: usize,
    pub retomada_disparadas: usize,
    /// Fatia R: retornos guardados de delegados (mãe com erro, nascendo ou envio falho)
    /// entregues neste passo à mãe viva ou à sucessora (passando o bastão se preciso).
    pub retornos_devolvidos: usize,
    /// R-WIRE: trocas enfileiradas (vaga de conversa, escopo) despachadas neste passo.
    pub trocas_despachadas: usize,
    /// : eventos `sessao.situacao` emitidos pela varredura (mudanças de `situacao` fora
    /// do `atualizar`, que emite na hora).
    pub situacoes_emitidas: usize,
    /// : conversas com `rodando` preso (sessão sem turno aberto) soltas neste passo.
    pub rodando_soltos: usize,
    ///  P1: trocas cujo prazo de resposta venceu neste passo (lembrete e "sem resposta"
    /// decididos).
    pub esperas_vencidas: usize,
    ///  P1: sinos de espera emitidos neste passo (um por troca).
    pub sinos_de_espera: usize,
    /// Paridade da Caixa: itens `pendente` roteados neste passo.
    pub caixa_roteados: usize,
    /// Paridade da Caixa: itens `decidido` entregues neste passo.
    pub caixa_entregues: usize,
    /// : respostas de dúvida de conversa levadas à sessão neste passo.
    pub caixa_duvidas_entregues: usize,
    /// Respostas de dúvida que o nó só guardou (fila da sessão parada de propósito): a dúvida
    /// foi a `guardada`, sai da fila de entrega e espera a pessoa soltar a fila.
    pub caixa_duvidas_guardadas: usize,
    /// Dúvidas `guardada` que o passo fechou em `entregue` porque a fila da sessão foi solta
    /// por um caminho que não avisa (limite da conta, troca de conta, reserva de modelo, ou
    /// soltura cuja resposta não chegou a tempo).
    pub caixa_duvidas_reconciliadas: usize,
    /// Paridade da Caixa: itens da Caixa que entraram em `erro` neste passo.
    pub caixa_erros: usize,
    /// Paridade da Caixa: itens órfãos em `entregando` devolvidos para `decidido`.
    pub caixa_entregando_recuperados: u64,
    /// R2: itens `decidido`/`entregando` que saíram da janela de entrega do servidor
    /// (15 min) e foram para `erro`, o que devolve o "Rotear de novo" na tela.
    pub caixa_expirados: usize,
    /// R2: o orçamento de tempo cortou o roteamento de pendentes neste passo; o que
    /// faltou fica para o passo seguinte.
    pub caixa_roteamento_cortado: bool,
    /// Subida automática: entregas individuais (`dona`) aprovadas automaticamente neste passo.
    pub subidas_auto_aprovadas: usize,
    /// Subida automática: lotes (`@release`) aprovados automaticamente neste passo.
    pub subidas_auto_lotes_aprovados: usize,
    /// Subidas individuais aprovadas efetivamente despachadas à conversa neste passo.
    pub subidas_mandadas: usize,
    /// Lotes aprovados efetivamente abertos em conversa de `@release` neste passo.
    pub subidas_lotes_mandados: usize,
    /// Entregas/lotes encerrados em `falhou` por recusa permanente ao despachar neste passo.
    pub subidas_falhas: usize,
    /// Linhas úteis de `registro` lidas pelo leitor de eventos neste passo.
    pub eventos_registro_lidos: usize,
    /// Eventos de domínio emitidos pelo leitor de `registro` neste passo.
    pub eventos_registro_emitidos: usize,
    /// Agendados novos criados depois de a entrega já estar encerrada que acordaram neste passo.
    pub agendados_tardios_disparados: usize,
    pub erros: Vec<String>,
}

/// Drena novas linhas da tabela `registro` (`eventos.db`) para o barramento de eventos e
/// reconcilia agendados criados após a entrega já ter encerrado, antes de `drenar_agendados`.
async fn drenar_eventos_do_registro(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    match eventos_do_registro::passo(nucleo, agora).await {
        Ok(r) => {
            rel.eventos_registro_lidos = r.registros_lidos;
            rel.eventos_registro_emitidos = r.eventos_emitidos;
            rel.agendados_tardios_disparados = r.agendados_tardios_disparados;
        }
        Err(e) => rel.erros.push(format!("eventos do registro: {e}")),
    }
}

/// Drena agendados vencidos (incluindo transição `armado -> agendado` quando já prontos).
async fn drenar_agendados(
    nucleo: &NucleoDominio,
    agora: i64,
    enviador: Option<&dyn EnviadorConversa>,
    rel: &mut RelatorioPasso,
) {
    // 0. G8: agendado de conversa órfão em `mandando` (o processo caiu entre o CAS e a volta,
    //    ou `agendado_mandado` falhou depois da entrega aceita) volta para `agendado`, com o
    //    mesmo `quando`, e entra no lote deste passo. A garantia contra entrega dupla é a
    //    chave de idempotência `agendado-<id>-<quando>` (C-25): se a primeira chegou ao nó, a
    //    reentrega volta repetida (pelo cache `idempotencia_http` ou pelo nó) e só fecha.
    //    A volta segue o `agendado_voltou` (teste de rotina armada volta para `armado`, sem
    //    `evento_dados`) e carimba `max(agora, quando + 1)`, como a volta do passo. Da Caixa
    //    não: lá não há chave, e reabrir duplicaria o pedido.
    let recuperados: Vec<i64> = match sqlx::query_scalar::<_, i64>(
        "UPDATE agendados \
         SET estado = CASE WHEN evento != '' AND json_valid(evento_dados) \
                           THEN CASE WHEN json_extract(evento_dados, '$.teste') = 1 \
                                     THEN 'armado' ELSE 'agendado' END \
                           ELSE 'agendado' END, \
             evento_dados = CASE WHEN evento != '' AND json_valid(evento_dados) \
                                 THEN CASE WHEN json_extract(evento_dados, '$.teste') = 1 \
                                           THEN '' ELSE evento_dados END \
                                 ELSE evento_dados END, \
             atualizado_em = MAX(?1, quando + 1) \
         WHERE estado = 'mandando' AND conversa_id IS NOT NULL AND atualizado_em <= ?2 \
         RETURNING id",
    )
    .bind(agora)
    .bind(agora.saturating_sub(RECUPERAR_MANDANDO_MS))
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            rel.erros
                .push(format!("agendados recuperar 'mandando' órfão: {e}"));
            Vec::new()
        }
    };
    rel.agendados_mandando_recuperados = u64::try_from(recuperados.len()).unwrap_or(u64::MAX);

    // 1. Transição `armado -> agendado` para registros prontos para disparo. Os ids voltam
    //    para o lote abaixo: a promoção grava `atualizado_em = agora`, e sem isso o de
    //    conversa promovido só seria tentado um intervalo depois (ressalva (a) da parte 1).
    let promovidos: Vec<i64> = match sqlx::query_scalar::<_, i64>(
        "UPDATE agendados \
         SET estado = 'agendado', atualizado_em = ?1 \
         WHERE estado = 'armado' \
           AND ((evento != '' AND evento_dados != '' AND quando <= ?1) \
                OR (evento = '' AND quando > 0 AND quando <= ?1)) \
         RETURNING id",
    )
    .bind(agora)
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            rel.erros.push(format!("agendados promover armado: {e}"));
            return;
        }
    };
    rel.agendados_promovidos = u64::try_from(promovidos.len()).unwrap_or(u64::MAX);
    // Promovidos e recuperados entram no lote deste passo, fora da regra do intervalo.
    let extras: Vec<i64> = promovidos
        .iter()
        .chain(recuperados.iter())
        .copied()
        .collect();
    let extras_json = serde_json::to_string(&extras).unwrap_or_else(|_| "[]".to_owned());

    // 2. Drena agendados vencidos (`estado = 'agendado' AND quando <= agora`).
    //
    //    G8: o de conversa é entregue pelo `enviador` (parte 2). Não entregue, volta para
    //    `agendado` e, pra não martelar (CAS + volta a cada 15 s), entra no lote na primeira
    //    vez que vence (`atualizado_em <= quando`: nada mexeu nele depois da hora), quando
    //    acabou de ser promovido de `armado` ou recuperado de `mandando` (ids dos passos 0 e
    //    1) e depois só a cada
    //    `INTERVALO_CONVERSA_RETIDA_MS`, medido pelo `atualizado_em` que a volta grava. A volta
    //    grava pelo menos `quando + 1`, senão um `quando == agora` passaria de novo no
    //    `atualizado_em <= quando` do passo seguinte (ressalva (b) da parte 1). Os da Caixa
    //    vão primeiro no lote.
    let linhas = match sqlx::query(
        "SELECT id, email, quando, \
                conversa_id IS NOT NULL AS de_conversa, \
                (conversa_id IS NOT NULL AND TRIM(texto) = '') AS sem_texto \
           FROM agendados \
          WHERE estado = 'agendado' AND quando <= ?1 \
            AND (conversa_id IS NULL OR TRIM(texto) = '' OR atualizado_em <= quando OR atualizado_em <= ?3 \
                 OR id IN (SELECT value FROM json_each(?4))) \
            AND NOT EXISTS ( \
                 SELECT 1 FROM agenda_itens ai \
                  WHERE ai.agendado_id = agendados.id \
                    AND ai.dono_motor != 'novo' \
            ) \
          ORDER BY (conversa_id IS NOT NULL AND TRIM(texto) != '') ASC, quando ASC, id ASC \
          LIMIT ?2",
    )
    .bind(agora)
    .bind(MAX_AGENDADOS_POR_PASSO)
    .bind(agora.saturating_sub(INTERVALO_CONVERSA_RETIDA_MS))
    .bind(&extras_json)
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            rel.erros.push(format!("agendados buscar vencidos: {e}"));
            return;
        }
    };

    let mut entregas_tentadas: usize = 0;
    let inicio_entregas = tokio::time::Instant::now();
    for row in linhas {
        let id: i64 = row.try_get("id").unwrap_or(0);
        let email: String = row.try_get("email").unwrap_or_default();
        let quando: i64 = row.try_get("quando").unwrap_or(0);
        let de_conversa = row.try_get::<i64, _>("de_conversa").unwrap_or(0) != 0;
        let sem_texto = row.try_get::<i64, _>("sem_texto").unwrap_or(0) != 0;
        if id <= 0 || email.trim().is_empty() {
            continue;
        }
        // Teto de entregas e orçamento de tempo: o resto dos de conversa fica intocado (sem
        // CAS) para o próximo passo; o `atualizado_em` deles não muda, então seguem elegíveis.
        if de_conversa
            && !sem_texto
            && enviador.is_some()
            && (entregas_tentadas >= MAX_ENTREGAS_CONVERSA_POR_PASSO
                || inicio_entregas.elapsed() >= ORCAMENTO_ENTREGAS)
        {
            continue;
        }
        // C-B1 (R2 B-2 / R4-1): o `usuario` registrado da pessoa, nunca o começo do e-mail.
        // Falha na resolução (ex.: identidade ambígua) não vira `""` nem cancela o agendado:
        // registra no relatório e pula a linha até o administrador corrigir.
        let ident = match nucleo.areas_srv.resolver_identidade_sync(&email) {
            Ok(i) => i,
            Err(e) => {
                rel.erros
                    .push(format!("agendado {id} identidade: {}", e.mensagem));
                continue;
            }
        };
        let usuario = ident
            .usuario_dominio()
            .map(str::to_owned)
            .unwrap_or_default();
        let pessoa = PessoaAgenda {
            email,
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario,
            eh_ponte: false,
        };
        let opc = OpcoesMandarAgendado {
            agora: false,
            so_pessoa: false,
            forcar: false,
        };
        match nucleo
            .agendados
            .mandar_agendado_tipado(&pessoa, id, opc, agora)
            .await
        {
            Ok(ResultadoDisparoAgendado::Caixa { item, .. }) => {
                rel.agendados_disparados += 1;
                let area_item: String =
                    sqlx::query_scalar("SELECT area_trabalho FROM itens WHERE id = ?1")
                        .bind(item)
                        .fetch_optional(nucleo.pool_nucleo())
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                nucleo.emitir_aviso_orq(
                    "item.criado",
                    &area_item,
                    Some(pessoa.email.clone()),
                    json!({ "item_id": item, "origem": "agendado" }),
                );
                nucleo.cutucar_caixa();
            }
            Ok(ResultadoDisparoAgendado::Lembrar {
                conversa_id,
                sessao,
                titulo,
            }) => {
                rel.agendados_disparados += 1;
                if let Err(e) = sqlx::query(
                    "INSERT INTO conversas_lembretes (conversa_id, lembrado_em) VALUES (?1, ?2) \
                     ON CONFLICT(conversa_id) DO UPDATE SET lembrado_em = excluded.lembrado_em",
                )
                .bind(conversa_id)
                .bind(agora)
                .execute(nucleo.pool_nucleo())
                .await
                {
                    rel.erros.push(format!(
                        "agendado {id} lembrou conversa {conversa_id}, mas falhou ao gravar lembrado_em: {e}"
                    ));
                } else {
                    let _ = sqlx::query("UPDATE conversas SET atualizado_em = ?1 WHERE id = ?2")
                        .bind(agora)
                        .bind(conversa_id)
                        .execute(nucleo.pool_nucleo())
                        .await;
                }
                if let Some(srv) = nucleo
                    .vinculo_servidores
                    .get()
                    .and_then(std::sync::Weak::upgrade)
                {
                    srv.avisar(
                        "sessao.lembrete",
                        serde_json::json!({
                            "sessao": sessao,
                            "conversa_id": conversa_id,
                            "lembrado_em": agora,
                            "titulo": titulo,
                        }),
                        crate::Publico::Sessao {
                            sessao,
                            pessoa: pessoa.email.clone(),
                        },
                    );
                }
            }
            Ok(ResultadoDisparoAgendado::Abrir {
                como_pessoa,
                de_agente,
                ocorrencia_unica,
                sessao,
                texto,
                ..
            }) => {
                // G8 parte 2: o agendado está em `mandando`. Só a entrega aceita fecha
                // (`agendado_mandado`); o resto volta para `agendado` com o mesmo `quando` e
                // `evento_dados` (`agendado_voltou`), e a volta segura a próxima tentativa.
                let entrega = match enviador {
                    None => EntregaConversa::Retida("sem executor de sessão".to_owned()),
                    Some(env) => {
                        entregas_tentadas += 1;
                        let pedido = PedidoEntregaConversa {
                            agendado_id: id,
                            quando,
                            email: pessoa.email.clone(),
                            sessao,
                            texto,
                            como_pessoa,
                            de_agente,
                            ocorrencia_unica,
                        };
                        env.entregar(&pedido).await
                    }
                };
                let permanente = match entrega {
                    EntregaConversa::Aceita => {
                        // Falha aqui deixa a linha em `mandando`: o passo 0 a recupera depois
                        // de `RECUPERAR_MANDANDO_MS`, e a reentrega pela mesma chave só fecha.
                        match nucleo.agendados.agendado_mandado(&pessoa, id, agora).await {
                            Ok(()) => rel.agendados_conversa_entregues += 1,
                            Err(e) => rel.erros.push(format!(
                                "agendado {id} entregue na conversa, mas não fechou: {}",
                                e.mensagem
                            )),
                        }
                        continue;
                    }
                    EntregaConversa::Guardada(m) => {
                        // P-2 do motor: o nó aceitou e só guardou (fila parada de propósito).
                        // A ocorrência fecha uma vez, para não entrar de novo na fila parada a
                        // cada volta, e a conversa não vira `trabalhando`. Falha aqui deixa a
                        // linha em `mandando`, como no ramo de cima: a reentrega pela mesma
                        // chave não duplica o item da fila.
                        match nucleo
                            .agendados
                            .agendado_guardado(&pessoa, id, &m, agora)
                            .await
                        {
                            Ok(()) => rel.agendados_conversa_guardados += 1,
                            Err(e) => rel.erros.push(format!(
                                "agendado {id} guardado na fila parada da conversa, mas não fechou: {}",
                                e.mensagem
                            )),
                        }
                        continue;
                    }
                    EntregaConversa::Retida(_) => None,
                    EntregaConversa::Bloqueada(m) => (agora.saturating_sub(quando)
                        >= TETO_BLOQUEADA_MS)
                        .then(|| format!("{m} (bloqueado há mais de 24 h)")),
                    EntregaConversa::Recusada(m) => Some(m),
                };
                if let Some(m) = permanente {
                    match nucleo
                        .agendados
                        .entrega_recusada_permanente(&pessoa, id, &m, agora)
                        .await
                    {
                        Ok(feito) => {
                            rel.agendados_conversa_encerrados += 1;
                            let oque = if feito == TipoRecusaAgendado::Pulado {
                                "pulado"
                            } else {
                                "cancelado"
                            };
                            rel.erros.push(format!(
                                "agendado {id} {oque}: a conversa recusou a entrega: {m}"
                            ));
                            continue;
                        }
                        // Não encerrou (o estado mudou no meio): segue para a volta abaixo,
                        // que só age se ele ainda estiver em `mandando`.
                        Err(e) => rel.erros.push(format!(
                            "agendado {id} recusado na conversa, mas não encerrou: {}",
                            e.mensagem
                        )),
                    }
                }
                let volta_em = agora.max(quando.saturating_add(1));
                if let Err(e) = nucleo
                    .agendados
                    .agendado_voltou(&pessoa, id, volta_em)
                    .await
                {
                    rel.erros.push(format!(
                        "agendado {id} não entregue, mas não voltou de 'mandando': {}",
                        e.mensagem
                    ));
                }
            }
            Err(e) if e.tipo == TipoRecusaAgendado::Corrida => {
                // Concorrência / estado mudou entre SELECT e CAS, ou ainda não é a hora: benigno.
            }
            Err(e) if e.tipo == TipoRecusaAgendado::Encerrado => {
                // Recusa permanente (R3-B2 / R4-1): o agendado já foi cancelado, com motivo e
                // aviso no sino, e não volta ao lote. Fica uma linha no relatório deste passo.
                rel.erros
                    .push(format!("agendado {id} cancelado: {}", e.recusa.mensagem));
            }
            Err(e) if e.tipo == TipoRecusaAgendado::Pulado => {
                // Recusa 4xx em série ou rotina contínua (R4-1): apenas esta ocorrência foi
                // pulada (avançou `quando` ou voltou para `armado`), com motivo anotado.
                rel.erros
                    .push(format!("agendado {id} pulado: {}", e.recusa.mensagem));
            }
            Err(e) => {
                // Inclui erro passageiro (5xx, R3-M1): o agendado voltou para `agendado`.
                rel.erros
                    .push(format!("agendado {id}: {}", e.recusa.mensagem));
            }
        }
    }

    // 3. G8: quantos agendados de conversa seguem vencidos e não entregues.
    match sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM agendados \
         WHERE estado = 'agendado' AND quando <= ?1 AND conversa_id IS NOT NULL",
    )
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    {
        Ok(n) => rel.agendados_conversa_retidos = u64::try_from(n).unwrap_or(0),
        Err(e) => rel
            .erros
            .push(format!("agendados contar retidos de conversa: {e}")),
    }
}

/// Executa uma rodada única de todos os serviços periódicos do domínio N2, sem entregar
/// agendado de conversa (ficam retidos, como na parte 1 do G8).
/// Exportado para uso determinístico em testes de integração.
pub async fn executar_passo_unico(nucleo: &NucleoDominio, agora: i64) -> RelatorioPasso {
    executar_passo_com_entrega(nucleo, agora, None).await
}

/// Executa os serviços periódicos do domínio N2 **sem** drenar a fila da Caixa (roteamento
/// e entrega rodam em tarefas Tokio próprias quando iniciados via [`iniciar_loop_com_entrega`],
/// evitando que rotinas, retornos ou fila de trocas travem os pedidos da Caixa).
async fn executar_passo_dominio_sem_caixa(
    nucleo: &NucleoDominio,
    agora: i64,
    enviador: Option<&dyn EnviadorConversa>,
) -> RelatorioPasso {
    let mut rel = RelatorioPasso::default();

    // : antes da retomada (que marca `rodando` pelo CAS dela neste mesmo passo), solta o
    // `rodando` preso de turno sem `turno.fim` (reinício do motor ou do serviço).
    let srv = nucleo
        .vinculo_servidores
        .get()
        .and_then(std::sync::Weak::upgrade);
    rel.rodando_soltos = nucleo.situacao.reconciliar_rodando(srv, agora).await;

    drenar_eventos_do_registro(nucleo, agora, &mut rel).await;
    drenar_agendados(nucleo, agora, enviador, &mut rel).await;
    executar_servicos_periodicos_pos_caixa(nucleo, agora, &mut rel).await;
    rel
}

/// Executa uma rodada única de todos os serviços periódicos do domínio N2; o agendado de
/// conversa vencido é entregue pelo `enviador` (G8 parte 2). Usado pelos testes síncronos e
/// como ponto único de execução determinística (incluindo o dreno da Caixa).
pub async fn executar_passo_com_entrega(
    nucleo: &NucleoDominio,
    agora: i64,
    enviador: Option<&dyn EnviadorConversa>,
) -> RelatorioPasso {
    let mut rel = RelatorioPasso::default();

    // : antes da retomada (que marca `rodando` pelo CAS dela neste mesmo passo), solta o
    // `rodando` preso de turno sem `turno.fim` (reinício do motor ou do serviço).
    let srv = nucleo
        .vinculo_servidores
        .get()
        .and_then(std::sync::Weak::upgrade);
    rel.rodando_soltos = nucleo.situacao.reconciliar_rodando(srv, agora).await;

    drenar_eventos_do_registro(nucleo, agora, &mut rel).await;
    drenar_agendados(nucleo, agora, enviador, &mut rel).await;

    // Paridade da Caixa: roteia pendentes e entrega decididos logo após os
    // agendados, para que agendados da Caixa já saiam no mesmo ciclo.
    nucleo.registrar_passo_roteador(agora);
    drenar_caixa_pendentes_com_trava(nucleo, agora, &mut rel).await;
    drenar_caixa_decididos_com_trava(nucleo, agora, &mut rel).await;

    executar_servicos_periodicos_pos_caixa(nucleo, agora, &mut rel).await;
    rel
}

async fn executar_servicos_periodicos_pos_caixa(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    reconciliar_duvidas_guardadas(nucleo, agora, rel).await;

    match nucleo.rotinas_so.passo(agora).await {
        Ok(()) => rel.rotinas_ok = true,
        Err(e) => rel.erros.push(format!("rotinas_so: {}", e.mensagem)),
    }

    match nucleo.risco.passo_agora(agora).await {
        Ok(_) => rel.risco_ok = true,
        Err(e) => rel.erros.push(format!("risco: {}", e.mensagem)),
    }

    // Subida automática (R09/R20/R21/R22): roda após `risco` para não furar revisão pendente.
    Box::pin(drenar_subidas_automaticas(nucleo, agora, rel)).await;

    match nucleo.conectores.passo(agora).await {
        Ok(()) => rel.conectores_ok = true,
        Err(e) => rel.erros.push(format!("conectores: {}", e.mensagem)),
    }

    rel.chrome_expirados = nucleo.chrome.passo().await;

    match nucleo.nuvem.passo().await {
        Ok(_) => rel.nuvem_ok = true,
        Err(e) => rel.erros.push(format!("nuvem: {}", e.mensagem)),
    }

    match nucleo.desktop.passo(agora).await {
        Ok(()) => rel.desktop_ok = true,
        Err(e) => rel.erros.push(format!("desktop: {}", e.mensagem)),
    }
    match crate::nucleo::situacao::avisar_computadores_fora(nucleo, agora).await {
        Ok(n) => rel.computadores_avisados = n,
        Err(e) => rel.erros.push(format!("computadores fora: {}", e.mensagem)),
    }

    match nucleo.retomada.passo_agora(agora).await {
        Ok(r) => rel.retomada_disparadas = r.retomadas,
        Err(e) => rel.erros.push(format!("retomada: {}", e.mensagem)),
    }

    // Fatia R: retornos guardados saem no passo da retomada (trava própria, fora da fila de
    // trocas); sem despachante da equipe, não faz nada. Com prazo: despachante pendurado não
    // segura o passo (o que ficou pela metade é retomado pela posse no banco, no próximo).
    match tokio::time::timeout(
        PRAZO_RETORNOS,
        nucleo.equipe.devolver_retornos_pendentes(agora),
    )
    .await
    {
        Ok(Ok(n)) => rel.retornos_devolvidos = n,
        Ok(Err(e)) => rel.erros.push(format!("retornos: {}", e.mensagem)),
        Err(_) => rel.erros.push(format!(
            "retornos: passou do prazo de {} s",
            PRAZO_RETORNOS.as_secs()
        )),
    }

    //  P1: prazos de resposta (lembrete, "sem resposta", sino), depois do dreno: a
    // resposta que acabou de sair não é cobrada. Trava própria e prazo, como o dreno.
    match tokio::time::timeout(PRAZO_RETORNOS, nucleo.equipe.cobrar_esperas(agora)).await {
        Ok(Ok(c)) => {
            rel.esperas_vencidas = c.vencidas;
            rel.sinos_de_espera =
                crate::nucleo::situacao::emitir_sinos_de_espera(nucleo, &c.sinos).await;
        }
        Ok(Err(e)) => rel.erros.push(format!("esperas: {}", e.mensagem)),
        Err(_) => rel.erros.push(format!(
            "esperas: passou do prazo de {} s",
            PRAZO_RETORNOS.as_secs()
        )),
    }
    crate::nucleo::situacao::retirar_sinos_de_espera(nucleo).await;

    // R-WIRE: a fila de trocas (esperando vaga ou escopo) também sai no passo, com prazo; a
    // trava própria dela faz a chamada concorrente voltar 0 sem esperar.
    match tokio::time::timeout(PRAZO_FILA_TROCAS, nucleo.equipe.drenar_fila_trocas(agora)).await {
        Ok(Ok(n)) => rel.trocas_despachadas = n,
        Ok(Err(e)) => rel.erros.push(format!("fila de trocas: {}", e.mensagem)),
        Err(_) => rel.erros.push(format!(
            "fila de trocas: passou do prazo de {} s",
            PRAZO_FILA_TROCAS.as_secs()
        )),
    }

    // : por último, para já pegar o que os passos acima mudaram nesta rodada.
    match nucleo.situacao.varrer(agora).await {
        Ok(n) => rel.situacoes_emitidas = n,
        Err(e) => rel
            .erros
            .push(format!("situação das sessões: {}", e.mensagem)),
    }
}

/// Inicia as tarefas de fundo do domínio N2 (roteador da Caixa, entrega da Caixa e passo
/// periódico do domínio), sem entrega de agendado de conversa.
/// Encerra imediatamente assim que `parar` sinalizar `true` ou o canal fechar.
pub fn iniciar_loop(
    nucleo: Arc<NucleoDominio>,
    intervalo: Duration,
    parar: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    iniciar_loop_com_entrega(nucleo, intervalo, parar, None)
}

async fn drenar_caixa_pendentes_com_trava(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let _trava = nucleo.trava_roteamento_caixa().lock_owned().await;
    drenar_caixa_pendentes(nucleo, agora, rel).await;
}

async fn drenar_caixa_decididos_com_trava(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let _trava = nucleo.trava_entrega_caixa().lock_owned().await;
    drenar_caixa_decididos(nucleo, agora, rel).await;
}

/// Drena somente a fila da Caixa (roteamento de `pendente` + entrega de `decidido`), usado
/// nos testes e como passo único determinístico da Caixa.
pub async fn drenar_caixa_passo(nucleo: &NucleoDominio, agora: i64) -> RelatorioPasso {
    let mut rel = RelatorioPasso::default();
    nucleo.registrar_passo_roteador(agora);
    drenar_caixa_pendentes_com_trava(nucleo, agora, &mut rel).await;
    drenar_caixa_decididos_com_trava(nucleo, agora, &mut rel).await;
    rel
}

struct GuardLoopRoteador {
    nucleo: Arc<NucleoDominio>,
}

impl Drop for GuardLoopRoteador {
    fn drop(&mut self) {
        self.nucleo.marcar_loop_roteador(false);
    }
}

/// Igual a `iniciar_loop`, com o enviador do agendado de conversa (G8 parte 2): no servidor,
/// `api::EnviadorAgendadoSrv` sobre o `Srv` (`lib.rs`).
///
/// Separa em três tarefas Tokio independentes, coordenadas pelo mesmo `parar`:
/// 1. **Roteador da Caixa**: drena `pendente -> decidido` no cutucão imediato (`Notify`) ou no
///    intervalo de reserva, sem esperar rotinas/retornos/trocas nem a abertura de sessão no nó;
/// 2. **Entrega da Caixa**: drena `decidido -> entregue` (e respostas de dúvida) assim que o
///    roteador decide ou um pedido direto nasce, sem esperar chamadas lentas do roteador;
/// 3. **Domínio periódico**: agendados, rotinas SO, risco, conectores, retomada, retornos,
///    esperas, fila de trocas e varredura de situação.
pub fn iniciar_loop_com_entrega(
    nucleo: Arc<NucleoDominio>,
    intervalo: Duration,
    parar: watch::Receiver<bool>,
    enviador: Option<Arc<dyn EnviadorConversa>>,
) -> tokio::task::JoinHandle<()> {
    let passo_seguro = intervalo.max(Duration::from_millis(50));
    // Marca vivo sincronamente antes de retornar o JoinHandle para que chamadas imediatas após
    // o boot já enxerguem `roteador_vivo() == true`.
    nucleo.marcar_loop_roteador(true);

    // 1. Tarefa dedicada ao roteamento de pendentes da Caixa.
    let nucleo_rot = Arc::clone(&nucleo);
    let mut parar_rot = parar.clone();
    let cutucar_rot = nucleo_rot.notificador_caixa();
    let h_roteador = tokio::spawn(async move {
        let _guard = GuardLoopRoteador {
            nucleo: Arc::clone(&nucleo_rot),
        };
        let mut prox_rot = tokio::time::Instant::now() + passo_seguro;
        loop {
            if *parar_rot.borrow() {
                break;
            }
            let por_tempo = tokio::select! {
                _ = tokio::time::sleep_until(prox_rot) => true,
                _ = cutucar_rot.notified() => false,
                res = parar_rot.changed() => {
                    if res.is_err() || *parar_rot.borrow() {
                        break;
                    }
                    continue;
                }
            };
            if *parar_rot.borrow() {
                break;
            }
            for _ in 0..MAX_DRENOS_SEGUIDOS_CAIXA {
                if *parar_rot.borrow() {
                    break;
                }
                let agora = agora_ms();
                nucleo_rot.registrar_passo_roteador(agora);
                let mut rel = RelatorioPasso::default();
                drenar_caixa_pendentes_com_trava(&nucleo_rot, agora, &mut rel).await;
                if !rel.erros.is_empty() {
                    util::registrar(&format!(
                        "caixa roteador com {} aviso(s): {}",
                        rel.erros.len(),
                        rel.erros.join("; ")
                    ));
                }
                let seguir = rel.caixa_roteamento_cortado
                    || rel.caixa_roteados >= MAX_PENDENTES_POR_PESSOA_PASSO;
                if !seguir {
                    break;
                }
                tokio::task::yield_now().await;
            }
            if por_tempo {
                prox_rot = tokio::time::Instant::now() + passo_seguro;
            }
        }
    });

    // 2. Tarefa dedicada à entrega de itens decididos e respostas de dúvida da Caixa.
    let nucleo_ent = Arc::clone(&nucleo);
    let mut parar_ent = parar.clone();
    let cutucar_ent = nucleo_ent.notificador_entrega_caixa();
    let h_entregador = tokio::spawn(async move {
        let mut prox_ent = tokio::time::Instant::now() + passo_seguro;
        loop {
            if *parar_ent.borrow() {
                break;
            }
            let por_tempo = tokio::select! {
                _ = tokio::time::sleep_until(prox_ent) => true,
                _ = cutucar_ent.notified() => false,
                res = parar_ent.changed() => {
                    if res.is_err() || *parar_ent.borrow() {
                        break;
                    }
                    continue;
                }
            };
            if *parar_ent.borrow() {
                break;
            }
            for _ in 0..MAX_DRENOS_SEGUIDOS_CAIXA {
                if *parar_ent.borrow() {
                    break;
                }
                let mut rel = RelatorioPasso::default();
                drenar_caixa_decididos_com_trava(&nucleo_ent, agora_ms(), &mut rel).await;
                if !rel.erros.is_empty() {
                    util::registrar(&format!(
                        "caixa entrega com {} aviso(s): {}",
                        rel.erros.len(),
                        rel.erros.join("; ")
                    ));
                }
                let seguir = rel.caixa_entregues >= MAX_ENTREGAS_POR_PESSOA_PASSO
                    || rel.caixa_duvidas_entregues + rel.caixa_duvidas_guardadas
                        >= MAX_DUVIDAS_POR_PESSOA_PASSO;
                if !seguir {
                    break;
                }
                tokio::task::yield_now().await;
            }
            if por_tempo {
                prox_ent = tokio::time::Instant::now() + passo_seguro;
            }
        }
    });

    // 3. Tarefa periódica do restante do domínio N2 (agendados, rotinas, retornos, trocas…).
    let mut parar_dom = parar;
    let h_dominio = tokio::spawn(async move {
        // Semente imediata do cursor no arranque (sem disparar nada anterior à subida e sem
        // perder ações gravadas nos primeiros segundos antes do 1º passo).
        if let Err(e) = eventos_do_registro::garantir_cursor_inicial(&nucleo, agora_ms()).await {
            util::registrar(&format!("eventos do registro (cursor inicial): {e}"));
        }
        // Condição estável não vai ao log a cada passo: só quando a contagem muda.
        let mut retidos_avisados: u64 = 0;
        let mut prox_passo = tokio::time::Instant::now() + passo_seguro;
        loop {
            if *parar_dom.borrow() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(prox_passo) => {
                    if *parar_dom.borrow() {
                        break;
                    }
                    let rel =
                        executar_passo_dominio_sem_caixa(&nucleo, agora_ms(), enviador.as_deref())
                            .await;
                    prox_passo = tokio::time::Instant::now() + passo_seguro;
                    if rel.agendados_conversa_retidos != retidos_avisados {
                        retidos_avisados = rel.agendados_conversa_retidos;
                        util::registrar(&format!(
                            "nucleo passo: {retidos_avisados} agendado(s) de conversa vencido(s) \
                             aguardando entrega (conversa em turno, sem sessão, nó fora ou recusa)"
                        ));
                    }
                    if !rel.erros.is_empty() {
                        util::registrar(&format!(
                            "nucleo passo com {} aviso(s): {}",
                            rel.erros.len(),
                            rel.erros.join("; ")
                        ));
                    }
                }
                res = parar_dom.changed() => {
                    if res.is_err() || *parar_dom.borrow() {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let _ = tokio::join!(h_roteador, h_entregador, h_dominio);
    })
}

// ── Roteador e Entregador automático da Caixa ────────────────────────────────

fn extrair_anexos_para_roteador(anexos_json: &str) -> (Vec<String>, Vec<AnexoPrompt>) {
    let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(anexos_json) else {
        return (Vec::new(), Vec::new());
    };
    let mut nomes = Vec::with_capacity(arr.len());
    let mut prompts = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            let n = s.trim();
            if !n.is_empty() {
                nomes.push(n.to_owned());
                prompts.push(AnexoPrompt {
                    nome: n.to_owned(),
                    tamanho: 0,
                });
            }
        } else if let Some(obj) = item.as_object() {
            let nome = obj
                .get("nome")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(n) = nome {
                let tam = obj.get("tamanho").and_then(Value::as_u64).unwrap_or(0);
                nomes.push(n.to_owned());
                prompts.push(AnexoPrompt {
                    nome: n.to_owned(),
                    tamanho: tam,
                });
            }
        }
    }
    (nomes, prompts)
}

async fn carregar_pessoa_linha(
    nucleo: &NucleoDominio,
    email: &str,
) -> Result<Option<LinhaPessoa>, String> {
    let row = sqlx::query("SELECT * FROM pessoas WHERE email = ?1")
        .bind(email)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| format!("ler pessoa {email}: {e}"))?;
    let Some(r) = row else {
        return Ok(None);
    };
    Ok(Some(LinhaPessoa {
        email: r.try_get("email").unwrap_or_else(|_| email.to_owned()),
        nome: r.try_get("nome").unwrap_or_default(),
        usuario: r.try_get("usuario").unwrap_or(None),
        uid: r.try_get("uid").unwrap_or(None),
        modelo: r.try_get("modelo").unwrap_or_else(|_| "jev".to_owned()),
        esforco: r.try_get("esforco").unwrap_or_else(|_| "low".to_owned()),
        considerar_abertas: r.try_get::<i64, _>("considerar_abertas").unwrap_or(1) != 0,
        criado_em: r.try_get("criado_em").unwrap_or(0),
        visto_em: r.try_get("visto_em").unwrap_or(0),
        modelo_tarefa: r.try_get("modelo_tarefa").unwrap_or_default(),
        esforco_tarefa: r.try_get("esforco_tarefa").unwrap_or_default(),
        area_trabalho: r.try_get("area_trabalho").unwrap_or_default(),
        subida_auto: r.try_get("subida_auto").unwrap_or_default(),
        subida_auto_em: r.try_get("subida_auto_em").unwrap_or(None),
        entrega_servidor: r.try_get::<i64, _>("entrega_servidor").unwrap_or(1) != 0,
        subida_auto_fora: r.try_get::<i64, _>("subida_auto_fora").unwrap_or(0) != 0,
        permissao: r
            .try_get("permissao")
            .unwrap_or_else(|_| "bypass".to_owned()),
        subida_release: r.try_get::<i64, _>("subida_release").unwrap_or(1) != 0,
        auto_retomar: r.try_get::<i64, _>("auto_retomar").unwrap_or(1) != 0,
        gancho_turno: r.try_get::<i64, _>("gancho_turno").unwrap_or(0) != 0,
        gancho_estado: r.try_get("gancho_estado").unwrap_or_default(),
        revisao_auto: r
            .try_get("revisao_auto")
            .unwrap_or_else(|_| "migracao".to_owned()),
    }))
}

/// O roteador da pessoa está em `jev` (modo palpite): o JEV decide até na dúvida.
fn roteador_em_modo_palpite(modelo_pessoa: &str) -> bool {
    modelo_pessoa.trim() == "jev"
}

/// A escada de modelos entra depois do JEV? Com outro modelo, sempre que o JEV não decidiu.
/// No modo palpite, só com o JEV fora (sem chave, teto, erro): indeciso vira conversa nova.
fn escada_entra_apos_jev(modo_palpite: bool, estado_jev: &str) -> bool {
    !(modo_palpite && matches!(estado_jev, "indeciso" | "palpite"))
}

/// Decisão do JEV (inclusive o palpite) no formato das regras.
fn payload_da_decisao_jev(dec: nucleo_mcp::jev_orq::DecisaoJev) -> DecisaoRoteadorPayload {
    DecisaoRoteadorPayload {
        destino: dec.destino,
        conversa: dec.conversa,
        area: dec.area,
        titulo: dec.titulo,
        motivo: dec.motivo,
        funcionario_slug: dec.funcionario_slug,
        especialidade: Some(dec.especialidade),
        colega_secundario: dec.colegas.first().cloned(),
    }
}

/// Motivo gravado com quem decidiu na frente: `opus (conta X): …`, `sem modelo: …`. O do JEV já
/// começa por `JEV (NN%)` ou `JEV, palpite (…)`.
pub fn motivo_com_quem(quem: &str, motivo: &str) -> String {
    let m = motivo.trim();
    if m.is_empty() {
        format!("{quem}.")
    } else {
        format!("{quem}: {m}")
    }
}

/// Por que a conversa nova foi direta (sem modelo), sem detalhe de conta nem de erro.
fn motivo_sem_modelo(estado_jev: &str, tem_porta: bool, falhas: usize) -> &'static str {
    match (estado_jev, tem_porta, falhas) {
        (_, true, n) if n > 0 => "nenhum modelo da escada serviu",
        ("teto", _, _) => "JEV no teto do dia e sem modelo reserva",
        ("erro", _, _) => "JEV fora e sem modelo reserva",
        ("indeciso", _, _) => "JEV indeciso e sem modelo reserva",
        _ => "sem JEV nem modelo reserva configurado",
    }
}

/// Degraus de reserva depois do modelo da pessoa (#102380): Helium Low no Antigravity primeiro
/// (10 contas, ~2 s via `revisor.perguntar`), com Opus numa conta Claude do time de reserva final.
pub const DEGRAUS_RESERVA_ROTEADOR: &[&str] =
    &[nucleo_regras::fluxo::MODELO_ROTEADOR_PADRAO, "opus"];

/// A escada: o modelo da pessoa (`agente/modelo` ou modelo do Claude) como 1º degrau, depois a
/// reserva. `jev` nunca é degrau; repetido (mesmo agente e modelo) entra uma vez.
fn escada_modelos_roteador(modelo_pessoa: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut vistos: HashSet<(String, String)> = HashSet::new();
    let mut add = |m: &str| {
        let s = m.trim();
        if s.is_empty() || s == "jev" {
            return;
        }
        let (ag, modelo) = agente_e_modelo_do_degrau(s);
        if vistos.insert((ag, modelo.to_ascii_lowercase())) {
            out.push(s.to_owned());
        }
    };
    add(modelo_pessoa);
    for d in DEGRAUS_RESERVA_ROTEADOR {
        add(d);
    }
    out
}

#[derive(Default)]
struct ResultadoRoteamentoItem {
    roteados: usize,
    erros: usize,
    erros_log: Vec<String>,
}

impl ResultadoRoteamentoItem {
    fn acumular_em(self, rel: &mut RelatorioPasso) {
        rel.caixa_roteados += self.roteados;
        rel.caixa_erros += self.erros;
        rel.erros.extend(self.erros_log);
    }
}

struct ItemPendentePlanejado {
    giro_faixa: usize,
    pos_pessoa: usize,
    email: String,
    pes: Arc<LinhaPessoa>,
    item: nucleo_regras::fluxo::ItemDados,
    item_id: i64,
    area_ef: String,
}

async fn drenar_caixa_pendentes(nucleo: &NucleoDominio, agora: i64, rel: &mut RelatorioPasso) {
    // Fila justa por pessoa, priorizando quem tem pedido manual (`origem != 'rotina'`)
    // à frente de quem só tem rotinas automáticas pendentes.
    let email_rows = match sqlx::query(
        "SELECT email, MIN(CASE WHEN origem != 'rotina' THEN 0 ELSE 1 END) AS prio \
           FROM itens \
          WHERE estado = 'pendente' \
          GROUP BY email \
          ORDER BY prio ASC, email ASC \
          LIMIT ?1",
    )
    .bind(MAX_PESSOAS_ROTEAR_POR_PASSO)
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(list) => list,
        Err(e) => {
            rel.erros.push(format!("caixa buscar pendentes: {e}"));
            return;
        }
    };
    if email_rows.is_empty() {
        return;
    }
    let mut emails_manuais: Vec<String> = Vec::new();
    let mut emails_rotina: Vec<String> = Vec::new();
    for r in email_rows {
        let email: String = r.try_get("email").unwrap_or_default();
        if email.trim().is_empty() {
            continue;
        }
        let prio: i64 = r.try_get("prio").unwrap_or(1);
        if prio == 0 {
            emails_manuais.push(email);
        } else {
            emails_rotina.push(email);
        }
    }
    if emails_manuais.is_empty() && emails_rotina.is_empty() {
        return;
    }

    // Orçamento de tempo do roteamento (R2): passado o orçamento entre ondas, o que falta fica
    // para o passo seguinte, e o rodízio faz o próximo passo começar por quem ficou de fora.
    let inicio_roteamento = tokio::time::Instant::now();
    let orcamento_roteamento = nucleo.orcamento_roteamento_caixa();
    let max_paralelo = nucleo.max_paralelo_roteamento_caixa();
    let rodizio_base = usize::try_from(nucleo.rodizio_roteador()).unwrap_or(0);
    let giro_manuais = if emails_manuais.is_empty() {
        0
    } else {
        rodizio_base % emails_manuais.len()
    };
    if !emails_manuais.is_empty() {
        emails_manuais.rotate_left(giro_manuais);
    }
    let giro_rotina = if emails_rotina.is_empty() {
        0
    } else {
        rodizio_base % emails_rotina.len()
    };
    if !emails_rotina.is_empty() {
        emails_rotina.rotate_left(giro_rotina);
    }
    let emails_pendentes: Vec<(usize, usize, String)> = emails_manuais
        .into_iter()
        .enumerate()
        .map(|(pos, em)| (giro_manuais, pos, em))
        .chain(
            emails_rotina
                .into_iter()
                .enumerate()
                .map(|(pos, em)| (giro_rotina, pos, em)),
        )
        .collect();

    let regras = match nucleo.regras_vivas().await {
        Ok(r) => r,
        Err(e) => {
            rel.erros
                .push(format!("caixa regras_vivas (rotear): {}", e.mensagem));
            return;
        }
    };

    // Carrega diretório ativo da equipe (funcionários + startups) uma vez para o lote.
    let func_rows = sqlx::query(
        "SELECT f.id, f.slug, f.nome, f.cargo, f.papel, f.especialidade, \
                s.slug AS setor_slug, st.slug AS startup_slug \
           FROM funcionarios f \
           LEFT JOIN setores s ON s.id = f.setor_id \
           LEFT JOIN startups st ON st.id = f.startup_id \
          WHERE f.ativo = 1 \
          ORDER BY f.id ASC \
          LIMIT 64",
    )
    .fetch_all(nucleo.pool_nucleo())
    .await
    .unwrap_or_default();

    let mut slug_por_func_id: HashMap<i64, String> = HashMap::with_capacity(func_rows.len());
    let mut funcs_jev: Vec<FuncionarioJev> = Vec::with_capacity(func_rows.len());
    let mut funcs_prompt: Vec<FuncionarioPrompt> = Vec::with_capacity(func_rows.len());
    for fr in func_rows {
        let fid: i64 = fr.try_get("id").unwrap_or(0);
        let slug: String = fr.try_get("slug").unwrap_or_default();
        if fid <= 0 || slug.is_empty() {
            continue;
        }
        let nome: String = fr.try_get("nome").unwrap_or_default();
        let cargo: String = fr.try_get("cargo").unwrap_or_default();
        let papel: String = fr.try_get("papel").unwrap_or_default();
        let especialidade: String = fr.try_get("especialidade").unwrap_or_default();
        let setor: Option<String> = fr.try_get("setor_slug").unwrap_or(None);
        let startup_slug: Option<String> = fr.try_get("startup_slug").unwrap_or(None);
        slug_por_func_id.insert(fid, slug.clone());
        funcs_jev.push(FuncionarioJev {
            slug: slug.clone(),
            nome: nome.clone(),
            cargo: cargo.clone(),
            papel,
            setor,
            startup_slug: startup_slug.clone(),
            especialidade: especialidade.clone(),
        });
        funcs_prompt.push(FuncionarioPrompt {
            slug,
            nome,
            cargo,
            especialidade,
            startup: startup_slug.unwrap_or_default(),
            conversa_id: None,
        });
    }

    let startup_rows =
        sqlx::query("SELECT slug, nome, repos FROM startups ORDER BY id ASC LIMIT 24")
            .fetch_all(nucleo.pool_nucleo())
            .await
            .unwrap_or_default();
    let mut startups_jev: Vec<StartupJev> = Vec::with_capacity(startup_rows.len());
    for sr in startup_rows {
        let slug: String = sr.try_get("slug").unwrap_or_default();
        if slug.is_empty() {
            continue;
        }
        let nome: String = sr.try_get("nome").unwrap_or_default();
        let repos_raw: String = sr.try_get("repos").unwrap_or_default();
        let repos: Vec<String> = serde_json::from_str(&repos_raw).unwrap_or_default();
        startups_jev.push(StartupJev { slug, nome, repos });
    }

    let diretorio = DiretorioRoteador {
        slug_por_func_id,
        funcs_jev,
        funcs_prompt,
        startups_jev,
    };

    // Planeja os itens pendentes priorizando `origem != 'rotina'` (pedidos manuais) na frente
    // das rotinas, mantendo FIFO dentro de cada faixa e teto justo por pessoa.
    let mut candidatos: Vec<ItemPendentePlanejado> = Vec::new();
    for (giro_faixa, pos_pessoa, email) in emails_pendentes {
        let pes = match carregar_pessoa_linha(nucleo, &email).await {
            Ok(Some(p)) => Arc::new(p),
            Ok(None) => {
                // Evita itens órfãos de e-mail sem linha em `pessoas` presos eternamente em
                // pendente: vão para `erro` com registro e aviso na tela, como qualquer falha.
                match regras
                    .falhar_pendentes_sem_pessoa(
                        &email,
                        "Conta não configurada para roteamento.",
                        agora,
                    )
                    .await
                {
                    Ok(falhos) => {
                        for (item_id, area_item) in falhos {
                            rel.caixa_erros += 1;
                            nucleo.limpar_backoff_item(item_id);
                            notificar_falha_rotina_item(
                                nucleo,
                                item_id,
                                "Conta não configurada para roteamento.",
                                agora,
                            )
                            .await;
                            let area_aviso = if area_item.trim().is_empty() {
                                nucleo.area_casa.clone()
                            } else {
                                area_item.trim().to_owned()
                            };
                            nucleo.emitir_aviso_orq(
                                "item.erro",
                                &area_aviso,
                                Some(email.clone()),
                                json!({
                                    "item_id": item_id,
                                    "erro": "Conta não configurada para roteamento.",
                                }),
                            );
                        }
                    }
                    Err(e) => rel.erros.push(format!(
                        "caixa pendentes sem pessoa {email}: {}",
                        e.mensagem
                    )),
                }
                continue;
            }
            Err(e) => {
                rel.erros.push(format!("caixa pendentes {email}: {e}"));
                continue;
            }
        };

        let pendentes = match sqlx::query(
            "SELECT id, area_trabalho \
               FROM itens \
              WHERE email = ?1 AND estado = 'pendente' \
              ORDER BY CASE WHEN origem != 'rotina' THEN 0 ELSE 1 END ASC, criado_em ASC, id ASC \
              LIMIT 20",
        )
        .bind(&email)
        .fetch_all(nucleo.pool_nucleo())
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                rel.erros
                    .push(format!("caixa buscar pendentes de {email}: {e}"));
                continue;
            }
        };

        let mut coletados_pessoa = 0usize;
        for row in pendentes {
            if coletados_pessoa >= MAX_PENDENTES_POR_PESSOA_PASSO {
                break;
            }
            let item_id: i64 = row.try_get("id").unwrap_or(0);
            let area_raw: String = row.try_get("area_trabalho").unwrap_or_default();
            if item_id <= 0 {
                continue;
            }
            if nucleo.pendente_adiado(item_id, agora) {
                continue;
            }
            let area_ef = if area_raw.trim().is_empty() {
                nucleo.area_casa.clone()
            } else {
                area_raw.trim().to_owned()
            };
            let Ok(item) = regras.um_item(&email, item_id).await else {
                continue;
            };
            if item.estado != "pendente" {
                continue;
            }
            coletados_pessoa += 1;
            candidatos.push(ItemPendentePlanejado {
                giro_faixa,
                pos_pessoa,
                email: email.clone(),
                pes: Arc::clone(&pes),
                item,
                item_id,
                area_ef,
            });
        }
    }

    // Ordenação estável global: todos os pedidos manuais saem antes de qualquer rotina,
    // preservando o rodízio entre pessoas e FIFO dentro de cada faixa.
    candidatos.sort_by_key(|c| c.item.origem == "rotina");

    let mut tentados_no_passo = 0usize;
    let mut emails_servidos: HashSet<String> = HashSet::new();
    let mut idx = 0usize;
    while idx < candidatos.len() {
        // A primeira onda do passo sempre é tentada: com a máquina lenta, o preparo não
        // pode gastar o orçamento sozinho e deixar a fila sem andar.
        if tentados_no_passo > 0 && inicio_roteamento.elapsed() >= orcamento_roteamento {
            let prox = &candidatos[idx];
            // Quem já teve pedido roteado neste passo cede a vez no próximo.
            let proximo = prox.giro_faixa
                + prox.pos_pessoa
                + usize::from(emails_servidos.contains(&prox.email));
            nucleo.definir_rodizio_roteador(u64::try_from(proximo).unwrap_or(0));
            rel.caixa_roteamento_cortado = true;
            break;
        }
        let fim = (idx + max_paralelo).min(candidatos.len());
        let onda = &candidatos[idx..fim];
        tentados_no_passo += onda.len();
        for c in onda {
            emails_servidos.insert(c.email.clone());
        }

        if onda.len() == 1 {
            let c = &onda[0];
            let res = Box::pin(rotear_um_pendente(
                nucleo,
                &regras,
                &diretorio,
                PendenteARotear {
                    email: &c.email,
                    pes: &c.pes,
                    item: c.item.clone(),
                    item_id: c.item_id,
                    area_ef: c.area_ef.clone(),
                    inicio_roteamento,
                },
                agora,
            ))
            .await;
            res.acumular_em(rel);
        } else {
            let futs = onda.iter().map(|c| {
                Box::pin(rotear_um_pendente(
                    nucleo,
                    &regras,
                    &diretorio,
                    PendenteARotear {
                        email: &c.email,
                        pes: &c.pes,
                        item: c.item.clone(),
                        item_id: c.item_id,
                        area_ef: c.area_ef.clone(),
                        inicio_roteamento,
                    },
                    agora,
                ))
            });
            for res in futures_util::future::join_all(futs).await {
                res.acumular_em(rel);
            }
        }
        idx = fim;
    }
}

/// Diretório ativo da equipe, carregado uma vez por passo do roteador.
struct DiretorioRoteador {
    slug_por_func_id: HashMap<i64, String>,
    funcs_jev: Vec<FuncionarioJev>,
    funcs_prompt: Vec<FuncionarioPrompt>,
    startups_jev: Vec<StartupJev>,
}

/// Um pedido `pendente` que o laço de [`drenar_caixa_pendentes`] já escolheu rotear.
struct PendenteARotear<'a> {
    email: &'a str,
    pes: &'a LinhaPessoa,
    item: nucleo_regras::fluxo::ItemDados,
    item_id: i64,
    area_ef: String,
    inicio_roteamento: tokio::time::Instant,
}

/// Roteia um pedido pendente: candidatas, JEV, escada de modelos e aplicação da decisão. É o
/// corpo por pedido de [`drenar_caixa_pendentes`] em função própria, chamada com `Box::pin`,
/// para a máquina de estados do passo não crescer com ele.
async fn rotear_um_pendente(
    nucleo: &NucleoDominio,
    regras: &nucleo_regras::regras::ServicoRegras,
    diretorio: &DiretorioRoteador,
    alvo: PendenteARotear<'_>,
    agora: i64,
) -> ResultadoRoteamentoItem {
    let mut out = ResultadoRoteamentoItem::default();
    let PendenteARotear {
        email,
        pes,
        item,
        item_id,
        area_ef,
        inicio_roteamento,
    } = alvo;
    let email = email.to_owned();
    let DiretorioRoteador {
        slug_por_func_id,
        funcs_jev,
        funcs_prompt,
        startups_jev,
    } = diretorio;
    // Carrega candidatas respeitando `eu.considerar_abertas`, visibilidade e a área do item,
    // ignorando conversas cuja sessão no motor já está `fechada` ou `erro`
    // (evita rotear novo pedido/rotina para sessão encerrada e falhar na entrega).
    // Pedido oculto de app só considera conversas ocultas criadas pelo MESMO app;
    // pedidos visíveis nunca entram em conversas ocultas de apps.
    let cand_rows = if !item.chat_visivel && !item.origem_app.is_empty() {
        let sql_ocultas = "SELECT c.id, c.titulo, c.area, c.funcionario_id, c.contexto_tokens, c.inicio, c.resumo, \
                        c.ultima_resposta, c.situacao, c.orquestrada, c.estado, c.ultima_atividade, c.criado_em \
                   FROM conversas c \
                   JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
                   LEFT JOIN servico_sessoes ss ON ss.sessao_id = c.sessao \
                  WHERE c.email = ?1 AND c.estado != 'arquivada' \
                    AND coa.oculta = 1 AND coa.origem_app = ?4 \
                    AND (c.sessao IS NULL OR c.sessao = '' OR COALESCE(ss.estado, '') NOT IN ('fechada', 'erro')) \
                    AND (c.area_trabalho = ?2 OR (c.area_trabalho = '' AND ?2 = ?3)) \
                  ORDER BY COALESCE(c.ultima_atividade, c.criado_em) DESC \
                  LIMIT 40";
        match sqlx::query(sql_ocultas)
            .bind(&email)
            .bind(&area_ef)
            .bind(&nucleo.area_casa)
            .bind(&item.origem_app)
            .fetch_all(nucleo.pool_nucleo())
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                out.erros_log
                    .push(format!("caixa item {item_id} candidatas ocultas: {e}"));
                return out;
            }
        }
    } else {
        let sql_cand = if pes.considerar_abertas {
            "SELECT c.id, c.titulo, c.area, c.funcionario_id, c.contexto_tokens, c.inicio, c.resumo, \
                        c.ultima_resposta, c.situacao, c.orquestrada, c.estado, c.ultima_atividade, c.criado_em \
                   FROM conversas c \
                   LEFT JOIN servico_sessoes ss ON ss.sessao_id = c.sessao \
                  WHERE c.email = ?1 AND c.estado != 'arquivada' \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM conversas_origem_app coa \
                         WHERE coa.conversa_id = c.id AND coa.oculta != 0 \
                    ) \
                    AND (c.sessao IS NULL OR c.sessao = '' OR COALESCE(ss.estado, '') NOT IN ('fechada', 'erro')) \
                    AND (c.area_trabalho = ?2 OR (c.area_trabalho = '' AND ?2 = ?3)) \
                  ORDER BY COALESCE(c.ultima_atividade, c.criado_em) DESC \
                  LIMIT 40"
        } else {
            "SELECT c.id, c.titulo, c.area, c.funcionario_id, c.contexto_tokens, c.inicio, c.resumo, \
                        c.ultima_resposta, c.situacao, c.orquestrada, c.estado, c.ultima_atividade, c.criado_em \
                   FROM conversas c \
                   LEFT JOIN servico_sessoes ss ON ss.sessao_id = c.sessao \
                  WHERE c.email = ?1 AND c.estado != 'arquivada' AND c.orquestrada = 1 \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM conversas_origem_app coa \
                         WHERE coa.conversa_id = c.id AND coa.oculta != 0 \
                    ) \
                    AND (c.sessao IS NULL OR c.sessao = '' OR COALESCE(ss.estado, '') NOT IN ('fechada', 'erro')) \
                    AND (c.area_trabalho = ?2 OR (c.area_trabalho = '' AND ?2 = ?3)) \
                  ORDER BY COALESCE(c.ultima_atividade, c.criado_em) DESC \
                  LIMIT 40"
        };
        match sqlx::query(sql_cand)
            .bind(&email)
            .bind(&area_ef)
            .bind(&nucleo.area_casa)
            .fetch_all(nucleo.pool_nucleo())
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                out.erros_log
                    .push(format!("caixa item {item_id} candidatas: {e}"));
                return out;
            }
        }
    };

    let mut cand_jev: Vec<ConversaJev> = Vec::with_capacity(cand_rows.len());
    let mut cand_prompt: Vec<CandidataPrompt> = Vec::with_capacity(cand_rows.len());
    for cr in cand_rows {
        let cid: i64 = cr.try_get("id").unwrap_or(0);
        if cid <= 0 {
            continue;
        }
        let titulo: String = cr.try_get("titulo").unwrap_or_default();
        let area: String = cr.try_get("area").unwrap_or_default();
        let func_id: Option<i64> = cr.try_get("funcionario_id").unwrap_or(None);
        let f_slug = func_id.and_then(|id| slug_por_func_id.get(&id).cloned());
        let contexto_tokens: Option<i64> = cr.try_get("contexto_tokens").unwrap_or(None);
        let contexto_mil = contexto_tokens.map(|tk| (tk + 500) / 1000);
        let inicio: String = cr.try_get("inicio").unwrap_or_default();
        let resumo: String = cr.try_get("resumo").unwrap_or_default();
        let ultima_resposta: String = cr.try_get("ultima_resposta").unwrap_or_default();
        let situacao: String = cr.try_get("situacao").unwrap_or_default();
        let orquestrada = cr.try_get::<i64, _>("orquestrada").unwrap_or(0) != 0;
        let estado: String = cr.try_get("estado").unwrap_or_default();
        let ult_ativ: Option<i64> = cr.try_get("ultima_atividade").unwrap_or(None);
        let criado_em: i64 = cr.try_get("criado_em").unwrap_or(agora);
        let parada_min = Some(agora.saturating_sub(ult_ativ.unwrap_or(criado_em)).max(0) / 60_000);
        cand_jev.push(ConversaJev {
            id: cid,
            titulo: titulo.clone(),
            area: area.clone(),
            funcionario_slug: f_slug,
            contexto_mil,
            inicio: inicio.clone(),
            resumo: resumo.clone(),
            ultima_resposta: ultima_resposta.clone(),
        });
        cand_prompt.push(CandidataPrompt {
            id: cid,
            titulo,
            area,
            resumo,
            inicio,
            situacao,
            orquestrada,
            nascendo: estado == "nascendo",
            parada_min,
            contexto_mil,
            ultimas: Vec::new(),
            ultima_resposta,
        });
    }

    let fixo_slug = item
        .funcionario_id
        .and_then(|fid| slug_por_func_id.get(&fid).cloned());
    let (anexos_jev, anexos_prompt) = extrair_anexos_para_roteador(&item.anexos);
    let inicio_t = tokio::time::Instant::now();

    // JEV é sempre a 1ª camada (rápida e barata); em teto, erro ou indecisão, a escada
    // de modelos LLM assume como reserva usando o modelo escolhido na tela. Com o roteador em
    // `jev` (modo palpite), a dúvida do JEV vira conversa nova com o melhor palpite e a
    // escada só entra com o JEV fora (sem chave, teto, erro).
    let modo_palpite = roteador_em_modo_palpite(&pes.modelo);
    let ent_jev = EntradaRotearJev {
        texto: item.texto.clone(),
        candidatas: cand_jev,
        funcionarios: funcs_jev.clone(),
        startups: startups_jev.clone(),
        anexos: anexos_jev,
        limiar: None,
        fixo: fixo_slug.clone(),
        agora: Some(agora),
        usar_disjuntor: true,
        // O palpite é sempre pedido: no modo `jev` ele decide a dúvida; com outro modelo ele só
        // vale se nenhum degrau da escada servir.
        palpite: true,
    };
    let mut res_jev = rotear_com_jev(
        &ent_jev,
        nucleo.cliente_jev.as_deref(),
        &nucleo.disjuntor_jev,
    )
    .await;

    let palpite_jev = if res_jev.estado == "palpite" {
        res_jev.decisao.take()
    } else {
        None
    };
    // A porta da escada: o CLI só quando configurado de propósito (`ORQ_ROTEADOR_*_BIN`, ou o
    // falso dos testes); senão a conta do agente no nó.
    let porta_no = if nucleo.roteador_llm.is_none() {
        nucleo
            .vinculo_servidores
            .get()
            .and_then(std::sync::Weak::upgrade)
            .map(|srv| RoteadorNo::novo(srv, nucleo.pool_nucleo().clone()))
    } else {
        None
    };
    let porta: Option<&dyn PortaRoteadorLlm> = match (&nucleo.roteador_llm, &porta_no) {
        (Some(llm), _) => Some(llm.as_ref()),
        (None, Some(no)) => Some(no),
        (None, None) => None,
    };
    let decidido = |dec: DecisaoRoteadorPayload| EntradaDecisao {
        item: item_id,
        ok: true,
        adiado: false,
        volta: None,
        erro: None,
        duracao_ms: i64::try_from(inicio_t.elapsed().as_millis()).ok(),
        decisao: Some(dec),
    };

    let entrada_dec = if let Some(dec) = res_jev.decisao {
        decidido(payload_da_decisao_jev(dec))
    } else if modo_palpite && let Some(pal) = palpite_jev.clone() {
        decidido(payload_da_decisao_jev(pal))
    } else {
        // A escada: o modelo da pessoa e a reserva (opus numa conta do time). Qualquer falha do
        // degrau desce para o próximo; se nenhum servir, o melhor palpite do JEV ou a conversa
        // nova direta, nunca uma continuação sem certeza.
        let mut decidido_llm: Option<DecisaoRoteadorPayload> = None;
        let mut falhas: Vec<String> = Vec::new();
        if let Some(llm) = porta
            && escada_entra_apos_jev(modo_palpite, &res_jev.estado)
        {
            let prompt_txt = montar_pedido(&EntradaMontarPedido {
                texto: item.texto.clone(),
                candidatas: cand_prompt,
                anexos: anexos_prompt,
                funcionarios: funcs_prompt.clone(),
                agora,
            });
            let esquema = esquema_decisao();
            for modelo_llm in escada_modelos_roteador(&pes.modelo) {
                let pedido_llm = PedidoRoteadorLlm {
                    sistema: SISTEMA_ROTEADOR.to_owned(),
                    prompt: prompt_txt.clone(),
                    esquema: esquema.clone(),
                    modelo: modelo_llm.clone(),
                    esforco: pes.esforco.clone(),
                    email: email.clone(),
                    area_trabalho: area_ef.clone(),
                };
                let res_llm =
                    tokio::time::timeout(PRAZO_ROTEADOR_LLM, llm.decidir(&pedido_llm)).await;
                match res_llm {
                    Ok(Ok(saida)) => match ler_decisao(&saida) {
                        Ok(dec) => {
                            let quem = quem_decidiu_saida(&saida, &modelo_llm);
                            decidido_llm = Some(DecisaoRoteadorPayload {
                                destino: dec.destino,
                                conversa: dec.conversa,
                                area: dec.area,
                                titulo: dec.titulo,
                                motivo: motivo_com_quem(&quem, &dec.motivo),
                                funcionario_slug: dec.funcionario_slug,
                                especialidade: dec.especialidade,
                                colega_secundario: None,
                            });
                            break;
                        }
                        Err(e) => falhas.push(format!("{modelo_llm}: {}", e.mensagem)),
                    },
                    Ok(Err(ErroRoteadorLlm::Adiado(m) | ErroRoteadorLlm::Permanente(m))) => {
                        falhas.push(m);
                    }
                    Err(_) => falhas.push(format!(
                        "{modelo_llm}: não respondeu em {} s",
                        PRAZO_ROTEADOR_LLM.as_secs()
                    )),
                }
            }
        }
        if !falhas.is_empty() {
            // Só o degrau e o motivo (nunca o pedido): quem administra vê por que a reserva
            // não serviu (ex.: versão da CLI fora da prova, conta sem cota).
            util::registrar(&corta_espacos(
                &format!("roteador: item {item_id}: {}", falhas.join("; ")),
                400,
            ));
        }
        if let Some(d) = decidido_llm {
            decidido(d)
        } else if let Some(pal) = palpite_jev {
            decidido(payload_da_decisao_jev(pal))
        } else {
            let motivo = if modo_palpite && res_jev.estado == "indeciso" {
                "JEV, palpite (sem palpite claro): na dúvida, conversa nova.".to_owned()
            } else {
                motivo_com_quem(
                    "sem modelo",
                    &format!(
                        "conversa nova direta ({}).",
                        motivo_sem_modelo(&res_jev.estado, porta.is_some(), falhas.len())
                    ),
                )
            };
            let area_dest = if let Some(ref sl) = fixo_slug {
                let st = funcs_jev
                    .iter()
                    .find(|f| f.slug == *sl)
                    .and_then(|f| f.startup_slug.as_deref())
                    .unwrap_or("empresa");
                format!("{st}/{sl}")
            } else if item.origem == "rotina" {
                "rotina/geral".to_owned()
            } else {
                "geral/manual".to_owned()
            };
            let titulo_dest = if let Some(ref sl) = fixo_slug {
                format!("@{sl} · {}", corta_espacos(&item.texto, 48))
            } else {
                corta_espacos(&item.texto, 58)
            };
            decidido(DecisaoRoteadorPayload {
                destino: "nova".to_owned(),
                conversa: None,
                area: area_dest,
                titulo: titulo_dest,
                motivo,
                funcionario_slug: fixo_slug,
                especialidade: None,
                colega_secundario: None,
            })
        }
    };

    // Sinal de vida a cada pedido: um passo longo não vira "sem pulso recente" na tela.
    nucleo.registrar_passo_roteador(
        agora.saturating_add(i64::try_from(inicio_roteamento.elapsed().as_millis()).unwrap_or(0)),
    );
    if let Err(e) = regras.aplicar_decisao(pes, &entrada_dec, agora).await {
        out.erros_log.push(format!(
            "caixa aplicar_decisao item {item_id}: {}",
            e.mensagem
        ));
        return out;
    }
    if let Ok(atual) = regras.um_item(&email, item_id).await {
        match atual.estado.as_str() {
            "decidido" => {
                out.roteados += 1;
                nucleo.limpar_backoff_item(item_id);
                nucleo.emitir_aviso_orq(
                    "item.decidido",
                    &area_ef,
                    Some(email.clone()),
                    json!({
                        "item_id": item_id,
                        "conversa_id": atual.conversa_id,
                        "destino": atual.destino,
                        "area": atual.area,
                        "quem": atual.quem,
                    }),
                );
                // Acorda o entregador dedicado na hora sem esperar o fim da onda de roteamento.
                nucleo.cutucar_entrega_caixa();
            }
            "erro" => {
                out.erros += 1;
                nucleo.limpar_backoff_item(item_id);
                nucleo.emitir_aviso_orq(
                    "item.erro",
                    &area_ef,
                    Some(email.clone()),
                    json!({
                        "item_id": item_id,
                        "erro": atual.erro,
                    }),
                );
            }
            _ => {}
        }
    }
    out
}

async fn vincular_sessao_conversa_caixa(
    pool: &sqlx::SqlitePool,
    conv_id: i64,
    email: &str,
    sessao: &str,
    agente: Option<&str>,
    cwd: Option<&str>,
    agora: i64,
) -> Result<(), sqlx::Error> {
    if !sessao.trim().is_empty() {
        sqlx::query(
            "UPDATE conversas \
                SET sessao = ?1, \
                    agente = COALESCE(NULLIF(?2, ''), agente), \
                    cwd = COALESCE(NULLIF(?3, ''), cwd), \
                    estado = 'ativa', \
                    rodando = 1, \
                    rodando_desde = ?4, \
                    ultima_atividade = ?4, \
                    atualizado_em = ?4 \
              WHERE id = ?5 AND email = ?6",
        )
        .bind(sessao)
        .bind(agente.unwrap_or(""))
        .bind(cwd.unwrap_or(""))
        .bind(agora)
        .bind(conv_id)
        .bind(email)
        .execute(pool)
        .await?;
    } else {
        // Entrega via PC pareado (`pc:<id>`): não grava pseudo-sessão em `conversas.sessao` nem
        // trava `rodando = 1` (o retorno volta pela `conversa_id` via `desktop`).
        sqlx::query(
            "UPDATE conversas \
                SET agente = COALESCE(NULLIF(?1, ''), agente), \
                    cwd = COALESCE(NULLIF(?2, ''), cwd), \
                    estado = 'ativa', \
                    rodando = 0, \
                    ultima_atividade = ?3, \
                    atualizado_em = ?3 \
              WHERE id = ?4 AND email = ?5",
        )
        .bind(agente.unwrap_or(""))
        .bind(cwd.unwrap_or(""))
        .bind(agora)
        .bind(conv_id)
        .bind(email)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// R2: se o item que terminou em `erro` na Caixa veio de uma `rotina_agente`, propaga a
/// falha para `agenda_execucoes_hist` + disjuntor e arquiva eventual conversa `nascendo` sem sessão.
async fn notificar_falha_rotina_item(
    nucleo: &NucleoDominio,
    item_id: i64,
    motivo: &str,
    agora_ms: i64,
) {
    if let Err(e) =
        crate::c6_executor::registrar_falha_item_rotina(nucleo, item_id, motivo, agora_ms / 1000)
            .await
    {
        crate::util::registrar(&format!(
            "nucleo_passo: falha ao propagar erro do item {item_id} para a rotina: {e}"
        ));
    }
}

struct CtxFalhaEntregaCaixa<'a> {
    nucleo: &'a NucleoDominio,
    regras: &'a nucleo_regras::regras::ServicoRegras,
    pessoa: &'a PessoaAgenda,
    item_id: i64,
    conv_id: i64,
    area_ef: &'a str,
    email: &'a str,
    agora: i64,
}

async fn tratar_falha_passageira_entrega_caixa(
    ctx: &CtxFalhaEntregaCaixa<'_>,
    motivo: &str,
) -> bool {
    if let Some((_tentativas, _proximo_em, mudou)) =
        ctx.nucleo
            .registrar_falha_entrega_caixa(ctx.item_id, ctx.agora, motivo)
    {
        let _ = ctx
            .regras
            .entrega_voltou(ctx.pessoa, ctx.item_id, motivo, ctx.agora)
            .await;
        if mudou {
            ctx.nucleo.emitir_aviso_orq(
                "item.erro",
                ctx.area_ef,
                Some(ctx.email.to_owned()),
                json!({
                    "item_id": ctx.item_id,
                    "conversa_id": ctx.conv_id,
                    "erro": motivo,
                    "passageiro": true,
                }),
            );
        }
        false
    } else {
        let msg_final = format!(
            "Desistiu após {MAX_TENTATIVAS_ENTREGA_CAIXA} tentativas automáticas: {motivo}"
        );
        let _ = ctx
            .regras
            .falhar_entrega(ctx.pessoa, ctx.item_id, &msg_final, ctx.agora)
            .await;
        notificar_falha_rotina_item(ctx.nucleo, ctx.item_id, &msg_final, ctx.agora).await;
        ctx.nucleo.emitir_aviso_orq(
            "item.erro",
            ctx.area_ef,
            Some(ctx.email.to_owned()),
            json!({
                "item_id": ctx.item_id,
                "conversa_id": ctx.conv_id,
                "erro": msg_final,
                "passageiro": false,
            }),
        );
        true
    }
}

async fn drenar_caixa_decididos(nucleo: &NucleoDominio, agora: i64, rel: &mut RelatorioPasso) {
    // 0. Recupera itens órfãos presos em `entregando` entre 5 min e 15 min, SOMENTE para pessoas
    //    com `entrega_servidor = 1` (não reentrega itens legados antigos nem interfere em clientes
    //    externos que entregam via API com `entrega_servidor = 0`).
    let recuperados: Vec<i64> = match sqlx::query_scalar::<_, i64>(
        "UPDATE itens \
            SET estado = 'decidido' \
          WHERE estado = 'entregando' \
            AND COALESCE(decidido_em, criado_em) <= ?1 \
            AND COALESCE(decidido_em, criado_em) >= ?2 \
            AND EXISTS ( \
                SELECT 1 FROM pessoas p \
                 WHERE p.email = itens.email AND p.entrega_servidor = 1 \
            ) \
          RETURNING id",
    )
    .bind(agora.saturating_sub(RECUPERAR_ENTREGANDO_MS))
    .bind(agora.saturating_sub(RECENTE_CAIXA_MS))
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            rel.erros
                .push(format!("caixa recuperar 'entregando' órfão: {e}"));
            Vec::new()
        }
    };
    rel.caixa_entregando_recuperados = u64::try_from(recuperados.len()).unwrap_or(u64::MAX);

    // 0b. O que saiu da janela de 15 min não volta para a fila do servidor (R2): no
    //     oráculo a tela entregava pela ponte; aqui a tela só tem "Rotear de novo", que recusa
    //     `decidido` e `entregando`. Sem isto, o item ficava mudo para sempre (serviço 16 min
    //     fora, entrega que caiu no meio). Em `erro`, o botão volta. O passo é uma tarefa só,
    //     então nenhuma entrega dele está em curso aqui.
    match nucleo.regras_vivas().await {
        Ok(regras) => match regras.expirar_entregas_fora_da_janela(agora).await {
            Ok(expirados) => {
                for exp in expirados {
                    rel.caixa_erros += 1;
                    rel.caixa_expirados += 1;
                    nucleo.limpar_backoff_item(exp.item_id);
                    notificar_falha_rotina_item(nucleo, exp.item_id, &exp.erro, agora).await;
                    let area_aviso = if exp.area_trabalho.trim().is_empty() {
                        nucleo.area_casa.clone()
                    } else {
                        exp.area_trabalho.trim().to_owned()
                    };
                    nucleo.emitir_aviso_orq(
                        "item.erro",
                        &area_aviso,
                        Some(exp.email.clone()),
                        json!({
                            "item_id": exp.item_id,
                            "erro": exp.erro,
                        }),
                    );
                }
            }
            Err(e) => rel
                .erros
                .push(format!("caixa expirar fora da janela: {}", e.mensagem)),
        },
        Err(e) => rel
            .erros
            .push(format!("caixa regras_vivas (expirar): {}", e.mensagem)),
    }

    let entregador_srv = nucleo
        .vinculo_servidores
        .get()
        .and_then(std::sync::Weak::upgrade)
        .map(|srv| EntregadorCaixaSrv {
            srv,
            nucleo_pool: nucleo.pool_nucleo().clone(),
        });
    let entregador: &dyn EntregadorItemCaixa = if let Some(ref custom) = nucleo.entregador_caixa {
        custom.as_ref()
    } else if let Some(ref srv_ent) = entregador_srv {
        srv_ent
    } else {
        return;
    };

    let regras = match nucleo.regras_vivas().await {
        Ok(r) => r,
        Err(e) => {
            rel.erros
                .push(format!("caixa regras_vivas (entregar): {}", e.mensagem));
            return;
        }
    };

    // Fila por pessoa com janela de recência (`RECENTE_MS = 15 min`) e `sem_destino` (`2 h`),
    // usando a regra oficial já portada em `ServicoRegras::fila_do_servidor`.
    let fila_pessoas = match regras.fila_do_servidor(agora).await {
        Ok(f) => f,
        Err(e) => {
            rel.erros
                .push(format!("caixa fila_do_servidor: {}", e.mensagem));
            return;
        }
    };
    if fila_pessoas.is_empty() {
        return;
    }

    let inicio_entregas = tokio::time::Instant::now();
    let mut fila_entrega: Vec<ItemDecididoPlanejado> = Vec::new();
    for fp in fila_pessoas {
        if inicio_entregas.elapsed() >= ORCAMENTO_ENTREGAS {
            break;
        }
        if fp.itens.is_empty() && fp.duvidas.is_empty() {
            continue;
        }
        let email = fp.email;
        let ident = match nucleo.areas_srv.resolver_identidade_sync(&email) {
            Ok(i) => i,
            Err(e) => {
                rel.erros
                    .push(format!("caixa identidade {email}: {}", e.mensagem));
                continue;
            }
        };
        let usuario = ident
            .usuario_dominio()
            .map(str::to_owned)
            .unwrap_or_default();
        let pessoa = Arc::new(PessoaAgenda {
            email: email.clone(),
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario,
            eh_ponte: false,
        });

        // : as respostas de dúvida vão antes dos pedidos (são curtas e destravam a conversa).
        entregar_duvidas_respondidas(&regras, entregador, &pessoa, &fp.duvidas, agora, rel).await;
        if let Ok(vencidas) = regras
            .encerrar_duvidas_respondidas_vencidas(&pessoa, agora)
            .await
            && !vencidas.is_empty()
        {
            rel.erros.push(format!(
                "caixa dúvidas vencidas (>24 h) encerradas com aviso: {:?}",
                vencidas
            ));
        }

        let mut coletados_pessoa = 0usize;
        for item_id in fp.itens {
            if coletados_pessoa >= MAX_ENTREGAS_POR_PESSOA_PASSO {
                break;
            }
            if nucleo.item_em_backoff(item_id, agora) {
                continue;
            }
            let Ok(item_atual) = regras.um_item(&email, item_id).await else {
                continue;
            };
            if item_atual.estado != "decidido" {
                continue;
            }
            let area_ef = if item_atual.area_trabalho.trim().is_empty() {
                nucleo.area_casa.clone()
            } else {
                item_atual.area_trabalho.trim().to_owned()
            };
            let origem_item = item_atual.origem.clone();
            let conversa_id = item_atual.conversa_id;
            let opcoes = match regras.opcoes_item(item_id).await {
                Ok(op) => op,
                Err(e) => {
                    rel.erros
                        .push(format!("caixa item {item_id} opções: {}", e.mensagem));
                    continue;
                }
            };
            coletados_pessoa += 1;
            fila_entrega.push(ItemDecididoPlanejado {
                pessoa: Arc::clone(&pessoa),
                item_id,
                conversa_id,
                area_ef,
                origem_item,
                opcoes,
            });
        }
    }

    // Prioriza pedidos manuais à frente de rotinas também na entrega.
    fila_entrega.sort_by_key(|c| c.origem_item == "rotina");
    let mut fila_deque: VecDeque<ItemDecididoPlanejado> = fila_entrega.into();
    let mut ondas_entregues = 0usize;
    while !fila_deque.is_empty() {
        if ondas_entregues > 0 && inicio_entregas.elapsed() >= ORCAMENTO_ENTREGAS {
            break;
        }
        // Monta uma onda com até `MAX_ENTREGAS_PARALELAS_CAIXA` itens garantindo no máximo
        // 1 item em voo por `conversa_id` (evita corrida em `sessao.enviar` / vínculo).
        let mut onda: Vec<ItemDecididoPlanejado> = Vec::with_capacity(MAX_ENTREGAS_PARALELAS_CAIXA);
        let mut convs_na_onda: HashSet<i64> = HashSet::new();
        let mut restantes: VecDeque<ItemDecididoPlanejado> = VecDeque::new();
        while let Some(cand) = fila_deque.pop_front() {
            let colide = cand
                .conversa_id
                .is_some_and(|cid| convs_na_onda.contains(&cid));
            if onda.len() < MAX_ENTREGAS_PARALELAS_CAIXA && !colide {
                if let Some(cid) = cand.conversa_id {
                    convs_na_onda.insert(cid);
                }
                onda.push(cand);
            } else {
                restantes.push_back(cand);
            }
        }
        fila_deque = restantes;
        if onda.is_empty() {
            break;
        }
        ondas_entregues += 1;
        if onda.len() == 1 {
            let Some(c) = onda.into_iter().next() else {
                break;
            };
            let res = Box::pin(entregar_um_decidido(
                nucleo,
                &regras,
                entregador,
                DecididoAEntregar {
                    pessoa: &c.pessoa,
                    item_id: c.item_id,
                    area_ef: c.area_ef,
                    origem_item: c.origem_item,
                    opcoes: c.opcoes,
                },
                agora,
            ))
            .await;
            res.acumular_em(rel);
        } else {
            let futs = onda.iter().map(|c| {
                Box::pin(entregar_um_decidido(
                    nucleo,
                    &regras,
                    entregador,
                    DecididoAEntregar {
                        pessoa: &c.pessoa,
                        item_id: c.item_id,
                        area_ef: c.area_ef.clone(),
                        origem_item: c.origem_item.clone(),
                        opcoes: c.opcoes.clone(),
                    },
                    agora,
                ))
            });
            for res in futures_util::future::join_all(futs).await {
                res.acumular_em(rel);
            }
        }
    }
}

/// Pessoas com janela do portal aberta (fluxo SSE ativo em `Srv::derrubar_area`), resolvidas
/// também para o e-mail canônico do domínio N2. Nunca segura a trava através de `.await`.
fn pessoas_com_janela_aberta(srv: &Srv, nucleo: &NucleoDominio) -> HashSet<String> {
    let pessoas_abertas: Vec<String> = {
        let m = crate::travar(&srv.derrubar_area);
        m.iter()
            .filter(|(_, tx)| tx.receiver_count() > 0)
            .map(|((p, _), _)| p.clone())
            .collect()
    };
    let mut com_janela = HashSet::with_capacity(pessoas_abertas.len() * 2);
    for p in pessoas_abertas {
        let norm = p.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            com_janela.insert(norm);
        }
        if let Ok(idt) = nucleo.areas_srv.resolver_identidade_sync(&p) {
            let em = idt.email.trim().to_ascii_lowercase();
            if !em.is_empty() {
                com_janela.insert(em);
            }
        }
    }
    com_janela
}

/// Estado em memória de um lote `@release` cuja abertura de sessão retornou `202 Accepted`
/// (ou estourou o prazo após o nó aceitar) para reconciliação idempotente nos passos seguintes.
#[derive(Debug, Clone)]
pub(crate) struct AberturaLotePendente {
    pub pessoa: PessoaAgenda,
    pub ator: Ator,
    pub area_trab: String,
    pub no_escolhido: Option<String>,
    pub chave: String,
    pub corpo_abrir: Value,
    pub agente: String,
    pub modelo: String,
    pub cwd: String,
    pub titulo: String,
    pub texto_subida: String,
    pub como_pessoa: bool,
    pub mandado_em: i64,
    pub iniciada_em: i64,
}

enum RespostaAberturaLote {
    AbertaComPedido {
        sessao: String,
        agente: String,
        cwd: Option<String>,
    },
    SessaoAbertaSemPedido {
        sessao: String,
        agente: String,
        cwd: Option<String>,
        erro: String,
        passageiro: bool,
    },
    EmAndamento(String),
    FalhaPassageira(String),
    FalhaPermanente(String),
}

struct ContextoAberturaLote<'a> {
    srv: &'a Arc<Srv>,
    nucleo: &'a NucleoDominio,
    lote_id: i64,
    pendente: AberturaLotePendente,
    eh_reconciliacao: bool,
    agora: i64,
}

fn prazo_abrir_lote(srv: &Srv) -> Duration {
    Duration::from_secs(srv.cfg.prazo_abrir_s.max(1)).saturating_add(Duration::from_secs(5))
}

fn prazo_max_abertura_lote_ms(srv: &Srv) -> i64 {
    let segs = srv.cfg.prazo_abrir_s.saturating_mul(3).max(180);
    i64::try_from(segs.saturating_mul(1_000)).unwrap_or(180_000)
}

async fn area_da_entrega(
    pool: &sqlx::SqlitePool,
    email: &str,
    entrega_id: i64,
    area_casa: &str,
) -> String {
    let raw: String = sqlx::query_scalar(
        "SELECT COALESCE(c.area_trabalho, '') \
           FROM entregas e \
           LEFT JOIN conversas c ON c.id = e.conversa_id \
          WHERE e.id = ?1 AND e.email = ?2 \
          LIMIT 1",
    )
    .bind(entrega_id)
    .bind(email)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let limpa = raw.trim();
    if limpa.is_empty() {
        area_casa.to_owned()
    } else {
        limpa.to_owned()
    }
}

async fn area_do_lote(
    pool: &sqlx::SqlitePool,
    email: &str,
    lote_id: i64,
    area_casa: &str,
) -> String {
    let raw: String = sqlx::query_scalar(
        "SELECT COALESCE(c.area_trabalho, '') \
           FROM entregas e \
           LEFT JOIN conversas c ON c.id = e.conversa_id \
          WHERE e.lote = ?1 AND e.email = ?2 \
          ORDER BY e.id ASC LIMIT 1",
    )
    .bind(lote_id)
    .bind(email)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let limpa = raw.trim();
    if limpa.is_empty() {
        area_casa.to_owned()
    } else {
        limpa.to_owned()
    }
}

/// B13: confere `primeiro_pedido` (em `resultado` ou na raiz) e `primeiro_pedido_erro` numa
/// resposta `200` de abertura de sessão. Devolve `Some((erro, passageiro))` quando o nó abriu a
/// sessão mas não aceitou/concluiu o primeiro pedido; `None` quando o pedido entrou bem.
fn avaliar_primeiro_pedido(v: &Value) -> Option<(String, bool)> {
    let res = &v["resultado"];
    let pp_err_ext = res
        .get("primeiro_pedido_erro")
        .or_else(|| v.get("primeiro_pedido_erro"))
        .filter(|e| !e.is_null());
    if let Some(err_v) = pp_err_ext {
        let msg_pp = err_v
            .get("mensagem")
            .and_then(Value::as_str)
            .or_else(|| err_v.as_str())
            .unwrap_or("O primeiro pedido falhou ao abrir a conversa.")
            .to_owned();
        let rep = err_v
            .get("pode_repetir")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return Some((msg_pp, rep));
    }
    let pp = res
        .get("primeiro_pedido")
        .or_else(|| v.get("primeiro_pedido"));
    match pp {
        None | Some(Value::Null) => Some((
            "A sessão abriu, mas o primeiro pedido não foi aceito pelo nó.".to_owned(),
            true,
        )),
        Some(Value::Object(obj)) => {
            if let Some(err_v) = obj.get("erro").filter(|e| !e.is_null()) {
                let msg_pp = err_v
                    .get("mensagem")
                    .and_then(Value::as_str)
                    .or_else(|| err_v.as_str())
                    .unwrap_or("O primeiro pedido falhou ao abrir a conversa.")
                    .to_owned();
                let rep = err_v
                    .get("pode_repetir")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                Some((msg_pp, rep))
            } else if obj.get("ok").and_then(Value::as_bool) == Some(false)
                || obj.get("situacao").and_then(Value::as_str) == Some("erro")
            {
                Some((
                    "O primeiro pedido não foi concluído na abertura.".to_owned(),
                    true,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Subida automática e despacho de entregas/lotes aprovados (`R09`/`R20`/`R21`/`R22`).
///
/// Consome os quatro campos de subida de `ServicoRegras::fila_do_servidor_com_janelas`:
/// 1. `reconciliar_lotes_em_abertura` → conclui lotes em `subindo` cujo `sessao.abrir` voltou
///    `202 Accepted` (sem reverter cegamente para `aprovada`);
/// 2. `fp.autos` → `ServicoSubida::aprovar_entrega(..., auto = true)` (respeita `sem-migracao` vs
///    `todas`, `subida_auto_em`, `ESPERA_AUTO_MS`, revisão e trava por produto);
/// 3. `fp.auto_lotes` → `ServicoSubida::aprovar_lote(..., auto = true)` (só sem migration, via
///    `@release`);
/// 4. `fp.entregas` (+ recém-aprovadas) → `mandar_subida` + envio à sessão dona (falha passageira
///    reverte via `subida_voltou`; falha permanente/`SessaoSumida` encerra em `falhou` via
///    `falhar_despacho_subida`, liberando `ocupados` do produto);
/// 5. `fp.lotes` (+ recém-aprovados) → `mandar_lote` + abertura/reuso da conversa de `@release` +
///    verificação B13 de `primeiro_pedido` + `lote_nasceu` verificado.
async fn drenar_subidas_automaticas(nucleo: &NucleoDominio, agora: i64, rel: &mut RelatorioPasso) {
    let srv = nucleo
        .vinculo_servidores
        .get()
        .and_then(std::sync::Weak::upgrade);
    if let Some(ref s) = srv {
        Box::pin(reconciliar_lotes_em_abertura(s, nucleo, agora, rel)).await;
    }
    Box::pin(expirar_aprovadas_fora_da_janela(nucleo, agora, rel)).await;

    let regras = match nucleo.regras_vivas().await {
        Ok(r) => r,
        Err(e) => {
            rel.erros
                .push(format!("subidas regras_vivas: {}", e.mensagem));
            return;
        }
    };
    let com_janela = match srv.as_deref() {
        Some(s) => pessoas_com_janela_aberta(s, nucleo),
        None => HashSet::new(),
    };
    let fila_pessoas = match regras
        .fila_do_servidor_com_janelas(agora, &com_janela)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            rel.erros
                .push(format!("subidas fila_do_servidor: {}", e.mensagem));
            return;
        }
    };
    if fila_pessoas.is_empty() {
        return;
    }

    let pool = nucleo.pool_nucleo();
    let inicio = tokio::time::Instant::now();
    'pessoas: for fp in fila_pessoas {
        if inicio.elapsed() >= ORCAMENTO_ENTREGAS {
            break;
        }
        if fp.autos.is_empty()
            && fp.auto_lotes.is_empty()
            && fp.entregas.is_empty()
            && fp.lotes.is_empty()
        {
            continue;
        }
        let email = fp.email;
        let ident = match nucleo.areas_srv.resolver_identidade_sync(&email) {
            Ok(i) => i,
            Err(e) => {
                rel.erros
                    .push(format!("subidas identidade {email}: {}", e.mensagem));
                continue;
            }
        };
        let usuario = ident
            .usuario_dominio()
            .map(str::to_owned)
            .unwrap_or_default();
        let pessoa = PessoaAgenda {
            email: email.clone(),
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario,
            eh_ponte: false,
        };

        let mut entregas_mandar = fp.entregas;
        let mut entregas_vistas: HashSet<i64> = entregas_mandar.iter().copied().collect();
        for eid in fp.autos {
            match nucleo
                .subida
                .aprovar_entrega(&pessoa, eid, true, agora)
                .await
            {
                Ok(()) => {
                    rel.subidas_auto_aprovadas += 1;
                    let area_av = area_da_entrega(pool, &email, eid, &nucleo.area_casa).await;
                    nucleo.emitir_aviso_orq(
                        "entrega.aprovada",
                        &area_av,
                        Some(email.clone()),
                        json!({ "entrega_id": eid, "auto": true }),
                    );
                    if entregas_vistas.insert(eid) {
                        entregas_mandar.push(eid);
                    }
                }
                Err(e) if e.status == 409 => {}
                Err(e) => rel
                    .erros
                    .push(format!("subida auto entrega {eid}: {}", e.mensagem)),
            }
        }

        let mut lotes_mandar = fp.lotes;
        let mut lotes_vistos: HashSet<i64> = lotes_mandar.iter().copied().collect();
        for ids in fp.auto_lotes {
            let ent = EntradaAprovarLote {
                entregas: ids.clone(),
                auto: true,
            };
            match nucleo.subida.aprovar_lote(&pessoa, &ent, agora).await {
                Ok(lote_id) => {
                    rel.subidas_auto_lotes_aprovados += 1;
                    let area_av = area_do_lote(pool, &email, lote_id, &nucleo.area_casa).await;
                    nucleo.emitir_aviso_orq(
                        "lote.aprovado",
                        &area_av,
                        Some(email.clone()),
                        json!({ "lote_id": lote_id, "entregas": ids, "auto": true }),
                    );
                    if lotes_vistos.insert(lote_id) {
                        lotes_mandar.push(lote_id);
                    }
                }
                Err(e) if e.status == 409 => {}
                Err(e) => rel
                    .erros
                    .push(format!("subida auto lote {ids:?}: {}", e.mensagem)),
            }
        }

        let Some(ref s) = srv else {
            continue;
        };
        let prazo_envio = Duration::from_secs(s.cfg.prazo_comando_s / 2)
            .clamp(Duration::from_secs(5), PRAZO_ENTREGA_CAIXA);

        for eid in entregas_mandar
            .into_iter()
            .take(MAX_ENTREGAS_POR_PESSOA_PASSO)
        {
            if inicio.elapsed() >= ORCAMENTO_ENTREGAS {
                break 'pessoas;
            }
            let ordem = match nucleo
                .subida
                .mandar_subida(&pessoa, eid, false, agora)
                .await
            {
                Ok(o) => o,
                Err(e) if e.status == 409 => continue,
                Err(e) => {
                    rel.erros
                        .push(format!("subida mandar entrega {eid}: {}", e.mensagem));
                    continue;
                }
            };
            let area_av = area_da_entrega(pool, &email, eid, &nucleo.area_casa).await;
            let corpo = json!({
                "texto": ordem.texto,
                "origem": if ordem.como_pessoa { "pessoa" } else { "aplicativo" },
            });
            let chave = format!(
                "subida-entrega-{eid}-{}",
                &util::sha256_hex(ordem.texto.as_bytes())[..16]
            );
            let res = tokio::time::timeout(
                prazo_envio,
                mandar_na_sessao_existente(
                    s,
                    nucleo,
                    &email,
                    &ordem.sessao,
                    &corpo,
                    &chave,
                    ordem.como_pessoa,
                    FilaParada::Recusa,
                ),
            )
            .await;
            match res {
                Ok(ResultadoDespachoCaixa::Entregue { .. }) => {
                    nucleo.limpar_erro_despacho_entrega(eid);
                    rel.subidas_mandadas += 1;
                    nucleo.emitir_aviso_orq(
                        "entrega.subindo",
                        &area_av,
                        Some(email.clone()),
                        json!({ "entrega_id": eid }),
                    );
                }
                Ok(
                    ResultadoDespachoCaixa::SessaoSumida(m)
                    | ResultadoDespachoCaixa::Permanente(m)
                    | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                        erro: m,
                        passageiro: false,
                        ..
                    },
                ) => {
                    // Falha permanente: encerra em `falhou` pelo domínio para liberar `ocupados`
                    // do produto, registrar motivo claro e impedir retry infinito no mesmo SHA.
                    nucleo.limpar_erro_despacho_entrega(eid);
                    match nucleo
                        .subida
                        .falhar_despacho_subida(&pessoa, eid, &m, agora)
                        .await
                    {
                        Ok(true) => {
                            rel.subidas_falhas += 1;
                            nucleo.emitir_aviso_orq(
                                "entrega.falhou",
                                &area_av,
                                Some(email.clone()),
                                json!({ "entrega_id": eid, "erro": m }),
                            );
                        }
                        Ok(false) => {}
                        Err(e) => rel.erros.push(format!(
                            "subida entrega {eid} falhou ao encerrar em falhou: {}",
                            e.mensagem
                        )),
                    }
                    rel.erros.push(format!(
                        "subida entrega {eid} recusada permanentemente na sessão {}: {m}",
                        ordem.sessao
                    ));
                }
                Ok(
                    ResultadoDespachoCaixa::Passageiro(m)
                    | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                        erro: m,
                        passageiro: true,
                        ..
                    },
                ) => {
                    nucleo.anotar_erro_despacho_entrega(eid, &m);
                    let _ = nucleo.subida.subida_voltou(&pessoa, eid, agora).await;
                    rel.erros.push(format!(
                        "subida entrega {eid} não chegou à sessão {}: {m}",
                        ordem.sessao
                    ));
                }
                Err(_) => {
                    nucleo.anotar_erro_despacho_entrega(
                        eid,
                        "envio da ordem de subida passou do prazo",
                    );
                    let _ = nucleo.subida.subida_voltou(&pessoa, eid, agora).await;
                    rel.erros.push(format!(
                        "subida entrega {eid} passou do prazo ao mandar à sessão {}",
                        ordem.sessao
                    ));
                }
            }
        }

        for lote_id in lotes_mandar.into_iter().take(MAX_ENTREGAS_POR_PESSOA_PASSO) {
            if inicio.elapsed() >= ORCAMENTO_ENTREGAS {
                break 'pessoas;
            }
            let ordem = match nucleo
                .subida
                .mandar_lote(&pessoa, lote_id, false, agora)
                .await
            {
                Ok(o) => o,
                Err(e) if e.status == 409 => continue,
                Err(e) => {
                    rel.erros
                        .push(format!("subida mandar lote {lote_id}: {}", e.mensagem));
                    continue;
                }
            };
            Box::pin(despachar_lote_release(
                s, nucleo, &pessoa, lote_id, &ordem, agora, rel,
            ))
            .await;
        }
    }
}

/// Reconcilia lotes em `subindo` com `lotes.sessao` ainda vazia (tipicamente após `202 Accepted`
/// na abertura da conversa de `@release`), usando a mesma `Idempotency-Key` para vincular
/// `lote_nasceu` assim que o nó concluir — sem nunca reverter cegamente para `aprovada`.
async fn reconciliar_lotes_em_abertura(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let pendentes: Vec<(i64, AberturaLotePendente)> = {
        let mapa = nucleo
            .lotes_abertura_pendente
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        mapa.iter().map(|(id, p)| (*id, p.clone())).collect()
    };
    let pool = nucleo.pool_nucleo();
    let prazo_max_ms = prazo_max_abertura_lote_ms(srv);

    for (lote_id, pend) in pendentes {
        let estado_lote: Option<(String, i64)> = sqlx::query_as(
            "SELECT COALESCE(l.sessao, ''), \
                    (SELECT COUNT(*) FROM entregas e \
                      WHERE e.lote = l.id AND e.email = l.email AND e.estado = 'subindo') \
               FROM lotes l \
              WHERE l.id = ?1 AND l.email = ?2 \
              LIMIT 1",
        )
        .bind(lote_id)
        .bind(&pend.pessoa.email)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        match estado_lote {
            Some((sess, n_subindo)) if sess.trim().is_empty() && n_subindo > 0 => {}
            _ => {
                nucleo
                    .lotes_abertura_pendente
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&lote_id);
                continue;
            }
        }

        let resp = executar_abertura_lote_http(srv, &pend).await;
        let ctx = ContextoAberturaLote {
            srv,
            nucleo,
            lote_id,
            pendente: pend,
            eh_reconciliacao: true,
            agora,
        };
        Box::pin(aplicar_resultado_abertura_lote(ctx, resp, rel)).await;
    }

    // Lotes órfãos em `subindo` sem `sessao` que sobreviveram a um restart além do prazo máximo:
    // encerra em `falhou` para liberar `ocupados` do produto.
    let orfaos: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT l.id, l.email, l.mandado_em \
           FROM lotes l \
          WHERE COALESCE(l.sessao, '') = '' \
            AND l.mandado_em IS NOT NULL \
            AND l.mandado_em <= ?1 \
            AND EXISTS (SELECT 1 FROM entregas e \
                         WHERE e.lote = l.id AND e.email = l.email AND e.estado = 'subindo') \
          ORDER BY l.id ASC LIMIT 16",
    )
    .bind(agora.saturating_sub(prazo_max_ms))
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for (lote_id, email, _mandado_em) in orfaos {
        let ainda_em_memoria = nucleo
            .lotes_abertura_pendente
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&lote_id);
        if ainda_em_memoria {
            continue;
        }
        let Ok(ident) = nucleo.areas_srv.resolver_identidade_sync(&email) else {
            continue;
        };
        let pessoa = PessoaAgenda {
            email: email.clone(),
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario: ident
                .usuario_dominio()
                .map(str::to_owned)
                .unwrap_or_default(),
            eh_ponte: false,
        };
        let area_av = area_do_lote(pool, &email, lote_id, &nucleo.area_casa).await;
        let motivo = "A abertura da conversa @release não concluiu dentro do prazo e ficou sem sessão vinculada.";
        if let Ok(ids) = nucleo
            .subida
            .falhar_despacho_lote(&pessoa, lote_id, motivo, agora)
            .await
            && !ids.is_empty()
        {
            rel.subidas_falhas += ids.len();
            nucleo.emitir_aviso_orq(
                "lote.falhou",
                &area_av,
                Some(email),
                json!({ "lote_id": lote_id, "entregas": ids, "erro": motivo }),
            );
            rel.erros
                .push(format!("subida lote {lote_id} expirou sem sessão @release"));
        }
    }
}

/// Encerra em `falhou` lotes e entregas individuais em `estado = 'aprovada'` que já saíram da
/// janela `RECENTE_MS` (15 min) lida por `ServicoRegras::fila_do_servidor_com_janelas`.
///
/// Sem esta limpeza, uma falha passageira prolongada (ex.: conta em limite/cota esgotada) que
/// reverte para `aprovada` por mais de 15 min deixa a entrega invisível para a fila do servidor,
/// mas mantendo `ocupados` do produto travado indefinidamente.
async fn expirar_aprovadas_fora_da_janela(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let pool = nucleo.pool_nucleo();
    let limite = agora.saturating_sub(RECENTE_MS);

    let lotes_orfaos: Vec<(i64, String)> = sqlx::query_as(
        "SELECT l.id, l.email \
           FROM lotes l \
          INNER JOIN pessoas p ON p.email = l.email AND p.entrega_servidor = 1 \
          WHERE EXISTS (SELECT 1 FROM entregas e \
                         WHERE e.lote = l.id AND e.email = l.email \
                           AND e.estado = 'aprovada' \
                           AND COALESCE(e.aprovada_em, e.atualizado_em) < ?1) \
            AND NOT EXISTS (SELECT 1 FROM entregas e2 \
                             WHERE e2.lote = l.id AND e2.email = l.email \
                               AND e2.estado = 'subindo') \
          ORDER BY l.id ASC LIMIT 16",
    )
    .bind(limite)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for (lote_id, email) in lotes_orfaos {
        let ainda_em_memoria = nucleo
            .lotes_abertura_pendente
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&lote_id);
        if ainda_em_memoria {
            continue;
        }
        let Ok(ident) = nucleo.areas_srv.resolver_identidade_sync(&email) else {
            continue;
        };
        let pessoa = PessoaAgenda {
            email: email.clone(),
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario: ident
                .usuario_dominio()
                .map(str::to_owned)
                .unwrap_or_default(),
            eh_ponte: false,
        };
        let area_av = area_do_lote(pool, &email, lote_id, &nucleo.area_casa).await;
        let ultimo_erro = nucleo.limpar_erro_despacho_lote(lote_id);
        let motivo = match ultimo_erro {
            Some(ref err) if !err.trim().is_empty() => format!(
                "A subida aprovada não conseguiu ser despachada em 15 min e foi encerrada para liberar o produto (último motivo: {}).",
                err.trim()
            ),
            _ => "A subida aprovada não conseguiu ser despachada em 15 min e foi encerrada para liberar o produto.".to_owned(),
        };
        match nucleo
            .subida
            .falhar_despacho_lote(&pessoa, lote_id, &motivo, agora)
            .await
        {
            Ok(ids) if !ids.is_empty() => {
                rel.subidas_falhas += ids.len();
                nucleo.emitir_aviso_orq(
                    "lote.falhou",
                    &area_av,
                    Some(email),
                    json!({ "lote_id": lote_id, "entregas": ids, "erro": motivo }),
                );
                rel.erros.push(format!(
                    "subida lote {lote_id} expirou em aprovada sem despacho"
                ));
            }
            Ok(_) => {}
            Err(e) => rel.erros.push(format!(
                "subida lote {lote_id} falhou ao expirar aprovada: {}",
                e.mensagem
            )),
        }
    }

    let entregas_orfas: Vec<(i64, String)> = sqlx::query_as(
        "SELECT e.id, e.email \
           FROM entregas e \
          INNER JOIN pessoas p ON p.email = e.email AND p.entrega_servidor = 1 \
          WHERE e.estado = 'aprovada' \
            AND e.lote IS NULL \
            AND COALESCE(e.aprovada_em, e.atualizado_em) < ?1 \
          ORDER BY e.id ASC LIMIT 16",
    )
    .bind(limite)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for (eid, email) in entregas_orfas {
        let Ok(ident) = nucleo.areas_srv.resolver_identidade_sync(&email) else {
            continue;
        };
        let pessoa = PessoaAgenda {
            email: email.clone(),
            nome: String::new(),
            via: "servidor".to_owned(),
            usuario: ident
                .usuario_dominio()
                .map(str::to_owned)
                .unwrap_or_default(),
            eh_ponte: false,
        };
        let area_av = area_da_entrega(pool, &email, eid, &nucleo.area_casa).await;
        let ultimo_erro = nucleo.limpar_erro_despacho_entrega(eid);
        let motivo = match ultimo_erro {
            Some(ref err) if !err.trim().is_empty() => format!(
                "A subida aprovada não conseguiu ser despachada em 15 min e foi encerrada para liberar o produto (último motivo: {}).",
                err.trim()
            ),
            _ => "A subida aprovada não conseguiu ser despachada em 15 min e foi encerrada para liberar o produto.".to_owned(),
        };
        match nucleo
            .subida
            .falhar_despacho_subida(&pessoa, eid, &motivo, agora)
            .await
        {
            Ok(true) => {
                rel.subidas_falhas += 1;
                nucleo.emitir_aviso_orq(
                    "entrega.falhou",
                    &area_av,
                    Some(email),
                    json!({ "entrega_id": eid, "erro": motivo }),
                );
                rel.erros.push(format!(
                    "subida entrega {eid} expirou em aprovada sem despacho"
                ));
            }
            Ok(false) => {}
            Err(e) => rel.erros.push(format!(
                "subida entrega {eid} falhou ao expirar aprovada: {}",
                e.mensagem
            )),
        }
    }
}

/// Despacha um lote já marcado `subindo` para `@release`: reutiliza `lotes.sessao` se já houver
/// conversa aberta (ex.: reenvio após falha passageira do `primeiro_pedido`), ou abre sessão nova
/// com prazo compatível com `prazo_abrir_s`, validação B13 de `primeiro_pedido` e tratamento de
/// `202 Accepted` / erro de `lote_nasceu`.
async fn despachar_lote_release(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    pessoa: &PessoaAgenda,
    lote_id: i64,
    ordem: &OrdemSubidaLote,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let pool = nucleo.pool_nucleo();
    let area_trab = area_do_lote(pool, &pessoa.email, lote_id, &nucleo.area_casa).await;

    // Se o lote já tem `sessao` vinculada (ex.: sessão abriu em passo anterior mas o envio do
    // pedido falhou de forma passageira), reenvia na mesma conversa em vez de abrir outra.
    let sessao_ja: String = sqlx::query_scalar(
        "SELECT COALESCE(sessao, '') FROM lotes WHERE id = ?1 AND email = ?2 LIMIT 1",
    )
    .bind(lote_id)
    .bind(&pessoa.email)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    if util::id_valido(sessao_ja.trim()) {
        let sessao_existente = sessao_ja.trim().to_owned();
        let corpo = json!({
            "texto": ordem.texto,
            "origem": if ordem.como_pessoa { "pessoa" } else { "aplicativo" },
        });
        let chave = format!(
            "subida-lote-pp-{lote_id}-{}",
            &util::sha256_hex(ordem.texto.as_bytes())[..16]
        );
        let prazo_envio = Duration::from_secs(srv.cfg.prazo_comando_s / 2)
            .clamp(Duration::from_secs(5), PRAZO_ENTREGA_CAIXA);
        let res = tokio::time::timeout(
            prazo_envio,
            mandar_na_sessao_existente(
                srv,
                nucleo,
                &pessoa.email,
                &sessao_existente,
                &corpo,
                &chave,
                ordem.como_pessoa,
                FilaParada::Recusa,
            ),
        )
        .await;
        match res {
            Ok(ResultadoDespachoCaixa::Entregue { .. }) => {
                nucleo.limpar_erro_despacho_lote(lote_id);
                rel.subidas_lotes_mandados += 1;
                nucleo.emitir_aviso_orq(
                    "lote.subindo",
                    &area_trab,
                    Some(pessoa.email.clone()),
                    json!({ "lote_id": lote_id, "sessao": sessao_existente }),
                );
            }
            Ok(
                ResultadoDespachoCaixa::SessaoSumida(m)
                | ResultadoDespachoCaixa::Permanente(m)
                | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                    erro: m,
                    passageiro: false,
                    ..
                },
            ) => {
                falhar_lote_e_avisar(nucleo, pessoa, lote_id, &area_trab, &m, agora, rel).await;
            }
            Ok(
                ResultadoDespachoCaixa::Passageiro(m)
                | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                    erro: m,
                    passageiro: true,
                    ..
                },
            ) => {
                nucleo.anotar_erro_despacho_lote(lote_id, &m);
                let _ = nucleo
                    .subida
                    .reverter_lote_aprovada(pessoa, lote_id, agora, agora)
                    .await;
                rel.erros.push(format!(
                    "subida lote {lote_id} não chegou à sessão @release {sessao_existente}: {m}"
                ));
            }
            Err(_) => {
                nucleo.anotar_erro_despacho_lote(
                    lote_id,
                    "reenvio da ordem de subida passou do prazo",
                );
                let _ = nucleo
                    .subida
                    .reverter_lote_aprovada(pessoa, lote_id, agora, agora)
                    .await;
                rel.erros.push(format!(
                    "subida lote {lote_id} passou do prazo ao reenviar à sessão @release {sessao_existente}"
                ));
            }
        }
        return;
    }

    let mut agente = ordem.agente.trim().to_owned();
    let mut modelo = ordem.modelo.trim().to_owned();
    let mut esforco = ordem.esforco.trim().to_owned();
    if agente.is_empty()
        && let Some(fid) = ordem.funcionario_id
        && let Ok(Some(row)) = sqlx::query(
            "SELECT papel, especialidade, modo_modelo, harness, modelo, esforco, conta, \
                    fallback_harness, fallback_modelo \
               FROM funcionarios WHERE id = ?1 LIMIT 1",
        )
        .bind(fid)
        .fetch_optional(pool)
        .await
    {
        use nucleo_equipe::benchmarks::{
            EntradaRanking, FuncionarioModeloRef, OpcoesResolverModelo, PerfilBenchmark,
            agentes_com_conta, harness_sem_conta, limitados_das_contas, resolver_modelo,
        };
        let func_ref = FuncionarioModeloRef {
            papel: row.try_get("papel").unwrap_or_default(),
            especialidade: row.try_get("especialidade").unwrap_or_default(),
            modo_modelo: row.try_get("modo_modelo").unwrap_or_default(),
            harness: row.try_get("harness").unwrap_or_default(),
            modelo: row.try_get("modelo").unwrap_or_default(),
            esforco: row.try_get("esforco").unwrap_or_default(),
            conta: row.try_get("conta").unwrap_or_default(),
            fallback_harness: row.try_get("fallback_harness").unwrap_or_default(),
            fallback_modelo: row.try_get("fallback_modelo").unwrap_or_default(),
        };
        let mut rankings: HashMap<String, Vec<EntradaRanking>> = HashMap::new();
        if let Ok(b_rows) = sqlx::query("SELECT especialidade, ranking FROM benchmarks")
            .fetch_all(pool)
            .await
        {
            for br in b_rows {
                let esp: String = br.try_get("especialidade").unwrap_or_default();
                let rk_str: String = br.try_get("ranking").unwrap_or_default();
                let rk: Vec<EntradaRanking> = serde_json::from_str(&rk_str).unwrap_or_default();
                rankings.insert(esp, rk);
            }
        }
        let perfil_val: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = 'perfil_benchmark'")
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        let perfil = if perfil_val.as_deref() == Some("custo_beneficio") {
            PerfilBenchmark::CustoBeneficio
        } else {
            PerfilBenchmark::Desempenho
        };
        let com_conta = agentes_com_conta(pool).await;
        let mut limitados = harness_sem_conta(&com_conta, &func_ref, &rankings);
        limitados.extend(limitados_das_contas(pool, &pessoa.email, agora).await);
        if let Ok(ident_lim) = nucleo.areas_srv.resolver_identidade_sync(&pessoa.email) {
            limitados.extend(
                crate::reserva_modelos::modelos_ausentes_no_ranking(
                    pool,
                    &ident_lim.pessoa_casca,
                    None,
                    &func_ref,
                    &rankings,
                )
                .await,
            );
        }
        let res = resolver_modelo(
            &func_ref,
            &rankings,
            &OpcoesResolverModelo {
                perfil,
                limitados: Some(&limitados),
                ..Default::default()
            },
        );
        if !res.harness.trim().is_empty() {
            agente = res.harness.trim().to_owned();
        }
        if modelo.is_empty() && !res.modelo.trim().is_empty() {
            modelo = res.modelo.trim().to_owned();
        }
        if esforco.is_empty() && !res.esforco.trim().is_empty() {
            esforco = res.esforco.trim().to_owned();
        }
    }
    if agente.is_empty() {
        agente = "claude".to_owned();
    }

    let mut cwd = ordem.cwd.trim().to_owned();
    if cwd.is_empty() {
        cwd = sqlx::query_scalar::<_, String>("SELECT caminho FROM areas WHERE id = ?1 LIMIT 1")
            .bind(&area_trab)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                nucleo
                    .areas
                    .iter()
                    .find(|a| a.id == area_trab)
                    .map(|a| a.caminho.clone())
            })
            .unwrap_or_default();
    }

    let ident = match nucleo.areas_srv.resolver_identidade_sync(&pessoa.email) {
        Ok(i) => i,
        Err(e) => {
            let msg = format!("Identidade: {}", e.mensagem);
            falhar_lote_e_avisar(nucleo, pessoa, lote_id, &area_trab, &msg, agora, rel).await;
            return;
        }
    };
    let ator = Ator {
        pessoa: ident.pessoa_casca,
        nome: String::new(),
        papel: Papel::Usuario,
        tipo_ator: if ordem.como_pessoa {
            TipoAtor::Pessoa
        } else {
            TipoAtor::Servico
        },
        escopos: Vec::new(),
    };
    let permissao_modos: Vec<String> = if ordem.permissao.trim().is_empty() {
        Vec::new()
    } else {
        vec![ordem.permissao.trim().to_owned()]
    };
    let origem_str = if ordem.como_pessoa {
        "pessoa"
    } else {
        "aplicativo"
    };
    let modo_empresa = crate::config_sistema::classe_modo_padrao_empresa(srv).await;
    let mut corpo_abrir = json!({
        "agente": agente,
        "area": area_trab,
        "modo": resolver_modo_abertura_caixa(
            None,
            &permissao_modos,
            modo_empresa.as_deref(),
            ordem.como_pessoa,
            "subida",
        ),
        "primeiro_pedido": {
            "texto": ordem.texto,
            "origem": origem_str,
        },
    });
    if !modelo.is_empty() {
        corpo_abrir["modelo"] = json!(modelo);
    }
    if !esforco.is_empty() {
        corpo_abrir["esforco"] = json!(esforco);
    }
    if !cwd.is_empty() {
        corpo_abrir["pasta"] = json!(cwd);
    }
    let no_escolhido = if srv.cfg.distribuicao.ligada {
        None
    } else {
        match api::escolher_no_para_caixa(srv, &ator, None) {
            Ok(no) => Some(no),
            Err(e) if e.pode_repetir || e.status >= 500 || e.status == 429 => {
                nucleo.anotar_erro_despacho_lote(lote_id, &e.mensagem);
                let _ = nucleo
                    .subida
                    .reverter_lote_aprovada(pessoa, lote_id, agora, agora)
                    .await;
                rel.erros.push(format!(
                    "subida lote {lote_id} aguardando nó para @release: {}",
                    e.mensagem
                ));
                return;
            }
            Err(e) => {
                falhar_lote_e_avisar(nucleo, pessoa, lote_id, &area_trab, &e.mensagem, agora, rel)
                    .await;
                return;
            }
        }
    };
    let chave = format!(
        "subida-lote-{lote_id}-{}",
        &util::sha256_hex(ordem.texto.as_bytes())[..16]
    );
    let pendente = AberturaLotePendente {
        pessoa: pessoa.clone(),
        ator,
        area_trab,
        no_escolhido,
        chave,
        corpo_abrir,
        agente,
        modelo,
        cwd,
        titulo: ordem.titulo.clone(),
        texto_subida: ordem.texto.clone(),
        como_pessoa: ordem.como_pessoa,
        mandado_em: agora,
        iniciada_em: agora,
    };
    let resp = executar_abertura_lote_http(srv, &pendente).await;
    let ctx = ContextoAberturaLote {
        srv,
        nucleo,
        lote_id,
        pendente,
        eh_reconciliacao: false,
        agora,
    };
    Box::pin(aplicar_resultado_abertura_lote(ctx, resp, rel)).await;
}

/// Chama `abrir_sessao_da_rota` / `abrir_pela_rota` sob `prazo_abrir_lote` e classifica o retorno
/// HTTP (incluindo B13 de `primeiro_pedido` e `202 Accepted`).
async fn executar_abertura_lote_http(
    srv: &Arc<Srv>,
    pend: &AberturaLotePendente,
) -> RespostaAberturaLote {
    let headers = cabecalho_idempotencia(&pend.chave);
    let fut = async {
        match pend.no_escolhido.clone() {
            Some(no) => {
                api::abrir_sessao_da_rota(
                    Arc::clone(srv),
                    pend.ator.clone(),
                    headers,
                    no,
                    pend.corpo_abrir.clone(),
                )
                .await
            }
            None => {
                crate::distribuicao_abertura::abrir_pela_rota(
                    Arc::clone(srv),
                    pend.ator.clone(),
                    headers,
                    pend.corpo_abrir.clone(),
                )
                .await
            }
        }
    };
    let Ok(resp_res) = tokio::time::timeout(prazo_abrir_lote(srv), fut).await else {
        return RespostaAberturaLote::EmAndamento(
            "A abertura da conversa @release passou do prazo local e segue em acompanhamento."
                .to_owned(),
        );
    };
    match resp_res {
        Ok(resp) => {
            let sessao_aberta = resp
                .headers()
                .get(api::CABECALHO_SESSAO_ABERTA)
                .and_then(|h| h.to_str().ok())
                .filter(|s| util::id_valido(s))
                .map(str::to_owned);
            let (st, v) = ler_corpo_resposta(resp).await;
            if st != 200
                && st != 202
                && let Some(sess) = sessao_aberta
            {
                let passageiro =
                    st == 429 || st >= 500 || v["erro"]["pode_repetir"].as_bool() == Some(true);
                return RespostaAberturaLote::SessaoAbertaSemPedido {
                    sessao: sess,
                    agente: pend.agente.clone(),
                    cwd: (!pend.cwd.is_empty()).then(|| pend.cwd.clone()),
                    erro: msg_erro_corpo(st, &v),
                    passageiro,
                };
            }
            match st {
                200 => {
                    let res = &v["resultado"];
                    let sessao = res["sessao"].as_str().unwrap_or_default().to_owned();
                    if !util::id_valido(&sessao) {
                        return RespostaAberturaLote::FalhaPassageira(
                            "O nó abriu @release sem devolver identificador de sessão.".to_owned(),
                        );
                    }
                    let ag_res = res["agente"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&pend.agente)
                        .to_owned();
                    let cwd_res = res["pasta"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .or_else(|| (!pend.cwd.is_empty()).then(|| pend.cwd.clone()));
                    if let Some((erro_pp, passageiro)) = avaliar_primeiro_pedido(&v) {
                        RespostaAberturaLote::SessaoAbertaSemPedido {
                            sessao,
                            agente: ag_res,
                            cwd: cwd_res,
                            erro: erro_pp,
                            passageiro,
                        }
                    } else {
                        RespostaAberturaLote::AbertaComPedido {
                            sessao,
                            agente: ag_res,
                            cwd: cwd_res,
                        }
                    }
                }
                202 => RespostaAberturaLote::EmAndamento(
                    "O nó aceitou a abertura de @release e ainda está iniciando a sessão."
                        .to_owned(),
                ),
                409 if v["erro"]["codigo"].as_str() == Some("sessao.abertura_em_andamento") => {
                    RespostaAberturaLote::EmAndamento(msg_erro_corpo(st, &v))
                }
                409 if v["erro"]["pode_repetir"].as_bool() == Some(true) => {
                    RespostaAberturaLote::FalhaPassageira(msg_erro_corpo(st, &v))
                }
                429 | 500..=599 => RespostaAberturaLote::FalhaPassageira(msg_erro_corpo(st, &v)),
                _ => RespostaAberturaLote::FalhaPermanente(normalizar_erro_abertura_caixa(
                    &pend.agente,
                    &v,
                    msg_erro_corpo(st, &v),
                )),
            }
        }
        Err(e) => {
            let eh_perfil_ausente = e.codigo == "contrato.campo_invalido"
                && (e.detalhes.as_deref().and_then(|d| d["campo"].as_str()) == Some("/perfil")
                    || e.mensagem.contains("/perfil"));
            if eh_perfil_ausente {
                RespostaAberturaLote::FalhaPermanente(format!(
                    "Sem conta disponível para o agente '{}'. Conecte uma conta nas Configurações.",
                    pend.agente
                ))
            } else if e.status == 202
                || (e.status == 409 && e.codigo == "sessao.abertura_em_andamento")
            {
                RespostaAberturaLote::EmAndamento(e.mensagem)
            } else if e.pode_repetir || e.status >= 500 || e.status == 429 {
                RespostaAberturaLote::FalhaPassageira(e.mensagem)
            } else {
                RespostaAberturaLote::FalhaPermanente(e.mensagem)
            }
        }
    }
}

/// Persiste o vínculo do lote com a conversa `@release` (`lote_nasceu`) e verifica se `lotes.sessao`
/// foi efetivamente gravada, falhando explicitamente em caso de erro de banco ou dados inválidos.
async fn vincular_lote_nasceu(
    nucleo: &NucleoDominio,
    pessoa: &PessoaAgenda,
    lote_id: i64,
    dados: &DadosLoteNasceu,
    agora: i64,
) -> Result<(), String> {
    if !validar_agente_sessao(&dados.agente, &dados.sessao) {
        return Err(format!(
            "Agente/sessão inválidos ao vincular @release do lote #{lote_id} ('{}' / '{}').",
            dados.agente, dados.sessao
        ));
    }
    let mut ultimo_erro = None;
    for tentativa in 0..2 {
        match nucleo
            .subida
            .lote_nasceu(pessoa, lote_id, dados, agora)
            .await
        {
            Ok(()) => {
                ultimo_erro = None;
                break;
            }
            Err(e) => {
                ultimo_erro = Some(e.mensagem);
                if tentativa == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
    if let Some(err) = ultimo_erro {
        return Err(format!(
            "Falha ao vincular sessão @release ao lote #{lote_id}: {err}"
        ));
    }
    let gravada: String = sqlx::query_scalar(
        "SELECT COALESCE(sessao, '') FROM lotes WHERE id = ?1 AND email = ?2 LIMIT 1",
    )
    .bind(lote_id)
    .bind(&pessoa.email)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| format!("Falha ao confirmar sessão gravada no lote #{lote_id}: {e}"))?
    .unwrap_or_default();
    if gravada.trim().is_empty() {
        return Err(format!(
            "O vínculo de @release do lote #{lote_id} não persistiu `lotes.sessao`."
        ));
    }
    Ok(())
}

async fn falhar_lote_e_avisar(
    nucleo: &NucleoDominio,
    pessoa: &PessoaAgenda,
    lote_id: i64,
    area_trab: &str,
    motivo: &str,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    nucleo
        .lotes_abertura_pendente
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&lote_id);
    nucleo.limpar_erro_despacho_lote(lote_id);
    match nucleo
        .subida
        .falhar_despacho_lote(pessoa, lote_id, motivo, agora)
        .await
    {
        Ok(ids) if !ids.is_empty() => {
            rel.subidas_falhas += ids.len();
            nucleo.emitir_aviso_orq(
                "lote.falhou",
                area_trab,
                Some(pessoa.email.clone()),
                json!({ "lote_id": lote_id, "entregas": ids, "erro": motivo }),
            );
        }
        Ok(_) => {}
        Err(e) => rel.erros.push(format!(
            "subida lote {lote_id} falhou ao encerrar em falhou: {}",
            e.mensagem
        )),
    }
    rel.erros.push(format!(
        "subida lote {lote_id} falhou ao despachar @release: {motivo}"
    ));
}

async fn aplicar_resultado_abertura_lote(
    ctx: ContextoAberturaLote<'_>,
    resp: RespostaAberturaLote,
    rel: &mut RelatorioPasso,
) {
    let ContextoAberturaLote {
        srv,
        nucleo,
        lote_id,
        pendente,
        eh_reconciliacao,
        agora,
    } = ctx;

    let dados_nasceu = |agente: String, sessao: String, cwd: Option<String>| DadosLoteNasceu {
        agente,
        sessao,
        cwd,
        titulo: Some(pendente.titulo.clone()),
        modelo: (!pendente.modelo.is_empty()).then(|| pendente.modelo.clone()),
        area_trabalho: Some(pendente.area_trab.clone()),
    };

    match resp {
        RespostaAberturaLote::AbertaComPedido {
            sessao,
            agente,
            cwd,
        } => {
            let dados = dados_nasceu(agente, sessao.clone(), cwd);
            if let Err(err_vinc) =
                vincular_lote_nasceu(nucleo, &pendente.pessoa, lote_id, &dados, agora).await
            {
                falhar_lote_e_avisar(
                    nucleo,
                    &pendente.pessoa,
                    lote_id,
                    &pendente.area_trab,
                    &err_vinc,
                    agora,
                    rel,
                )
                .await;
                return;
            }
            nucleo
                .lotes_abertura_pendente
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&lote_id);
            nucleo.limpar_erro_despacho_lote(lote_id);
            rel.subidas_lotes_mandados += 1;
            nucleo.emitir_aviso_orq(
                "lote.subindo",
                &pendente.area_trab,
                Some(pendente.pessoa.email.clone()),
                json!({ "lote_id": lote_id, "sessao": sessao }),
            );
        }
        RespostaAberturaLote::SessaoAbertaSemPedido {
            sessao,
            agente,
            cwd,
            erro,
            passageiro,
        } => {
            // B13: sessão abriu no nó mas o `primeiro_pedido` falhou ou veio ausente.
            // Vincula a sessão primeiro; se for passageiro, tenta reenviar o texto imediatamente
            // ou devolve para `aprovada` mantendo `lotes.sessao` para reuso sem abrir outra.
            let dados = dados_nasceu(agente, sessao.clone(), cwd);
            if let Err(err_vinc) =
                vincular_lote_nasceu(nucleo, &pendente.pessoa, lote_id, &dados, agora).await
            {
                let msg = format!("{erro} ({err_vinc})");
                falhar_lote_e_avisar(
                    nucleo,
                    &pendente.pessoa,
                    lote_id,
                    &pendente.area_trab,
                    &msg,
                    agora,
                    rel,
                )
                .await;
                return;
            }
            nucleo
                .lotes_abertura_pendente
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&lote_id);

            if !passageiro {
                falhar_lote_e_avisar(
                    nucleo,
                    &pendente.pessoa,
                    lote_id,
                    &pendente.area_trab,
                    &erro,
                    agora,
                    rel,
                )
                .await;
                return;
            }

            let corpo = json!({
                "texto": pendente.texto_subida,
                "origem": if pendente.como_pessoa { "pessoa" } else { "aplicativo" },
            });
            let chave_pp = format!(
                "subida-lote-pp-{lote_id}-{}",
                &util::sha256_hex(pendente.texto_subida.as_bytes())[..16]
            );
            let prazo_envio = Duration::from_secs(srv.cfg.prazo_comando_s / 2)
                .clamp(Duration::from_secs(5), PRAZO_ENTREGA_CAIXA);
            let res_pp = tokio::time::timeout(
                prazo_envio,
                mandar_na_sessao_existente(
                    srv,
                    nucleo,
                    &pendente.pessoa.email,
                    &sessao,
                    &corpo,
                    &chave_pp,
                    pendente.como_pessoa,
                    FilaParada::Recusa,
                ),
            )
            .await;
            match res_pp {
                Ok(ResultadoDespachoCaixa::Entregue { .. }) => {
                    nucleo.limpar_erro_despacho_lote(lote_id);
                    rel.subidas_lotes_mandados += 1;
                    nucleo.emitir_aviso_orq(
                        "lote.subindo",
                        &pendente.area_trab,
                        Some(pendente.pessoa.email.clone()),
                        json!({ "lote_id": lote_id, "sessao": sessao }),
                    );
                }
                Ok(
                    ResultadoDespachoCaixa::SessaoSumida(m)
                    | ResultadoDespachoCaixa::Permanente(m)
                    | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                        erro: m,
                        passageiro: false,
                        ..
                    },
                ) => {
                    falhar_lote_e_avisar(
                        nucleo,
                        &pendente.pessoa,
                        lote_id,
                        &pendente.area_trab,
                        &format!("{erro}; reenvio recusado: {m}"),
                        agora,
                        rel,
                    )
                    .await;
                }
                Ok(
                    ResultadoDespachoCaixa::Passageiro(m)
                    | ResultadoDespachoCaixa::SessaoAbertaSemPedido {
                        erro: m,
                        passageiro: true,
                        ..
                    },
                ) => {
                    nucleo.anotar_erro_despacho_lote(lote_id, &m);
                    let _ = nucleo
                        .subida
                        .reverter_lote_aprovada(
                            &pendente.pessoa,
                            lote_id,
                            pendente.mandado_em,
                            agora,
                        )
                        .await;
                    rel.erros.push(format!(
                        "subida lote {lote_id}: sessão @release {sessao} abriu sem primeiro pedido ({erro}); reenvio adiado: {m}"
                    ));
                }
                Err(_) => {
                    nucleo.anotar_erro_despacho_lote(
                        lote_id,
                        "reenvio do primeiro pedido passou do prazo",
                    );
                    let _ = nucleo
                        .subida
                        .reverter_lote_aprovada(
                            &pendente.pessoa,
                            lote_id,
                            pendente.mandado_em,
                            agora,
                        )
                        .await;
                    rel.erros.push(format!(
                        "subida lote {lote_id}: sessão @release {sessao} abriu sem primeiro pedido ({erro}); reenvio passou do prazo"
                    ));
                }
            }
        }
        RespostaAberturaLote::EmAndamento(motivo) => {
            // 202 Accepted / abertura em andamento: NÃO reverter para `aprovada` (evita abrir
            // uma segunda sessão ou causar 403 no `orq_subida` quando `@release` concluir).
            let prazo_max_ms = prazo_max_abertura_lote_ms(srv);
            if agora.saturating_sub(pendente.iniciada_em) >= prazo_max_ms {
                let msg =
                    format!("Abertura da conversa @release excedeu o prazo máximo ({motivo}).");
                falhar_lote_e_avisar(
                    nucleo,
                    &pendente.pessoa,
                    lote_id,
                    &pendente.area_trab,
                    &msg,
                    agora,
                    rel,
                )
                .await;
                return;
            }
            let mut mapa = nucleo
                .lotes_abertura_pendente
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            mapa.entry(lote_id).or_insert(pendente);
        }
        RespostaAberturaLote::FalhaPassageira(motivo) => {
            if eh_reconciliacao {
                // Em reconciliação de abertura já aceita (`202`), manter em `subindo` até o teto
                // de espera para não duplicar nem derrubar um `@release` em curso no nó.
                let prazo_max_ms = prazo_max_abertura_lote_ms(srv);
                if agora.saturating_sub(pendente.iniciada_em) >= prazo_max_ms {
                    let msg = format!(
                        "Reconciliação da abertura de @release esgotou o prazo ({motivo})."
                    );
                    falhar_lote_e_avisar(
                        nucleo,
                        &pendente.pessoa,
                        lote_id,
                        &pendente.area_trab,
                        &msg,
                        agora,
                        rel,
                    )
                    .await;
                }
                return;
            }
            nucleo.anotar_erro_despacho_lote(lote_id, &motivo);
            let _ = nucleo
                .subida
                .reverter_lote_aprovada(&pendente.pessoa, lote_id, pendente.mandado_em, agora)
                .await;
            rel.erros.push(format!(
                "subida lote {lote_id} não abriu @release: {motivo}"
            ));
        }
        RespostaAberturaLote::FalhaPermanente(motivo) => {
            falhar_lote_e_avisar(
                nucleo,
                &pendente.pessoa,
                lote_id,
                &pendente.area_trab,
                &motivo,
                agora,
                rel,
            )
            .await;
        }
    }
}

#[derive(Default)]
struct ResultadoEntregaItemPasso {
    entregues: usize,
    erros: usize,
    erros_log: Vec<String>,
}

impl ResultadoEntregaItemPasso {
    fn acumular_em(self, rel: &mut RelatorioPasso) {
        rel.caixa_entregues += self.entregues;
        rel.caixa_erros += self.erros;
        rel.erros.extend(self.erros_log);
    }
}

struct ItemDecididoPlanejado {
    pessoa: Arc<PessoaAgenda>,
    item_id: i64,
    conversa_id: Option<i64>,
    area_ef: String,
    origem_item: String,
    opcoes: OpcoesExecucaoItem,
}

/// P-2 do motor: a dúvida `guardada` só passava a `entregue` no `fila.soltar` e no
/// `fila.promover` da API (`api::duvidas_guardadas_seguem`). Fila solta por outro caminho (a
/// volta do limite, a troca de conta e a reserva de modelo mandam `fila.soltar` direto ao
/// nó), ou soltura cuja resposta não chega a tempo, deixava a dúvida `guardada` para sempre,
/// com a resposta já entregue ao agente. O passo fecha essas, com três limites:
///
/// 1. Só a fila solta prova a entrega ([`fila_solta_na_copia`]), e só a da sessão que guarda
///    a resposta (`ServicoRegras::duvidas_guardadas` deixa de fora a dúvida guardada na fila
///    de outra sessão). Item que saiu de uma fila que segue parada não prova nada: o
///    `fila.tirar` também tira, e a dúvida diria `entregue` de uma resposta que a pessoa
///    removeu.
/// 2. Cópia atrasada não engana. Logo depois de um Parar a cópia ainda diz que a fila anda:
///    por isso ela é lida na hora de marcar, dúvida por dúvida, e o CAS exige a dúvida
///    `guardada` há `IDADE_MINIMA_GUARDADA_MS`.
/// 3. Só a dúvida muda (`ServicoRegras::duvida_guardada_seguiu_por_fora`): a conversa não
///    vira `trabalhando` nem `rodando`.
async fn reconciliar_duvidas_guardadas(
    nucleo: &NucleoDominio,
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    let Some(srv) = nucleo
        .vinculo_servidores
        .get()
        .and_then(std::sync::Weak::upgrade)
    else {
        return;
    };
    let guardadas = match nucleo.regras.duvidas_guardadas().await {
        Ok(g) => g,
        Err(e) => {
            rel.erros
                .push(format!("caixa dúvidas guardadas: {}", e.mensagem));
            return;
        }
    };
    for duv in guardadas {
        if !fila_solta_na_copia(&srv, &duv.sessao) {
            continue;
        }
        match nucleo
            .regras
            .duvida_guardada_seguiu_por_fora(&duv, "servidor", agora)
            .await
        {
            Ok(true) => rel.caixa_duvidas_reconciliadas += 1,
            Ok(false) => {}
            Err(e) => rel.erros.push(format!(
                "caixa dúvida {} guardada, com a fila já solta, não fechou: {}",
                duv.id, e.mensagem
            )),
        }
    }

    // Rede de segurança para dúvida `guardada` em sessão anterior fechada e substituída na troca
    // para outro agente (`substituida_por` levando à sessão atual da conversa). Sessão fechada ou
    // outra sessão sem `substituida_por` não entra (preserva as travas P-2).
    let em_anterior = match nucleo.regras.duvidas_guardadas_em_sessao_anterior().await {
        Ok(g) => g,
        Err(e) => {
            rel.erros.push(format!(
                "caixa dúvidas guardadas em sessão anterior: {}",
                e.mensagem
            ));
            return;
        }
    };
    for duv in em_anterior {
        let Some(sess_antiga) =
            sessao_substituida_para(&srv, &duv.sessao_antiga, &duv.sessao_atual)
        else {
            continue;
        };
        let entregue_na_troca = item_levado_na_troca(&sess_antiga, duv.item_fila.as_deref());
        match nucleo
            .regras
            .reconciliar_duvida_guardada_sessao_substituida(
                &duv,
                entregue_na_troca,
                "servidor",
                agora,
            )
            .await
        {
            Ok(true) => rel.caixa_duvidas_reconciliadas += 1,
            Ok(false) => {}
            Err(e) => rel.erros.push(format!(
                "caixa dúvida {} guardada em sessão substituída {} não reconciliou: {}",
                duv.id, duv.sessao_antiga, e.mensagem
            )),
        }
    }
}

/// A cópia de `sessao_antiga` está fechada e a cadeia `substituida_por` leva até `sessao_atual`?
/// Devolve a cópia de `sessao_antiga` só quando há essa substituição comprovada (máximo 5 saltos,
/// sem ciclo); sessão fechada ou troca sem `substituida_por` devolve `None`.
fn sessao_substituida_para(srv: &Srv, sessao_antiga: &str, sessao_atual: &str) -> Option<Value> {
    if sessao_antiga.is_empty() || sessao_atual.is_empty() || sessao_antiga == sessao_atual {
        return None;
    }
    let origem = srv
        .banco
        .ler::<Value>(SESSOES, sessao_antiga)
        .ok()
        .flatten()?;
    if !matches!(origem["estado"].as_str(), Some("fechada" | "encerrada")) {
        return None;
    }
    let mut cursor = origem["substituida_por"]
        .as_str()
        .filter(|s| !s.is_empty())?
        .to_owned();
    for _ in 0..5 {
        if cursor == sessao_atual {
            return Some(origem);
        }
        let prox = srv.banco.ler::<Value>(SESSOES, &cursor).ok().flatten()?;
        cursor = prox["substituida_por"]
            .as_str()
            .filter(|s| !s.is_empty())?
            .to_owned();
    }
    None
}

/// O registro `fila_levada_na_troca` gravado na sessão substituída confirma que o item da dúvida
/// seguiu inteiro no pedido de abertura da nova sessão?
fn item_levado_na_troca(sess_antiga: &Value, item_fila: Option<&str>) -> bool {
    let reg = &sess_antiga["fila_levada_na_troca"];
    if !reg.is_object() {
        return false;
    }
    match item_fila {
        Some(id) => reg["itens"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(id))),
        None => reg["todos"].as_bool() == Some(true),
    }
}

/// A cópia da sessão neste servidor diz, agora, que a fila anda? Sessão sem cópia, fechada
/// ou sem o estado da fila não prova nada.
fn fila_solta_na_copia(srv: &Srv, sessao: &str) -> bool {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao) else {
        return false;
    };
    !matches!(sess["estado"].as_str(), Some("fechada" | "encerrada"))
        && sess["fila"]["parada"].as_bool() == Some(false)
}

/// : leva à sessão da conversa as respostas de dúvida que a pessoa deu na tela. Antes deste
/// ramo só o motor antigo (`orquestrador-respostas.mjs`) e o Desktop entregavam; no servidor a
/// dúvida ficava `respondida` para sempre e o agente nunca recebia a resposta.
///
/// A reserva de `ServicoRegras::entregar_duvida` (`mandando_em`) é a trava: falhou o envio, ela
/// não é solta, então o passo só tenta de novo depois de `RESERVA_DUVIDA_MS` (2 min), sem repetir
/// o aviso a cada passo. Conversa sem sessão nem entra na fila do servidor.
async fn entregar_duvidas_respondidas(
    regras: &nucleo_regras::regras::ServicoRegras,
    entregador: &dyn EntregadorItemCaixa,
    pessoa: &PessoaAgenda,
    ids: &[i64],
    agora: i64,
    rel: &mut RelatorioPasso,
) {
    for &duvida_id in ids.iter().take(MAX_DUVIDAS_POR_PESSOA_PASSO) {
        let ordem = match regras
            .entregar_duvida(pessoa, duvida_id, false, agora)
            .await
        {
            Ok(o) => o,
            Err(e) => {
                rel.erros
                    .push(format!("caixa dúvida {duvida_id}: {}", e.mensagem));
                continue;
            }
        };
        let pedido = PedidoEntregaDuvidaCaixa {
            duvida_id,
            email: pessoa.email.clone(),
            sessao: ordem.sessao,
            texto: ordem.texto,
            como_pessoa: ordem.como_pessoa,
        };
        match entregador.entregar_duvida(&pedido, agora).await {
            // P-2 do motor. O `aviso` diz o que o nó fez da resposta: nenhum, ela roda (agora
            // ou na ordem, com o agente abrindo ou reabrindo), e a conversa fica `rodando`
            // desde já para a retomada automática não mandar de novo o pedido original; o de
            // fila parada, ela só ficou guardada, a dúvida vai a `guardada` e não é mandada
            // de novo; outro, ela espera por limite da conta, disco ou vaga, como sempre.
            ResultadoDespachoCaixa::Entregue { aviso, .. } => {
                let guardada = aviso
                    .as_deref()
                    .is_some_and(nucleo_regras::regras::aviso_eh_fila_parada);
                let fechou = match aviso.as_deref() {
                    Some(m) if guardada => {
                        regras
                            .duvida_guardada(pessoa, duvida_id, m, &pedido.sessao, agora)
                            .await
                    }
                    Some(_) => regras.duvida_entregue(pessoa, duvida_id, agora).await,
                    None => {
                        regras
                            .duvida_entregue_vai_rodar(pessoa, duvida_id, agora)
                            .await
                    }
                };
                match fechou {
                    Ok(()) if guardada => rel.caixa_duvidas_guardadas += 1,
                    Ok(()) => rel.caixa_duvidas_entregues += 1,
                    Err(e) => rel.erros.push(format!(
                        "caixa dúvida {duvida_id} {} na sessão, mas não fechou: {}",
                        if guardada { "guardada" } else { "entregue" },
                        e.mensagem
                    )),
                }
            }
            ResultadoDespachoCaixa::SessaoSumida(m)
            | ResultadoDespachoCaixa::Permanente(m) => {
                if pedido.como_pessoa {
                    match regras
                        .duvida_reencaminhar_sessao_encerrada(pessoa, duvida_id, &m, agora)
                        .await
                    {
                        Ok(Some(novo_item)) => {
                            rel.caixa_duvidas_entregues += 1;
                            rel.erros.push(format!(
                                "caixa dúvida {duvida_id} reencaminhada ao pedido #{novo_item} (sessão {} encerrada: {m})",
                                pedido.sessao
                            ));
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            rel.erros.push(format!(
                                "caixa dúvida {duvida_id} falha ao reencaminhar após sessão {}: {}",
                                pedido.sessao, e.mensagem
                            ));
                        }
                    }
                }
                if let Err(e) = regras
                    .duvida_entrega_recusada(pessoa, duvida_id, &m, agora)
                    .await
                {
                    rel.erros.push(format!(
                        "caixa dúvida {duvida_id} recusada permanentemente na sessão {}, mas não encerrou: {}",
                        pedido.sessao, e.mensagem
                    ));
                } else {
                    rel.erros.push(format!(
                        "caixa dúvida {duvida_id} encerrada sem entrega na sessão {}: {m}",
                        pedido.sessao
                    ));
                }
            }
            ResultadoDespachoCaixa::SessaoAbertaSemPedido { erro: m, .. }
            | ResultadoDespachoCaixa::Passageiro(m) => {
                rel.erros.push(format!(
                    "caixa dúvida {duvida_id} não chegou à sessão {} (tenta de novo em 2 min): {m}",
                    pedido.sessao
                ));
            }
        }
    }
}

/// Um pedido `decidido` pronto para a entrega, com o que o laço de
/// [`drenar_caixa_decididos`] já conferiu.
struct DecididoAEntregar<'a> {
    pessoa: &'a PessoaAgenda,
    item_id: i64,
    area_ef: String,
    origem_item: String,
    opcoes: OpcoesExecucaoItem,
}

/// Entrega um pedido decidido: pede a ordem às regras, despacha e fecha o estado. É o corpo por
/// entrega de [`drenar_caixa_decididos`] em função própria, chamada com `Box::pin`, para a
/// máquina de estados do passo não crescer com ele.
async fn entregar_um_decidido(
    nucleo: &NucleoDominio,
    regras: &nucleo_regras::regras::ServicoRegras,
    entregador: &dyn EntregadorItemCaixa,
    alvo: DecididoAEntregar<'_>,
    agora: i64,
) -> ResultadoEntregaItemPasso {
    let mut out = ResultadoEntregaItemPasso::default();
    let DecididoAEntregar {
        pessoa,
        item_id,
        area_ef,
        origem_item,
        opcoes,
    } = alvo;
    let email = pessoa.email.clone();
    let ordem = match regras
        .entregar(pessoa, item_id, false, false, None, agora)
        .await
    {
        Ok(o) => o,
        Err(e) if e.status == 409 => {
            // Destino arquivado ou sumiu da lista: tenta reabrir via `destino_sumiu`;
            // se não for recuperável, marca erro definitivo para não ficar preso na fila.
            match regras.destino_sumiu(pessoa, item_id, false, agora).await {
                Ok(ids) if !ids.is_empty() => match regras
                    .entregar(pessoa, item_id, false, false, None, agora)
                    .await
                {
                    Ok(o) => o,
                    Err(e2) => {
                        let _ = regras
                            .falhar_entrega(pessoa, item_id, &e2.mensagem, agora)
                            .await;
                        nucleo.limpar_backoff_item(item_id);
                        notificar_falha_rotina_item(nucleo, item_id, &e2.mensagem, agora).await;
                        out.erros += 1;
                        nucleo.emitir_aviso_orq(
                            "item.erro",
                            &area_ef,
                            Some(email.clone()),
                            json!({
                                "item_id": item_id,
                                "erro": e2.mensagem,
                                "passageiro": false,
                            }),
                        );
                        return out;
                    }
                },
                _ => {
                    let _ = regras
                        .falhar_entrega(pessoa, item_id, &e.mensagem, agora)
                        .await;
                    nucleo.limpar_backoff_item(item_id);
                    notificar_falha_rotina_item(nucleo, item_id, &e.mensagem, agora).await;
                    out.erros += 1;
                    nucleo.emitir_aviso_orq(
                        "item.erro",
                        &area_ef,
                        Some(email.clone()),
                        json!({
                            "item_id": item_id,
                            "erro": e.mensagem,
                            "passageiro": false,
                        }),
                    );
                    return out;
                }
            }
        }
        Err(e) => {
            out.erros_log
                .push(format!("caixa entregar item {item_id}: {}", e.mensagem));
            return out;
        }
    };

    let (eh_nova, conv_id, pedido) = match ordem {
        ResultadoEntregaItem::Esperar => return out,
        ResultadoEntregaItem::Abrir {
            agente,
            sessao,
            titulo,
            texto,
            cwd,
            conversa,
            como_pessoa,
        } => (
            false,
            conversa,
            PedidoEntregaItemCaixa::Abrir {
                item_id,
                email: email.clone(),
                area_trabalho: area_ef.clone(),
                origem_item,
                agente,
                sessao,
                titulo,
                texto,
                cwd,
                conversa,
                como_pessoa,
                opcoes,
            },
        ),
        ResultadoEntregaItem::Nova {
            texto,
            titulo,
            agente,
            modelo,
            esforco,
            conta,
            cwd,
            permissao,
            conversa,
            funcionario_id,
            area,
            como_pessoa,
            forcado,
        } => (
            true,
            conversa,
            PedidoEntregaItemCaixa::Nova {
                item_id,
                email: email.clone(),
                area_trabalho: area_ef.clone(),
                origem_item,
                texto,
                titulo,
                agente,
                modelo,
                esforco,
                conta,
                cwd,
                permissao,
                conversa,
                funcionario_id,
                area,
                como_pessoa,
                forcado,
                opcoes,
            },
        ),
    };

    match entregador.entregar(&pedido, agora).await {
        ResultadoDespachoCaixa::Entregue {
            sessao,
            agente,
            cwd,
            aviso,
        } => {
            if eh_nova
                && let Err(e) = vincular_sessao_conversa_caixa(
                    nucleo.pool_nucleo(),
                    conv_id,
                    &email,
                    &sessao,
                    agente.as_deref(),
                    cwd.as_deref(),
                    agora,
                )
                .await
            {
                out.erros_log.push(format!(
                    "caixa item {item_id}: sessão {sessao} aberta mas falhou vínculo em conversas: {e}"
                ));
            }
            match regras
                .marcar_entregue(pessoa, item_id, aviso.as_deref(), agora)
                .await
            {
                Ok(_) => {
                    nucleo.limpar_backoff_item(item_id);
                    out.entregues += 1;
                    nucleo.emitir_aviso_orq(
                        "item.entregue",
                        &area_ef,
                        Some(email.clone()),
                        json!({
                            "item_id": item_id,
                            "conversa_id": conv_id,
                            "sessao": sessao,
                        }),
                    );
                }
                Err(e) => {
                    out.erros_log.push(format!(
                        "caixa item {item_id} entregue na sessão, mas não fechou: {}",
                        e.mensagem
                    ));
                }
            }
        }
        ResultadoDespachoCaixa::SessaoAbertaSemPedido {
            sessao,
            agente,
            cwd,
            erro,
            passageiro,
        } => {
            // Vincula a sessão aberta para não deixá-la órfã; na próxima tentativa
            // `regras.entregar()` gerará `Abrir` e reenviará o pedido na mesma sessão.
            if eh_nova
                && !sessao.trim().is_empty()
                && let Err(e) = vincular_sessao_conversa_caixa(
                    nucleo.pool_nucleo(),
                    conv_id,
                    &email,
                    &sessao,
                    agente.as_deref(),
                    cwd.as_deref(),
                    agora,
                )
                .await
            {
                out.erros_log.push(format!(
                    "caixa item {item_id}: sessão {sessao} aberta sem pedido e falhou vínculo: {e}"
                ));
            }
            if passageiro {
                let ctx_f = CtxFalhaEntregaCaixa {
                    nucleo,
                    regras,
                    pessoa,
                    item_id,
                    conv_id,
                    area_ef: &area_ef,
                    email: &email,
                    agora,
                };
                if tratar_falha_passageira_entrega_caixa(&ctx_f, &erro).await {
                    out.erros += 1;
                }
            } else {
                let _ = regras.falhar_entrega(pessoa, item_id, &erro, agora).await;
                nucleo.limpar_backoff_item(item_id);
                notificar_falha_rotina_item(nucleo, item_id, &erro, agora).await;
                out.erros += 1;
                nucleo.emitir_aviso_orq(
                    "item.erro",
                    &area_ef,
                    Some(email.clone()),
                    json!({
                        "item_id": item_id,
                        "conversa_id": conv_id,
                        "erro": erro,
                        "passageiro": false,
                    }),
                );
            }
        }
        ResultadoDespachoCaixa::SessaoSumida(motivo) => {
            let _ = regras.entrega_voltou(pessoa, item_id, &motivo, agora).await;
            match regras.destino_sumiu(pessoa, item_id, false, agora).await {
                Ok(ids) if !ids.is_empty() => {
                    nucleo.limpar_backoff_item(item_id);
                    nucleo.cutucar_caixa();
                }
                _ => {
                    let _ = regras.falhar_entrega(pessoa, item_id, &motivo, agora).await;
                    nucleo.limpar_backoff_item(item_id);
                    notificar_falha_rotina_item(nucleo, item_id, &motivo, agora).await;
                    out.erros += 1;
                    nucleo.emitir_aviso_orq(
                        "item.erro",
                        &area_ef,
                        Some(email.clone()),
                        json!({
                            "item_id": item_id,
                            "conversa_id": conv_id,
                            "erro": motivo,
                            "passageiro": false,
                        }),
                    );
                }
            }
        }
        ResultadoDespachoCaixa::Passageiro(motivo) => {
            let ctx_f = CtxFalhaEntregaCaixa {
                nucleo,
                regras,
                pessoa,
                item_id,
                conv_id,
                area_ef: &area_ef,
                email: &email,
                agora,
            };
            if tratar_falha_passageira_entrega_caixa(&ctx_f, &motivo).await {
                out.erros += 1;
            }
        }
        ResultadoDespachoCaixa::Permanente(motivo) => {
            let _ = regras.falhar_entrega(pessoa, item_id, &motivo, agora).await;
            nucleo.limpar_backoff_item(item_id);
            notificar_falha_rotina_item(nucleo, item_id, &motivo, agora).await;
            out.erros += 1;
            nucleo.emitir_aviso_orq(
                "item.erro",
                &area_ef,
                Some(email.clone()),
                json!({
                    "item_id": item_id,
                    "conversa_id": conv_id,
                    "erro": motivo,
                    "passageiro": false,
                }),
            );
        }
    }
    out
}

struct EntregadorCaixaSrv {
    srv: Arc<Srv>,
    nucleo_pool: sqlx::SqlitePool,
}

impl EntregadorItemCaixa for EntregadorCaixaSrv {
    fn entregar<'a>(
        &'a self,
        pedido: &'a PedidoEntregaItemCaixa,
        agora: i64,
    ) -> FutEntregaCaixa<'a> {
        let prazo = match pedido {
            PedidoEntregaItemCaixa::Nova { .. } => Duration::from_secs(self.srv.cfg.prazo_abrir_s)
                .clamp(Duration::from_secs(20), PRAZO_ENTREGA_CAIXA_NOVA),
            PedidoEntregaItemCaixa::Abrir { .. } => {
                Duration::from_secs(self.srv.cfg.prazo_comando_s / 2)
                    .clamp(Duration::from_secs(5), PRAZO_ENTREGA_CAIXA)
            }
        };
        Box::pin(async move {
            match tokio::time::timeout(
                prazo,
                entregar_item_pelo_srv(&self.srv, &self.nucleo_pool, pedido, agora),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => ResultadoDespachoCaixa::Passageiro(
                    "A entrega do pedido passou do prazo; tentando novamente.".to_owned(),
                ),
            }
        })
    }

    fn entregar_duvida<'a>(
        &'a self,
        pedido: &'a PedidoEntregaDuvidaCaixa,
        _agora: i64,
    ) -> FutEntregaCaixa<'a> {
        let prazo = Duration::from_secs(self.srv.cfg.prazo_comando_s / 2)
            .clamp(Duration::from_secs(5), PRAZO_ENTREGA_CAIXA);
        Box::pin(async move {
            let Some(n) = self.srv.nucleo() else {
                return ResultadoDespachoCaixa::Passageiro("Núcleo desligado.".to_owned());
            };
            let corpo = json!({
                "texto": pedido.texto,
                "origem": if pedido.como_pessoa { "pessoa" } else { "aplicativo" },
            });
            // A resposta entra na chave: dúvida reaberta e respondida de novo é outro envio.
            let chave = format!(
                "caixa-duvida-enviar-{}-{}",
                pedido.duvida_id,
                &util::sha256_hex(pedido.texto.as_bytes())[..16]
            );
            match tokio::time::timeout(
                prazo,
                mandar_na_sessao_existente(
                    &self.srv,
                    n,
                    &pedido.email,
                    &pedido.sessao,
                    &corpo,
                    &chave,
                    pedido.como_pessoa,
                    FilaParada::Guarda,
                ),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => ResultadoDespachoCaixa::Passageiro(
                    "A entrega da resposta passou do prazo; tentando novamente.".to_owned(),
                ),
            }
        })
    }
}

fn cabecalho_idempotencia(chave: &str) -> HeaderMap {
    let mut c = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(chave) {
        c.insert("idempotency-key", v);
    }
    c
}

async fn ler_corpo_resposta(r: axum::response::Response) -> (u16, Value) {
    let st = r.status().as_u16();
    match axum::body::to_bytes(r.into_body(), TETO_RESPOSTA_CAIXA).await {
        Ok(b) => (st, serde_json::from_slice(&b).unwrap_or(Value::Null)),
        Err(e) => (
            st,
            json!({ "erro": { "mensagem": format!("Resposta {st} ilegível: {e}") } }),
        ),
    }
}

fn msg_erro_corpo(st: u16, v: &Value) -> String {
    v["erro"]["mensagem"]
        .as_str()
        .filter(|m| !m.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("O servidor respondeu {st}."))
}

/// R2: defesa em profundidade para erro de `/perfil` ausente na abertura sem conta.
fn normalizar_erro_abertura_caixa(agente: &str, v: &Value, msg: String) -> String {
    let cod = v["erro"]["codigo"].as_str().unwrap_or_default();
    let campo = v["erro"]["detalhes"]["campo"].as_str().unwrap_or_default();
    if cod == "contrato.campo_invalido" && (campo == "/perfil" || msg.contains("/perfil")) {
        format!(
            "Sem conta disponível para o agente '{agente}'. Conecte uma conta nas Configurações."
        )
    } else {
        msg
    }
}

fn resolver_modo_abertura_caixa(
    opcoes_modo: Option<&Value>,
    permissao_modos: &[String],
    modo_empresa: Option<&str>,
    como_pessoa: bool,
    origem_item: &str,
) -> Value {
    let classe_bruta = opcoes_modo
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.get("classe").and_then(Value::as_str))
                .or_else(|| v.get("id").and_then(Value::as_str))
        })
        .and_then(normalizar_classe_modo_item)
        .or_else(|| {
            permissao_modos
                .first()
                .and_then(|s| normalizar_classe_modo_item(s))
        })
        .or_else(|| modo_empresa.and_then(normalizar_classe_modo_item))
        .unwrap_or("pergunta_sempre");
    // Trava de segurança: item sem autoridade humana (ex.: app/ponte fora de rotina e fora de
    // `app_roteador` governado) nunca eleva acima de `pergunta_sempre`. Para `app_roteador`,
    // só vale o modo explicitamente gravado em `opcoes_modo` (já limitado pela governança de
    // 3 etapas); se vier ausente, cai em `pergunta_sempre` sem herdar `bypass` da pessoa.
    let classe = if origem_item == "app_roteador" {
        opcoes_modo
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("classe").and_then(Value::as_str))
                    .or_else(|| v.get("id").and_then(Value::as_str))
            })
            .and_then(normalizar_classe_modo_item)
            .unwrap_or("pergunta_sempre")
    } else if !como_pessoa && origem_item != "rotina" {
        if classe_bruta == "planejamento" {
            "planejamento"
        } else {
            "pergunta_sempre"
        }
    } else {
        classe_bruta
    };
    json!({ "classe": classe })
}

async fn entregar_item_pelo_srv(
    srv: &Arc<Srv>,
    pool: &sqlx::SqlitePool,
    pedido: &PedidoEntregaItemCaixa,
    agora: i64,
) -> ResultadoDespachoCaixa {
    use ResultadoDespachoCaixa as R;
    let Some(n) = srv.nucleo() else {
        return R::Passageiro("Núcleo desligado.".to_owned());
    };
    match pedido {
        PedidoEntregaItemCaixa::Abrir { .. } => {
            Box::pin(entregar_abrir_pelo_srv(srv, n, pedido)).await
        }
        PedidoEntregaItemCaixa::Nova { .. } => {
            Box::pin(entregar_nova_pelo_srv(srv, pool, n, pedido, agora)).await
        }
    }
}

/// Ramo `Abrir` de [`entregar_item_pelo_srv`]: reenvia o pedido numa sessão que já existe.
/// Função própria (e chamada com `Box::pin`) para o compilador não montar uma máquina de
/// estados só com os dois ramos juntos.
async fn entregar_abrir_pelo_srv(
    srv: &Arc<Srv>,
    n: &NucleoDominio,
    pedido: &PedidoEntregaItemCaixa,
) -> ResultadoDespachoCaixa {
    use ResultadoDespachoCaixa as R;
    let PedidoEntregaItemCaixa::Abrir {
        item_id,
        email,
        origem_item,
        sessao,
        texto,
        como_pessoa,
        opcoes,
        ..
    } = pedido
    else {
        return R::Permanente("Pedido de entrega fora do ramo de sessão existente.".to_owned());
    };
    let origem_str = if *como_pessoa {
        "pessoa"
    } else if origem_item == "rotina" {
        "rotina"
    } else {
        "aplicativo"
    };
    let mut corpo = json!({
        "texto": texto,
        "origem": origem_str,
    });
    if *como_pessoa && !opcoes.anexos_ids.is_empty() {
        corpo["anexos_ids"] = json!(opcoes.anexos_ids);
    }
    if let Some(ref m) = opcoes.modo {
        corpo["modo"] = resolver_modo_abertura_caixa(Some(m), &[], None, *como_pessoa, origem_item);
    }
    let chave = format!("caixa-item-enviar-{item_id}");
    match mandar_na_sessao_existente(
        srv,
        n,
        email,
        sessao,
        &corpo,
        &chave,
        *como_pessoa,
        FilaParada::SoSeReabre,
    )
    .await
    {
        // Do aviso do aceite, o pedido só leva o de fila parada: é o que muda o que quem
        // mandou precisa saber. A espera por limite ou vaga segue sem aviso, como sempre.
        R::Entregue {
            sessao,
            agente,
            cwd,
            aviso,
        } => R::Entregue {
            sessao,
            agente,
            cwd,
            aviso: aviso.filter(|a| nucleo_regras::regras::aviso_eh_fila_parada(a)),
        },
        outro => outro,
    }
}

/// O que fazer com o envio quando a cópia da sessão diz que ela está em `erro` ou com a fila
/// parada (P-2 do motor). Só a fila parada pela queda do agente (`fila.parada_por: queda`) se
/// desfaz com o envio; nas outras o nó aceita e guarda, e nada roda até alguém soltar a fila.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilaParada {
    /// Pedido da Caixa ou de rotina. Sessão em `erro` só recebe se a fila parou pela queda:
    /// aí o pedido reabre o agente. Nas outras a recusa de sempre é o aviso de quem mandou,
    /// e o pedido não fica guardado sem ninguém saber.
    SoSeReabre,
    /// Resposta de dúvida. Segue sempre: se a fila está parada de propósito fica guardada
    /// uma vez, e a dúvida diz isso a quem respondeu.
    Guarda,
    /// Ordem de subida. Além da regra de [`Self::SoSeReabre`], não é enviada a fila parada
    /// de propósito mesmo com a sessão de pé: guardada, a entrega ficaria em `subindo`
    /// segurando o produto, e a ordem velha rodaria no dia em que alguém soltasse a fila.
    Recusa,
}

const MSG_SESSAO_FECHADA_OU_ERRO: &str = "A sessão da conversa está fechada ou em erro.";
const MSG_FILA_PARADA_SUBIDA: &str = "A fila da conversa está parada: a ordem de subida não foi enviada, \
     para não rodar atrasada no dia em que a fila for solta. Solte a fila da conversa e mande subir de novo.";

/// A recusa que a cópia da sessão neste servidor já decide, antes de falar com o nó.
fn recusa_pela_copia(sess: &Value, regra: FilaParada) -> Option<&'static str> {
    let queda = api::fila_parada_por_queda(sess);
    match sess["estado"].as_str() {
        Some("fechada") => return Some(MSG_SESSAO_FECHADA_OU_ERRO),
        Some("erro") if regra != FilaParada::Guarda && !queda => {
            return Some(MSG_SESSAO_FECHADA_OU_ERRO);
        }
        _ => {}
    }
    (regra == FilaParada::Recusa && sess["fila"]["parada"] == true && !queda)
        .then_some(MSG_FILA_PARADA_SUBIDA)
}

/// O `aviso` de `Entregue` para um envio que o nó aceitou: nenhum quando o pedido roda
/// (entregue agora, ou na fila atrás de um turno ou de um agente que está abrindo); o de
/// fila parada ([`api::aviso_do_guardado`]) quando só ficou guardado; e "na fila: <motivo>"
/// quando espera por outro motivo (limite da conta, disco, vaga).
fn aviso_do_aceite(v: &Value) -> Option<String> {
    if api::guardado_em_fila_parada(v) {
        return Some(api::aviso_do_guardado(v));
    }
    let r = v.get("resultado").unwrap_or(v);
    if r["situacao"] != "na_fila" {
        return None;
    }
    r["motivo_espera"]
        .as_str()
        .filter(|m| !m.is_empty())
        .map(|m| format!("na fila: {m}"))
}

/// Manda um texto numa sessão que já existe neste servidor, com a chave de idempotência dada.
/// É o miolo do ramo `Abrir` dos pedidos, da ordem de subida e da entrega de resposta de
/// dúvida: confere a sessão e a máquina, monta o ator (pessoa ou serviço) e classifica o erro
/// do envio. `regra` diz o que fazer com a sessão em `erro` ou de fila parada.
#[allow(clippy::too_many_arguments)]
async fn mandar_na_sessao_existente(
    srv: &Arc<Srv>,
    n: &NucleoDominio,
    email: &str,
    sessao: &str,
    corpo: &Value,
    chave: &str,
    como_pessoa: bool,
    regra: FilaParada,
) -> ResultadoDespachoCaixa {
    use ResultadoDespachoCaixa as R;
    if !util::id_valido(sessao) {
        return R::SessaoSumida(
            "A conversa possui identificador de sessão inválido neste servidor.".to_owned(),
        );
    }
    let sess = match srv.banco.ler::<Value>(SESSOES, sessao) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return R::SessaoSumida(
                "Sessão desconhecida neste servidor; reabrindo conversa.".to_owned(),
            );
        }
        Err(e) => return R::Passageiro(format!("Falha ao ler a sessão: {e}")),
    };
    if let Some(m) = recusa_pela_copia(&sess, regra) {
        return R::Permanente(m.to_owned());
    }
    let no_sess = sess["no"].as_str().unwrap_or_default();
    if !srv.conectado(no_sess) {
        return R::Passageiro("A máquina da conversa está desconectada.".to_owned());
    }
    let ident = match n.areas_srv.resolver_identidade_sync(email) {
        Ok(i) => i,
        Err(e) => return R::Permanente(format!("Identidade: {}", e.mensagem)),
    };
    let ator = Ator {
        pessoa: ident.pessoa_casca,
        nome: String::new(),
        papel: Papel::Usuario,
        tipo_ator: if como_pessoa {
            TipoAtor::Pessoa
        } else {
            TipoAtor::Servico
        },
        escopos: Vec::new(),
    };
    let headers = cabecalho_idempotencia(chave);
    match api::enviar_na_sessao(srv, &ator, sessao, corpo, &headers).await {
        Ok(v) => R::Entregue {
            sessao: sessao.to_owned(),
            agente: None,
            cwd: None,
            aviso: aviso_do_aceite(&v),
        },
        Err(resp) => {
            let (st, v) = ler_corpo_resposta(*resp).await;
            let msg = msg_erro_corpo(st, &v);
            match st {
                202 | 404 | 409 | 429 | 500..=599 => R::Passageiro(msg),
                _ => R::Permanente(msg),
            }
        }
    }
}

/// Verdadeiro quando a abertura falhou exclusivamente por falta de conta elegível ou opção de
/// modelo indisponível — habilitando avançar para o próximo degrau da escada de reserva sem
/// mascarar falhas reais de nó fora do ar, sem pasta, sem agente instalado ou teto da área cheio.
fn eh_falha_sem_conta_ou_opcao(cod: &str, detalhes: Option<&Value>, msg: &str) -> bool {
    if matches!(
        cod,
        "conta.nenhuma_elegivel" | "agentes.sem_conta_elegivel" | "agente.opcao_indisponivel"
    ) {
        return true;
    }
    if cod == "distribuicao.sem_no"
        && detalhes.and_then(|d| d["causa"].as_str()) == Some("sem_conta_elegivel")
    {
        return true;
    }
    msg.contains("Nenhuma conta elegível disponível agora")
        || msg.contains("Nenhuma conta elegível disponível para este agente")
        || msg.contains("Sem conta disponível para o agente")
}

/// Descobre o nó fixado da abertura (quando explícito, fixado em "Onde roda" ou `no_casa` de
/// rotina) para consultar apenas os perfis prontos e `opcoes_json` desse nó.
async fn no_alvo_para_contas_abertura(
    pool: &sqlx::SqlitePool,
    pessoa: &str,
    area: &str,
    no_escolhido: Option<&str>,
    fixar_casa: bool,
) -> Option<String> {
    if let Some(no) = no_escolhido.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(no.to_owned());
    }
    let pref: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT modo, no_fixo, no_casa FROM distribuicao_preferencias \
          WHERE pessoa = ?1 AND area_id = ?2",
    )
    .bind(pessoa)
    .bind(area)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (modo, no_fixo, no_casa) = pref?;
    if matches!(modo.as_str(), "fixo" | "so_este") {
        return no_fixo
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    if fixar_casa {
        return no_casa
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    None
}

struct EntradaFallbackAbertura<'a> {
    srv: &'a Arc<Srv>,
    pool: &'a sqlx::SqlitePool,
    pessoa_casca: &'a str,
    no_alvo_contas: Option<&'a str>,
    conversa: i64,
    funcionario_id: Option<i64>,
    agente_ef: &'a str,
    modelo_orig: &'a str,
    eh_rotina: bool,
    agora: i64,
}

async fn montar_candidatos_fallback_abertura(
    ent: &EntradaFallbackAbertura<'_>,
    existentes: &[(String, String, String, bool)],
) -> Vec<(String, String, String, bool)> {
    let mut brutos: Vec<(String, String, String)> = Vec::new();
    if let Some(func_id) = ent.funcionario_id {
        let mae_id: Option<i64> = sqlx::query_scalar("SELECT mae_id FROM conversas WHERE id = ?1")
            .bind(ent.conversa)
            .fetch_optional(ent.pool)
            .await
            .ok()
            .flatten();
        brutos.extend(
            crate::reserva_modelos::opcoes_reserva_para_abertura(
                ent.srv,
                ent.pessoa_casca,
                ent.no_alvo_contas,
                func_id,
                (ent.agente_ef, ent.modelo_orig),
                mae_id,
                ent.agora,
            )
            .await,
        );
    }
    // Fallbacks gerais seguros (mesma política de `agentes_limites` Passo 2c/2d:
    // nunca cai automaticamente em `opencode` ou `deepseek` sem reserva explícita).
    if ent.agente_ef == "claude" && !ent.modelo_orig.is_empty() {
        brutos.push(("claude".to_owned(), "sonnet".to_owned(), String::new()));
        brutos.push(("claude".to_owned(), "opus".to_owned(), String::new()));
    }
    if ent.agente_ef == "antigravity" {
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-neon".to_owned(),
            String::new(),
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-hydrogen".to_owned(),
            String::new(),
        ));
        brutos.push(("claude".to_owned(), String::new(), String::new()));
    } else {
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-neon".to_owned(),
            String::new(),
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-hydrogen".to_owned(),
            String::new(),
        ));
        if ent.agente_ef != "claude" {
            brutos.push(("claude".to_owned(), String::new(), String::new()));
        }
    }

    let mut saida: Vec<(String, String, String, bool)> = Vec::new();
    for (ag, md, ef) in brutos {
        let ag_l = ag.trim().to_owned();
        let md_l = md.trim().to_owned();
        let ef_l = ef.trim().to_owned();
        if ag_l.is_empty() {
            continue;
        }
        if ent.eh_rotina
            && !crate::agentes_catalogo::CatalogoAgentes::global().rotinas_suportadas(&ag_l)
        {
            continue;
        }
        if existentes
            .iter()
            .any(|(a, m, _, _)| a == &ag_l && m == &md_l)
            || saida.iter().any(|(a, m, _, _)| a == &ag_l && m == &md_l)
        {
            continue;
        }
        if !md_l.is_empty()
            && crate::reserva_modelos::modelo_ausente_em_opcoes_medidas(
                ent.pool,
                ent.pessoa_casca,
                ent.no_alvo_contas,
                &ag_l,
                &md_l,
            )
            .await
        {
            continue;
        }
        saida.push((ag_l, md_l, ef_l, true));
    }
    saida
}

/// Ramo `Nova` de [`entregar_item_pelo_srv`]: abre a sessão (PC pareado ou máquina da rota) e
/// manda o pedido nela. Função própria pelo mesmo motivo de [`entregar_abrir_pelo_srv`].
async fn entregar_nova_pelo_srv(
    srv: &Arc<Srv>,
    pool: &sqlx::SqlitePool,
    n: &NucleoDominio,
    pedido: &PedidoEntregaItemCaixa,
    agora: i64,
) -> ResultadoDespachoCaixa {
    use ResultadoDespachoCaixa as R;
    let PedidoEntregaItemCaixa::Nova {
        item_id,
        email,
        area_trabalho,
        origem_item,
        texto,
        titulo,
        agente,
        modelo,
        esforco,
        cwd,
        permissao,
        conversa,
        funcionario_id,
        como_pessoa,
        forcado,
        opcoes,
        ..
    } = pedido
    else {
        return R::Permanente("Pedido de entrega fora do ramo de conversa nova.".to_owned());
    };
    // Sub-caso 1: roteamento explícito para PC pareado (`no_id = pc:<id>`).
    if let Some(pc_ref) = opcoes.no_id.as_deref().filter(|s| s.starts_with("pc:")) {
        let func_slug: String = match funcionario_id {
            Some(fid) => sqlx::query_scalar("SELECT slug FROM funcionarios WHERE id = ?1")
                .bind(fid)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
            None => String::new(),
        };
        let modelo_pc = if !modelo.is_empty() && !agente.is_empty() && agente != "claude" {
            format!("{agente}/{modelo}")
        } else {
            modelo.clone()
        };
        match n
            .desktop
            .enfileirar_tarefa_caixa(
                email,
                pc_ref,
                *item_id,
                *conversa,
                *funcionario_id,
                &func_slug,
                titulo,
                texto,
                &modelo_pc,
                esforco,
                cwd,
                agora,
            )
            .await
        {
            Ok((no_desk, tid)) => R::Entregue {
                // Não grava pseudo-sessão `"pc:..."` em `conversas.sessao`: o retorno do
                // PC volta pela `conversa_id` sem prender `reconciliar_rodando`.
                sessao: String::new(),
                agente: (!agente.is_empty()).then(|| agente.clone()),
                cwd: (!cwd.is_empty()).then(|| cwd.clone()),
                aviso: Some(format!(
                    "Enfileirado no PC {} (tarefa #{tid}).",
                    no_desk.nome
                )),
            },
            Err(e) if e.status == 409 || e.status >= 500 => R::Passageiro(e.mensagem),
            Err(e) => R::Permanente(e.mensagem),
        }
    } else {
        // Sub-caso 2: abertura de sessão no motor (máquina escolhida, D5 ou nó próprio único).
        let ident = match n.areas_srv.resolver_identidade_sync(email) {
            Ok(i) => i,
            Err(e) => return R::Permanente(format!("Identidade: {}", e.mensagem)),
        };
        let ator = Ator {
            pessoa: ident.pessoa_casca,
            nome: String::new(),
            papel: Papel::Usuario,
            tipo_ator: if *como_pessoa {
                TipoAtor::Pessoa
            } else {
                TipoAtor::Servico
            },
            escopos: Vec::new(),
        };
        let usar_distribuicao = opcoes
            .no_id
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && srv.cfg.distribuicao.ligada;
        let no_escolhido = if usar_distribuicao {
            None
        } else {
            match api::escolher_no_para_caixa(srv, &ator, opcoes.no_id.as_deref()) {
                Ok(no) => Some(no),
                Err(e) => {
                    return if e.pode_repetir || e.status >= 500 || e.status == 429 {
                        R::Passageiro(e.mensagem)
                    } else {
                        R::Permanente(e.mensagem)
                    };
                }
            }
        };
        let agente_ef = if agente.trim().is_empty() {
            "claude"
        } else {
            agente.trim()
        };
        let origem_str = if *como_pessoa {
            "pessoa"
        } else if origem_item == "rotina" {
            "rotina"
        } else {
            "aplicativo"
        };
        let mut primeiro = json!({
            "texto": texto,
            "origem": origem_str,
        });
        if *como_pessoa && !opcoes.anexos_ids.is_empty() {
            primeiro["anexos_ids"] = json!(opcoes.anexos_ids);
        }
        // `fila_offline` é da criação do item (replay do cliente, com
        // `visto_ate_evento_id`); no envio à sessão ela exigiria o cursor de novo.
        if let Some(ref oe) = opcoes.origem_entrada
            && oe != "fila_offline"
        {
            primeiro["origem_entrada"] = json!(oe);
        }
        if opcoes.auxiliado_por_ditado {
            primeiro["auxiliado_por_ditado"] = json!(true);
        }
        if let Some(ref ctx) = opcoes.contexto_tela {
            primeiro["contexto_tela"] = ctx.clone();
        }

        let modo_empresa = crate::config_sistema::classe_modo_padrao_empresa(srv).await;
        let mut d = json!({
            "agente": agente_ef,
            "area": area_trabalho,
            "item_id": item_id,
            "modo": resolver_modo_abertura_caixa(
                opcoes.modo.as_ref(),
                permissao,
                modo_empresa.as_deref(),
                *como_pessoa,
                origem_item,
            ),
            "primeiro_pedido": primeiro,
        });
        if !modelo.trim().is_empty() {
            d["modelo"] = json!(modelo.trim());
        }
        if !esforco.trim().is_empty() {
            d["esforco"] = json!(esforco.trim());
        }
        if !cwd.trim().is_empty() {
            d["pasta"] = json!(cwd.trim());
        }
        if *como_pessoa
            && let Some(ref cid) = opcoes.conta_id
            && !cid.trim().is_empty()
        {
            d["conta_id"] = json!(cid.trim());
        }

        // Tenta abrir no agente/modelo principal; quando o pedido não foi forçado nem fixou conta
        // e o provedor principal está sem conta livre (cota esgotada / modelo indisponível),
        // percorre automaticamente as reservas da equipe e provedores compatíveis para a conversa
        // não ficar travada em `nascendo` nem desistir após 4 tentativas.
        let pessoa_casca = ator.pessoa.clone();
        let alvo_chave = no_escolhido.as_deref().unwrap_or("d5");
        let sem_conta_fixa = opcoes
            .conta_id
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
        let pode_fallback_abertura = !*forcado && sem_conta_fixa;
        let eh_rotina = origem_item == "rotina";
        let modelo_orig = modelo.trim();
        let no_alvo_contas = no_alvo_para_contas_abertura(
            n.pool_nucleo(),
            &pessoa_casca,
            area_trabalho,
            no_escolhido.as_deref(),
            eh_rotina,
        )
        .await;
        let ent_fallback = EntradaFallbackAbertura {
            srv,
            pool: n.pool_nucleo(),
            pessoa_casca: &pessoa_casca,
            no_alvo_contas: no_alvo_contas.as_deref(),
            conversa: *conversa,
            funcionario_id: *funcionario_id,
            agente_ef,
            modelo_orig,
            eh_rotina,
            agora,
        };

        let mut candidatos_abertura: Vec<(String, String, String, bool)> = vec![(
            agente_ef.to_owned(),
            modelo_orig.to_owned(),
            esforco.trim().to_owned(),
            false,
        )];
        let mut ja_montou_fallback = false;
        // Se o modelo inicial (não forçado) está comprovadamente ausente em `opcoes_json` das
        // contas ativas/prontas do nó alvo (ex.: `gemini-helium` no ranking quando os perfis só
        // oferecem `gemini-4-neon`/`gemini-4-hydrogen`), já inicia direto pela escada de reservas
        // em vez de insistir num modelo impossível.
        if pode_fallback_abertura
            && !modelo_orig.is_empty()
            && crate::reserva_modelos::modelo_ausente_em_opcoes_medidas(
                n.pool_nucleo(),
                &pessoa_casca,
                no_alvo_contas.as_deref(),
                agente_ef,
                modelo_orig,
            )
            .await
        {
            let reservas =
                montar_candidatos_fallback_abertura(&ent_fallback, &candidatos_abertura).await;
            if !reservas.is_empty() {
                candidatos_abertura = reservas;
                ja_montou_fallback = true;
            }
        }
        let mut idx_cand = 0usize;
        let mut ultimo_erro_res: Option<R> = None;

        loop {
            let (cand_ag, cand_mod, cand_esf, eh_fallback) =
                candidatos_abertura[idx_cand].clone();
            let mut d_tent = d.clone();
            d_tent["agente"] = json!(cand_ag);
            if let Some(obj) = d_tent.as_object_mut() {
                if cand_mod.is_empty() {
                    obj.remove("modelo");
                } else {
                    obj.insert("modelo".to_owned(), json!(cand_mod));
                }
                if cand_esf.is_empty() {
                    obj.remove("esforco");
                } else {
                    obj.insert("esforco".to_owned(), json!(cand_esf));
                }
            }
            let chave = format!(
                "caixa-abrir-{}",
                util::sha256_hex(
                    json!([item_id, conversa, alvo_chave, &d_tent])
                        .to_string()
                        .as_bytes()
                )
            );
            let headers = cabecalho_idempotencia(&chave);
            let resp_abertura = match no_escolhido.clone() {
                Some(no) => {
                    api::abrir_sessao_da_rota(Arc::clone(srv), ator.clone(), headers, no, d_tent)
                        .await
                }
                None => {
                    crate::distribuicao_abertura::abrir_pela_rota(
                        Arc::clone(srv),
                        ator.clone(),
                        headers,
                        d_tent,
                    )
                    .await
                }
            };
            let tentar_proximo = match resp_abertura {
                Ok(resp) => {
                    let sessao_aberta = resp
                        .headers()
                        .get(api::CABECALHO_SESSAO_ABERTA)
                        .and_then(|h| h.to_str().ok())
                        .filter(|s| util::id_valido(s))
                        .map(str::to_owned);
                    let (st, v) = ler_corpo_resposta(resp).await;
                    match st {
                        _ if st != 200 && st != 202 && sessao_aberta.is_some() => {
                            return R::SessaoAbertaSemPedido {
                                sessao: sessao_aberta.unwrap_or_default(),
                                agente: Some(cand_ag),
                                cwd: None,
                                erro: msg_erro_corpo(st, &v),
                                passageiro: st == 429
                                    || st >= 500
                                    || v["erro"]["pode_repetir"].as_bool() == Some(true),
                            };
                        }
                        200 => {
                            let res = &v["resultado"];
                            let sess = res["sessao"].as_str().unwrap_or_default().to_owned();
                            if util::id_valido(&sess) {
                                let ag_res = res["agente"]
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .or_else(|| Some(cand_ag.clone()));
                                let pasta_res = res["pasta"]
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                if let Some((erro_pp, passageiro)) = avaliar_primeiro_pedido(&v) {
                                    return R::SessaoAbertaSemPedido {
                                        sessao: sess,
                                        agente: ag_res,
                                        cwd: pasta_res,
                                        erro: erro_pp,
                                        passageiro,
                                    };
                                }
                                if eh_fallback {
                                    let novo_modelo = if !cand_mod.is_empty() {
                                        Some(cand_mod.as_str())
                                    } else if cand_ag != agente_ef {
                                        Some(res["modelo"].as_str().unwrap_or_default().trim())
                                    } else {
                                        None
                                    };
                                    if let Some(mod_gravar) = novo_modelo {
                                        let _ = sqlx::query(
                                            "UPDATE conversas SET modelo_atual = ?1, atualizado_em = ?2 \
                                              WHERE id = ?3 AND email = ?4",
                                        )
                                        .bind(mod_gravar)
                                        .bind(agora)
                                        .bind(*conversa)
                                        .bind(email)
                                        .execute(n.pool_nucleo())
                                        .await;
                                    }
                                }
                                if let Some(func_id) = *funcionario_id {
                                    let no_abertura = srv
                                        .banco
                                        .ler::<Value>(crate::banco::SESSOES, &sess)
                                        .ok()
                                        .flatten()
                                        .and_then(|s| s["no"].as_str().map(str::to_owned))
                                        .or_else(|| no_escolhido.clone())
                                        .unwrap_or_default();
                                    let mae_id: Option<i64> = sqlx::query_scalar(
                                        "SELECT mae_id FROM conversas WHERE id = ?1",
                                    )
                                    .bind(*conversa)
                                    .fetch_optional(n.pool_nucleo())
                                    .await
                                    .ok()
                                    .flatten();
                                    let ag_str = ag_res.as_deref().unwrap_or(&cand_ag);
                                    crate::reserva_modelos::gravar_reserva_da_abertura(
                                        srv,
                                        &pessoa_casca,
                                        &no_abertura,
                                        &sess,
                                        func_id,
                                        (ag_str, &cand_mod),
                                        mae_id,
                                        agora,
                                    )
                                    .await;
                                }
                                let aviso = if eh_fallback {
                                    let alvo_desc = if cand_mod.is_empty() {
                                        cand_ag.clone()
                                    } else {
                                        format!("{cand_ag}/{cand_mod}")
                                    };
                                    let orig_desc = if modelo_orig.is_empty() {
                                        agente_ef.to_owned()
                                    } else {
                                        format!("{agente_ef}/{modelo_orig}")
                                    };
                                    Some(format!(
                                        "Abriu em {alvo_desc} porque {orig_desc} está sem conta elegível agora."
                                    ))
                                } else {
                                    None
                                };
                                return R::Entregue {
                                    sessao: sess,
                                    agente: ag_res,
                                    cwd: pasta_res,
                                    aviso,
                                };
                            }
                            return R::Passageiro(
                                "O nó abriu a conversa sem devolver identificador de sessão."
                                    .to_owned(),
                            );
                        }
                        202 => {
                            return R::Passageiro(
                                "A máquina recebeu o pedido e ainda está abrindo a conversa; tentando novamente."
                                    .to_owned(),
                            );
                        }
                        _ => {
                            let cod = v["erro"]["codigo"].as_str().unwrap_or_default();
                            let msg = normalizar_erro_abertura_caixa(
                                &cand_ag,
                                &v,
                                msg_erro_corpo(st, &v),
                            );
                            let res_err = if st == 429
                                || st >= 500
                                || (st == 409
                                    && (v["erro"]["pode_repetir"].as_bool() == Some(true)
                                        || cod == "sessao.abertura_em_andamento"))
                            {
                                R::Passageiro(msg.clone())
                            } else {
                                R::Permanente(msg.clone())
                            };
                            if ultimo_erro_res.is_none() {
                                ultimo_erro_res = Some(res_err);
                            }
                            pode_fallback_abertura
                                && eh_falha_sem_conta_ou_opcao(cod, v["erro"].get("detalhes"), &msg)
                        }
                    }
                }
                Err(e) => {
                    let eh_perfil_ausente = e.codigo == "contrato.campo_invalido"
                        && (e.detalhes.as_deref().and_then(|d| d["campo"].as_str())
                            == Some("/perfil")
                            || e.mensagem.contains("/perfil"));
                    let msg = if eh_perfil_ausente {
                        format!(
                            "Sem conta disponível para o agente '{cand_ag}'. Conecte uma conta nas Configurações."
                        )
                    } else {
                        e.mensagem.clone()
                    };
                    let res_err = if eh_perfil_ausente {
                        R::Permanente(msg.clone())
                    } else if e.pode_repetir
                        || e.status >= 500
                        || e.status == 429
                        || (e.status == 409 && e.codigo == "sessao.abertura_em_andamento")
                    {
                        R::Passageiro(msg.clone())
                    } else {
                        R::Permanente(msg.clone())
                    };
                    if ultimo_erro_res.is_none() {
                        ultimo_erro_res = Some(res_err);
                    }
                    pode_fallback_abertura
                        && (eh_perfil_ausente
                            || eh_falha_sem_conta_ou_opcao(&e.codigo, e.detalhes.as_deref(), &msg))
                }
            };

            if !tentar_proximo {
                return ultimo_erro_res.unwrap_or_else(|| {
                    R::Passageiro("Falha ao abrir a conversa.".to_owned())
                });
            }

            if !ja_montou_fallback {
                ja_montou_fallback = true;
                let reservas =
                    montar_candidatos_fallback_abertura(&ent_fallback, &candidatos_abertura).await;
                candidatos_abertura.extend(reservas);
            }

            idx_cand += 1;
            if idx_cand >= candidatos_abertura.len() {
                return ultimo_erro_res.unwrap_or_else(|| {
                    R::Passageiro("Nenhuma conta elegível disponível agora.".to_owned())
                });
            }
        }
    }
}

#[cfg(test)]
mod testes_fila_parada {
    use super::*;

    fn copia(estado: &str, fila: Value) -> Value {
        json!({"estado": estado, "no": "no-1", "fila": fila})
    }

    /// P-2 do motor: o que a cópia da sessão já decide antes do envio, por tipo de pedido.
    #[test]
    fn p2_portao_da_sessao_em_erro_e_da_fila_parada() {
        use FilaParada::{Guarda, Recusa, SoSeReabre};
        let queda = json!({"parada": true, "parada_por": "queda", "itens": []});
        let pessoa = json!({"parada": true, "parada_por": "pessoa", "itens": []});
        let laco = json!({"parada": true, "parada_por": "laco", "itens": []});
        let antiga = json!({"parada": true, "itens": []});
        let solta = json!({"parada": false, "itens": []});

        // Fechada: ninguém entra.
        for regra in [SoSeReabre, Guarda, Recusa] {
            assert_eq!(
                recusa_pela_copia(&copia("fechada", queda.clone()), regra),
                Some(MSG_SESSAO_FECHADA_OU_ERRO),
                "{regra:?}"
            );
        }
        // Em `erro` por queda: o envio é o que reabre o agente. Passa para todos.
        for regra in [SoSeReabre, Guarda, Recusa] {
            assert_eq!(
                recusa_pela_copia(&copia("erro", queda.clone()), regra),
                None,
                "{regra:?}"
            );
        }
        // Em `erro` de propósito, sessão antiga (sem o motivo) ou sem fila parada na cópia:
        // pedido e ordem de subida recebem a recusa de sempre; a resposta de dúvida segue.
        for fila in [&pessoa, &laco, &antiga, &solta, &Value::Null] {
            for regra in [SoSeReabre, Recusa] {
                assert_eq!(
                    recusa_pela_copia(&copia("erro", fila.clone()), regra),
                    Some(MSG_SESSAO_FECHADA_OU_ERRO),
                    "{regra:?} {fila}"
                );
            }
            assert_eq!(
                recusa_pela_copia(&copia("erro", fila.clone()), Guarda),
                None,
                "{fila}"
            );
        }
        // Sessão de pé com a fila parada de propósito: só a ordem de subida é recusada antes
        // do envio; pedido e resposta seguem, e o nó guarda.
        for fila in [&pessoa, &laco, &antiga] {
            assert_eq!(
                recusa_pela_copia(&copia("livre", fila.clone()), Recusa),
                Some(MSG_FILA_PARADA_SUBIDA),
                "{fila}"
            );
            for regra in [SoSeReabre, Guarda] {
                assert_eq!(
                    recusa_pela_copia(&copia("livre", fila.clone()), regra),
                    None,
                    "{regra:?} {fila}"
                );
            }
        }
        // Sessão de pé com a fila solta, ou parada pela queda: todos passam.
        for fila in [&solta, &queda, &Value::Null] {
            for regra in [SoSeReabre, Guarda, Recusa] {
                assert_eq!(
                    recusa_pela_copia(&copia("livre", fila.clone()), regra),
                    None,
                    "{regra:?} {fila}"
                );
            }
        }
    }

    /// O aviso do aceite separa o que roda, o que ficou guardado e o que espera por outro
    /// motivo: é por ele que a resposta de dúvida decide `rodando`, `guardada` ou nada.
    #[test]
    fn p2_aviso_do_aceite_separa_roda_guardada_e_espera() {
        let resp = |r: Value| json!({"ok": true, "resultado": r});
        assert_eq!(
            aviso_do_aceite(&resp(
                json!({"situacao": "entregue_agora", "item": "i", "turno": "t"})
            )),
            None
        );
        assert_eq!(
            aviso_do_aceite(&resp(
                json!({"situacao": "na_fila", "item": "i", "posicao": 1})
            )),
            None
        );
        let guardada = aviso_do_aceite(&resp(
            json!({"situacao": "na_fila", "item": "i-7", "posicao": 3, "motivo_espera": "parada"}),
        ))
        .unwrap();
        assert_eq!(guardada, "guardada: fila parada · item i-7");
        assert!(nucleo_regras::regras::aviso_eh_fila_parada(&guardada));
        let limite = aviso_do_aceite(&resp(
            json!({"situacao": "na_fila", "item": "i", "posicao": 1, "motivo_espera": "limite"}),
        ))
        .unwrap();
        assert_eq!(limite, "na fila: limite");
        assert!(!nucleo_regras::regras::aviso_eh_fila_parada(&limite));
    }
}

#[cfg(test)]
mod testes_palpite {
    //! Modo palpite do roteador: com `pessoas.modelo = 'jev'` a dúvida do JEV vira
    //! conversa nova; com outro modelo, segue para a escada de modelos.
    use super::*;
    use nucleo_fundacao::Recusa;
    use nucleo_mcp::jev_orq::{ClienteJev, DisjuntorJev, FutJev, VIA_JEV_PALPITE};

    struct JevIndeciso;
    impl ClienteJev for JevIndeciso {
        fn chamar<'a>(
            &'a self,
            _state: Value,
            _questions: Value,
            _rotina: &'a str,
        ) -> FutJev<'a, Result<Value, Recusa>> {
            Box::pin(async move {
                Ok(json!({
                    "destino": { "probabilities": { "f_dev": 0.45, "f_front": 0.40, "nova_geral": 0.15 } },
                    "especialidade": { "probabilities": { "backend_sql": 0.9, "geral": 0.1 } },
                }))
            })
        }
    }

    async fn rotear_como(modelo: &str) -> (bool, nucleo_mcp::jev_orq::ResultadoRotearJev) {
        let palpite = roteador_em_modo_palpite(modelo);
        let funcionarios = ["dev", "front"]
            .into_iter()
            .map(|s| FuncionarioJev {
                slug: s.to_owned(),
                nome: s.to_owned(),
                setor: Some("eng".to_owned()),
                ..Default::default()
            })
            .collect();
        let res = rotear_com_jev(
            &EntradaRotearJev {
                texto: "Ajustar a fila".to_owned(),
                funcionarios,
                usar_disjuntor: true,
                palpite,
                ..Default::default()
            },
            Some(&JevIndeciso),
            &DisjuntorJev::novo(),
        )
        .await;
        (palpite, res)
    }

    #[tokio::test]
    async fn indeciso_com_modelo_jev_vira_conversa_nova_sem_escada() {
        let (palpite, res) = rotear_como("jev").await;
        assert!(palpite);
        assert_eq!(res.estado, "palpite");
        let dec = res.decisao.as_ref();
        assert!(dec.is_some_and(|d| d.destino == "nova"
            && d.conversa.is_none()
            && d.via == VIA_JEV_PALPITE
            && d.motivo.starts_with("JEV, palpite (")));
        assert!(!escada_entra_apos_jev(palpite, &res.estado));
    }

    #[tokio::test]
    async fn indeciso_com_opus_segue_para_a_escada() {
        let (palpite, res) = rotear_como("opus").await;
        assert!(!palpite);
        assert_eq!(res.estado, "indeciso");
        assert!(res.decisao.is_none());
        assert!(escada_entra_apos_jev(palpite, &res.estado));
        assert_eq!(
            escada_modelos_roteador("opus").first().map(String::as_str),
            Some("opus")
        );
    }

    #[test]
    fn modo_palpite_so_entra_a_escada_com_o_jev_fora() {
        for estado in ["teto", "erro", "indisponivel"] {
            assert!(escada_entra_apos_jev(true, estado), "{estado}");
            assert!(escada_entra_apos_jev(false, estado), "{estado}");
        }
        assert!(!escada_entra_apos_jev(true, "indeciso"));
        assert!(escada_entra_apos_jev(false, "indeciso"));
        assert!(roteador_em_modo_palpite(" jev "));
        assert!(!roteador_em_modo_palpite("claude/jev"));
        assert!(!roteador_em_modo_palpite("sonnet"));
        assert!(
            !escada_modelos_roteador("jev").iter().any(|m| m == "jev"),
            "jev nunca é degrau da escada"
        );
    }
}

#[cfg(test)]
mod testes_reserva_no {
    //! Reserva do roteador pela conta do agente no nó: degraus, rótulo de quem decidiu,
    //! envelope da resposta e leitura dos erros de `revisor.perguntar`.
    use super::*;

    #[test]
    fn escada_poe_o_modelo_da_pessoa_na_frente_e_helium_e_opus_de_reserva() {
        assert_eq!(
            escada_modelos_roteador("antigravity/gemini-helium-low"),
            vec!["antigravity/gemini-helium-low", "opus"]
        );
        assert_eq!(
            escada_modelos_roteador("opus"),
            vec!["opus", "antigravity/gemini-helium-low"]
        );
        assert_eq!(
            escada_modelos_roteador("claude/opus"),
            vec!["claude/opus", "antigravity/gemini-helium-low"]
        );
        assert_eq!(
            escada_modelos_roteador(" claude/OPUS "),
            vec!["claude/OPUS", "antigravity/gemini-helium-low"]
        );
        assert_eq!(
            escada_modelos_roteador("codex/gpt-5.4"),
            vec!["codex/gpt-5.4", "antigravity/gemini-helium-low", "opus"]
        );
        assert_eq!(
            escada_modelos_roteador("claude-sonnet-4-6"),
            vec!["claude-sonnet-4-6", "antigravity/gemini-helium-low", "opus"]
        );
        assert_eq!(
            escada_modelos_roteador("jev"),
            vec!["antigravity/gemini-helium-low", "opus"]
        );
        assert_eq!(
            escada_modelos_roteador(""),
            vec!["antigravity/gemini-helium-low", "opus"]
        );
        assert_eq!(
            DEGRAUS_RESERVA_ROTEADOR,
            &["antigravity/gemini-helium-low", "opus"]
        );
    }

    #[test]
    fn agente_e_modelo_e_rotulo_de_quem_decidiu() {
        assert_eq!(
            agente_e_modelo_do_degrau("opus"),
            ("claude".to_owned(), "opus".to_owned())
        );
        assert_eq!(
            agente_e_modelo_do_degrau("Codex/gpt-5.4"),
            ("codex".to_owned(), "gpt-5.4".to_owned())
        );
        assert_eq!(rotulo_quem_decidiu("opus", "Leo 2"), "opus (conta Leo 2)");
        assert_eq!(rotulo_quem_decidiu("opus", "  "), "opus");
        assert_eq!(
            motivo_com_quem("opus (conta Leo 2)", " Pedido de infra. "),
            "opus (conta Leo 2): Pedido de infra."
        );
        assert_eq!(motivo_com_quem("sem modelo", ""), "sem modelo.");
    }

    #[test]
    fn envelope_do_no_e_lido_como_a_saida_da_cli_e_traz_quem() {
        let decisao = json!({
            "destino": "nova",
            "area": "so-infra/dev-infra",
            "titulo": "Migrar fila",
            "motivo": "É de infra",
            "funcionarioSlug": "dev-infra",
            "especialidade": "arquitetura"
        })
        .to_string();
        let env = envelope_resposta_no(&decisao, "opus (conta Leo 2)");
        let lido = ler_decisao(&env);
        assert!(lido.is_ok(), "envelope ilegível: {:?}", lido.err());
        let Ok(dec) = lido else { return };
        assert_eq!(dec.destino, "nova");
        assert_eq!(dec.area, "so-infra/dev-infra");
        assert_eq!(dec.motivo, "É de infra");
        assert_eq!(quem_decidiu_saida(&env, "opus"), "opus (conta Leo 2)");
        // Saída da CLI (sem `quem`): o modelo do degrau, sem o agente.
        assert_eq!(
            quem_decidiu_saida(r#"{"structured_output":{}}"#, "codex/gpt-5.4"),
            "gpt-5.4"
        );
        assert_eq!(quem_decidiu_saida("texto solto", "opus"), "opus");
    }

    #[test]
    fn pergunta_ao_no_leva_sistema_pedido_e_esquema() {
        let p = PedidoRoteadorLlm {
            sistema: "SISTEMA".to_owned(),
            prompt: "PEDIDO".to_owned(),
            esquema: json!({"type": "object"}),
            modelo: "opus".to_owned(),
            esforco: "high".to_owned(),
            email: "a@b.c".to_owned(),
            area_trabalho: "trabalho".to_owned(),
        };
        let t = texto_pergunta_roteador(&p);
        assert!(t.starts_with("SISTEMA\n\nPEDIDO\n\n"), "{t}");
        assert!(t.ends_with("{\"type\":\"object\"}"), "{t}");
        assert!(!t.contains("a@b.c"), "o e-mail não vai na pergunta");
    }

    #[test]
    fn erros_do_no_descem_a_escada_sem_marcar_a_conta() {
        let sem_prova = json!({"codigo": "invalido", "detalhes": {"motivo": "revisor_sem_modo_seguro", "versao": "2.1.400"}});
        assert_eq!(
            erro_do_no_para_roteador(&sem_prova, "opus"),
            ErroRoteadorLlm::Permanente(
                "opus: a CLI 2.1.400 do nó não passou na prova de modo seguro".to_owned()
            )
        );
        let sem_marca = json!({"detalhes": {"motivo": "revisor_sem_modo_seguro"}});
        assert_eq!(
            erro_do_no_para_roteador(&sem_marca, "gemini"),
            ErroRoteadorLlm::Permanente("gemini: o agente não tem modo seguro no nó".to_owned())
        );
        for motivo in ["erro_da_cli", "saiu_com_erro", "prazo"] {
            let e = json!({"codigo": "falhou", "detalhes": {"motivo": motivo}});
            assert_eq!(
                erro_do_no_para_roteador(&e, "opus"),
                ErroRoteadorLlm::Adiado(format!("opus: {motivo}")),
                "{motivo}"
            );
        }
        for codigo in ["perfil.sem_login", "no_desconectado"] {
            let e = json!({"codigo": codigo});
            assert_eq!(
                erro_do_no_para_roteador(&e, "opus"),
                ErroRoteadorLlm::Adiado(format!("opus: {codigo}")),
                "{codigo}"
            );
        }
        let grande = json!({"codigo": "falhou", "detalhes": {"motivo": "saida_grande"}});
        assert_eq!(
            erro_do_no_para_roteador(&grande, "opus"),
            ErroRoteadorLlm::Permanente("opus: saida_grande".to_owned())
        );
    }

    #[test]
    fn motivo_sem_modelo_diz_por_que_foi_direto() {
        assert_eq!(
            motivo_sem_modelo("erro", true, 2),
            "nenhum modelo da escada serviu"
        );
        assert_eq!(
            motivo_sem_modelo("teto", false, 0),
            "JEV no teto do dia e sem modelo reserva"
        );
        assert_eq!(
            motivo_sem_modelo("erro", false, 0),
            "JEV fora e sem modelo reserva"
        );
        assert_eq!(
            motivo_sem_modelo("indeciso", true, 0),
            "JEV indeciso e sem modelo reserva"
        );
        assert_eq!(
            motivo_sem_modelo("sem_chave", false, 0),
            "sem JEV nem modelo reserva configurado"
        );
    }

    #[test]
    fn cli_do_roteador_so_com_caminho_explicito() {
        // Sem a variável não há CLI: nada de procurar `claude` no PATH.
        assert!(executavel_explicito("ORQ_ROTEADOR_TESTE_BIN_QUE_NAO_EXISTE").is_none());
    }

    #[tokio::test]
    async fn vincular_sessao_conversa_caixa_marca_rodando_e_rodando_desde() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE conversas (\
                id INTEGER PRIMARY KEY, email TEXT NOT NULL, sessao TEXT, \
                agente TEXT, cwd TEXT, estado TEXT, rodando INTEGER DEFAULT 0, \
                rodando_desde INTEGER, ultima_atividade INTEGER, atualizado_em INTEGER\
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO conversas (id, email, estado, rodando, rodando_desde) \
             VALUES (42, 'leo@ex.com', 'nascendo', 0, NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let agora = 1_797_830_000_000i64;
        vincular_sessao_conversa_caixa(
            &pool,
            42,
            "leo@ex.com",
            "sess-caixa-42",
            Some("antigravity"),
            Some("/srv/trabalho"),
            agora,
        )
        .await
        .unwrap();

        let (rodando, desde): (i64, Option<i64>) =
            sqlx::query_as("SELECT rodando, rodando_desde FROM conversas WHERE id = 42")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rodando, 1);
        assert_eq!(desde, Some(agora));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes_failover_fixado_conta {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use crate::banco::NOS;
    use crate::config::{AreaConfig, Config, Limites, Token};
    use crate::distribuicao_abertura::ConfigDistribuicao;
    use crate::nucleo::estado::{ConfigNucleoDominio, sha256_hex};
    use crate::retencao::Retencao;
    use crate::{Conexao, Saida, travar};
    use tokio::sync::mpsc;

    const LEO_EMAIL: &str = "leo@exemplo.com";
    const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

    struct AmbFailover {
        srv: Arc<Srv>,
        nucleo: Arc<NucleoDominio>,
        pasta: String,
        _dir: tempfile::TempDir,
    }

    async fn subir_amb_failover() -> AmbFailover {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        let raiz = std::fs::canonicalize(&raiz).unwrap();
        let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
        let cfg = Config {
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 15,
            prazo_abrir_s: 30,
            token: vec![Token {
                resumo: format!("sha256:{}", sha256_hex("tok-failover-fixado")),
                pessoa: LEO_EMAIL.to_owned(),
                nome: "Leo".to_owned(),
                papel: Papel::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            }],
            origens_permitidas: vec!["https://tela.exemplo".to_owned()],
            limites: Limites {
                escritas_por_minuto: 500,
                aberturas_por_minuto: 200,
                ..Limites::default()
            },
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: Retencao::default(),
            pasta_ativos: None,
            raiz_areas: Some(raiz.clone()),
            raizes_proibidas_extras: Vec::new(),
            area_padrao: Some("trabalho".to_owned()),
            area: vec![AreaConfig {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("trabalho"),
                cor: "azul".to_owned(),
                arquivada: false,
                membros: vec![LEO_EMAIL.to_owned()],
            }],
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            permitir_token_pessoa_teste: true,
            cadernos: Default::default(),
            instalacao: Default::default(),
            gasto: Default::default(),
            distribuicao: ConfigDistribuicao {
                ligada: true,
                ..ConfigDistribuicao::default()
            },
        };
        let srv = Srv::novo(cfg).unwrap();
        let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
        let seeds = srv.cfg.area.clone();
        let nucleo = NucleoDominio::abrir_com_bancos(
            cfg_n2,
            srv.banco.conjunto().clone(),
            &seeds,
            &[LEO_EMAIL.to_owned()],
        )
        .await
        .unwrap();
        let _ = srv.nucleo.set(Arc::clone(&nucleo));
        AmbFailover {
            srv,
            nucleo,
            pasta,
            _dir: dir,
        }
    }

    async fn ligar_no_falso(
        amb: &AmbFailover,
        no_id: &str,
        saturado: bool,
        pastas_permitidas: &[&str],
    ) -> Arc<Mutex<Vec<Value>>> {
        let gib: u64 = 1 << 30;
        let estado = json!({
            "sessoes_acordadas": if saturado { 10 } else { 0 },
            "memoria_bytes": 0,
            "agentes": [
                {"agente": "claude", "instalado": true},
                {"agente": "antigravity", "instalado": true},
            ],
            "politica": {
                "valida": true,
                "agentes_permitidos": ["claude", "antigravity"],
                "pastas_permitidas": pastas_permitidas,
            },
            "carga": {
                "lido_em": util::agora(),
                "cpus": 8,
                "carga_1m": 0.5,
                "cpu_pct": 10.0,
                "mem_total_bytes": 16 * gib,
                "mem_disponivel_bytes": 12 * gib,
                "psi_cpu_some10": 0.0,
                "psi_mem_some10": 0.0,
                "disco_livre_bytes": 100 * gib,
                "fila_local": 0,
                "tetos": {"sessoes_acordadas": 10, "memoria_no_mb": 0},
                "saturado": saturado,
                "motivo": if saturado { "teto_memoria" } else { "" },
            }
        });
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste-failover",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": LEO_EMAIL,
            "autorizados": [],
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "leo",
            "ultimo_no_estado": estado,
            "criado_em": util::agora(),
        });
        amb.srv.banco.gravar(NOS, no_id, &reg).unwrap();
        let agora_s = util::agora_unix();
        let pool = amb.nucleo.pool_nucleo();
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1, 'Leo', 'administrador', 'completo', 'local', 'ativa', ?2, ?3, ?3) \
             ON CONFLICT(pessoa) DO UPDATE SET estado = 'ativa', \
                 senha_hash = COALESCE(auth_contas.senha_hash, excluded.senha_hash), \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(LEO_EMAIL)
        .bind(HASH_SENHA_DEMO)
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, ?2, 'leo', 'linux', ?3, ?4) \
             ON CONFLICT(no_id) DO NOTHING",
        )
        .bind(no_id)
        .bind(LEO_EMAIL)
        .bind(util::sha256_hex(no_id.as_bytes()))
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nos_areas (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
             VALUES (?1, 'trabalho', ?2, NULL, ?3, ?4, ?4) \
             ON CONFLICT(no_id, area_id) DO UPDATE SET raiz_no = excluded.raiz_no",
        )
        .bind(no_id)
        .bind(&amb.pasta)
        .bind(LEO_EMAIL)
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (ftx, frx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: no_id.to_owned(),
            geracao: 1,
            saida: tx,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        });
        travar(&amb.srv.conexoes).insert(no_id.to_owned(), con.clone());
        let log: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let log_c = log.clone();
        let seq = AtomicUsize::new(0);
        let prefixo = format!("s-{no_id}");
        tokio::spawn(async move {
            let _manter = ftx;
            while let Some(msg) = rx.recv().await {
                let Saida::Texto(txt) = msg else { continue };
                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                log_c.lock().unwrap().push(v.clone());
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let resultado = match v["nome"].as_str().unwrap_or_default() {
                    "sessao.abrir" => {
                        let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                        json!({
                            "sessao": format!("{prefixo}-{n}"),
                            "agente": v["dados"]["agente"].as_str().unwrap_or("antigravity"),
                            "pasta": v["dados"]["pasta"].as_str().unwrap_or(""),
                            "primeiro_pedido": {"situacao": "entregue_agora"},
                        })
                    }
                    _ => json!({}),
                };
                let env = json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado
                });
                if let Some(p) = travar(&con.pendentes).remove(&id) {
                    let _ = p.resposta.send(env);
                }
            }
        });
        log
    }

    async fn inserir_conta_com_perfil(
        pool: &sqlx::SqlitePool,
        conta_id: &str,
        provedor: &str,
        no_id: &str,
        perfil_nome: &str,
        opcoes_json: &str,
    ) {
        let agora_s = util::agora_unix();
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', ?4, 'dono', \
                     'ativa', 0, 'ativa', '', 'vigente', 'l•••@exemplo.com', ?2, \
                     'titular_reauth', ?5, 'etag-12345678', ?6, ?6, ?6)",
        )
        .bind(conta_id)
        .bind(LEO_EMAIL)
        .bind(provedor)
        .bind(conta_id)
        .bind(util::sha256_hex(conta_id.as_bytes()))
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, opcoes_json, \
              opcoes_medidas_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', ?4, ?5, ?6, ?6, ?6)",
        )
        .bind(conta_id)
        .bind(no_id)
        .bind(perfil_nome)
        .bind(LEO_EMAIL)
        .bind(opcoes_json)
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn entregar_nova_rotina_fixa_faz_failover_por_conta_ou_modelo_ausente() {
        let amb = subir_amb_failover().await;
        let pool = amb.nucleo.pool_nucleo();
        let agora_s = util::agora_unix();
        let agora = agora_ms();

        // Casa saturada (como no incidente real #2452..#2456) + segundo nó livre.
        let pasta_ref = amb.pasta.clone();
        let log_casa = ligar_no_falso(&amb, "no-casa", true, &[pasta_ref.as_str()]).await;
        let log_extra = ligar_no_falso(&amb, "no-extra", false, &[pasta_ref.as_str()]).await;

        sqlx::query(
            "INSERT INTO distribuicao_preferencias \
             (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
             VALUES (?1, 'trabalho', 'auto', NULL, 'no-casa', 0, ?2)",
        )
        .bind(LEO_EMAIL)
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();

        // Antigravity com `opcoes_json` real contendo neon/hydrogen, sem `gemini-helium`.
        let opcoes_ag = json!({
            "config": [{
                "id": "model",
                "category": "model",
                "options": [
                    {"value": "gemini-4-neon", "name": "Gemini 4 Neon"},
                    {"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}
                ]
            }, {
                "id": "thought_level",
                "category": "thought_level",
                "options": [
                    {"value": "medium", "name": "Medium"},
                    {"value": "high", "name": "High"}
                ]
            }]
        })
        .to_string();
        inserir_conta_com_perfil(
            pool,
            "ct_ag_failover_1",
            "antigravity",
            "no-casa",
            "p-ag-1",
            &opcoes_ag,
        )
        .await;

        // Claude pronta em `no-casa` sem `opcoes_json` medido, porém em limite 5h ativo.
        inserir_conta_com_perfil(
            pool,
            "ct_cl_failover_1",
            "claude",
            "no-casa",
            "p-cl-1",
            "{}",
        )
        .await;
        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
              estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, volta_efetiva_em, \
              ultimo_erro_codigo, medido_em, atualizado_em, fonte_ultima_marca) \
             VALUES ('pessoal', ?1, 'claude', 'ct_cl_failover_1', 'padrao', 'ct_cl_failover_1', \
                     'ativa', 'limitado_5h', 100.0, ?2, ?2, 'limitado_5h', ?3, ?3, 'erro_turno')",
        )
        .bind(LEO_EMAIL)
        .bind(agora_s + 3600)
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();

        // Benchmark `copy_conteudo`: #1 gemini-helium (ausente), #2 claude/opus (em limite), #3 gemini-4-neon (disponível).
        let ranking_copy = json!([
            {"harness": "antigravity", "modelo": "gemini-helium", "esforco": "xhigh", "nome": "Gemini Helium", "score": 65.3, "motivo": "top1"},
            {"harness": "claude", "modelo": "opus", "esforco": "max", "nome": "Claude Opus", "score": 64.5, "motivo": "top2"},
            {"harness": "antigravity", "modelo": "gemini-4-neon", "esforco": "high", "nome": "Gemini 4 Neon", "score": 63.8, "motivo": "top3"}
        ])
        .to_string();
        sqlx::query(
            "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
             VALUES ('copy_conteudo', 'teste', ?1, '', ?2) \
             ON CONFLICT(especialidade) DO UPDATE SET ranking = excluded.ranking, atualizado_em = excluded.atualizado_em",
        )
        .bind(&ranking_copy)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        let func_id: i64 = sqlx::query_scalar(
            "INSERT INTO funcionarios \
             (slug, nome, papel, especialidade, modo_modelo, harness, modelo, esforco, conta, \
              fallback_harness, fallback_modelo, cwd_padrao, ativo, criado_em, atualizado_em) \
             VALUES ('suporte-nota', 'Suporte Nota', 'especialista', 'copy_conteudo', 'benchmark', \
                     'claude', 'sonnet', 'high', '', '', '', ?1, 1, ?2, ?2) \
             RETURNING id",
        )
        .bind(&amb.pasta)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();

        let conv_a: i64 = sqlx::query_scalar(
            "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
             orquestrada, cwd, funcionario_id, modelo_atual, criado_em, atualizado_em) \
             VALUES (?1, 'antigravity', NULL, 'Rotina A', 'trabalho', 'trabalho', 'nascendo', 1, \
                     ?2, ?3, 'gemini-helium', ?4, ?4) RETURNING id",
        )
        .bind(LEO_EMAIL)
        .bind(&amb.pasta)
        .bind(func_id)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();

        // Subcaso A: rotina em modo fixo (Casa) com `antigravity/gemini-helium` ausente em `opcoes_json`.
        let pedido_a = PedidoEntregaItemCaixa::Nova {
            item_id: 106360,
            email: LEO_EMAIL.to_owned(),
            area_trabalho: "trabalho".to_owned(),
            origem_item: "rotina".to_owned(),
            texto: "Triar suporte".to_owned(),
            titulo: "so-suporte-nota-triagem".to_owned(),
            agente: "antigravity".to_owned(),
            modelo: "gemini-helium".to_owned(),
            esforco: "xhigh".to_owned(),
            conta: String::new(),
            cwd: amb.pasta.clone(),
            permissao: Vec::new(),
            conversa: conv_a,
            funcionario_id: Some(func_id),
            area: "trabalho".to_owned(),
            como_pessoa: false,
            forcado: false,
            opcoes: OpcoesExecucaoItem::default(),
        };
        let res_a = entregar_nova_pelo_srv(&amb.srv, pool, &amb.nucleo, &pedido_a, agora).await;
        match res_a {
            ResultadoDespachoCaixa::Entregue {
                sessao,
                agente,
                aviso,
                ..
            } => {
                assert!(
                    sessao.starts_with("s-no-casa-"),
                    "abriu fora da Casa: {sessao}"
                );
                assert_eq!(agente.as_deref(), Some("antigravity"));
                assert!(
                    aviso
                        .as_deref()
                        .is_some_and(|a| a.contains("gemini-4-neon")),
                    "aviso inesperado: {aviso:?}"
                );
            }
            outro => panic!("esperava failover em modo fixo para gemini-4-neon, veio: {outro:?}"),
        }
        let modelo_conv_a: String =
            sqlx::query_scalar("SELECT modelo_atual FROM conversas WHERE id = ?1")
                .bind(conv_a)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(modelo_conv_a, "gemini-4-neon");
        assert_eq!(
            log_extra
                .lock()
                .unwrap()
                .iter()
                .filter(|v| v["nome"] == "sessao.abrir")
                .count(),
            0,
            "rotina em modo fixo nunca sai da Casa"
        );
        let aberturas_casa: Vec<Value> = log_casa
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.abrir")
            .map(|v| v["dados"].clone())
            .collect();
        assert_eq!(aberturas_casa.len(), 1);
        assert_eq!(aberturas_casa[0]["modelo"], "gemini-4-neon");

        // Subcaso B: rotina em modo fixo começa em `claude/opus` (sem `opcoes_json` medido,
        // falha na D5 com `FIXADO_INELEGIVEL` exclusivamente por cota 5h esgotada) e faz failover
        // para `antigravity/gemini-4-neon` na própria Casa.
        let conv_b: i64 = sqlx::query_scalar(
            "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
             orquestrada, cwd, funcionario_id, modelo_atual, criado_em, atualizado_em) \
             VALUES (?1, 'claude', NULL, 'Rotina B', 'trabalho', 'trabalho', 'nascendo', 1, \
                     ?2, ?3, 'opus', ?4, ?4) RETURNING id",
        )
        .bind(LEO_EMAIL)
        .bind(&amb.pasta)
        .bind(func_id)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();
        let pedido_b = PedidoEntregaItemCaixa::Nova {
            item_id: 106364,
            email: LEO_EMAIL.to_owned(),
            area_trabalho: "trabalho".to_owned(),
            origem_item: "rotina".to_owned(),
            texto: "Triar suporte 2".to_owned(),
            titulo: "so-suporte-nota-triagem".to_owned(),
            agente: "claude".to_owned(),
            modelo: "opus".to_owned(),
            esforco: "max".to_owned(),
            conta: String::new(),
            cwd: amb.pasta.clone(),
            permissao: Vec::new(),
            conversa: conv_b,
            funcionario_id: Some(func_id),
            area: "trabalho".to_owned(),
            como_pessoa: false,
            forcado: false,
            opcoes: OpcoesExecucaoItem::default(),
        };
        let res_b = entregar_nova_pelo_srv(&amb.srv, pool, &amb.nucleo, &pedido_b, agora).await;
        match res_b {
            ResultadoDespachoCaixa::Entregue { sessao, agente, .. } => {
                assert!(
                    sessao.starts_with("s-no-casa-"),
                    "abriu fora da Casa: {sessao}"
                );
                assert_eq!(agente.as_deref(), Some("antigravity"));
            }
            outro => panic!("esperava failover pós FIXADO_INELEGIVEL(!conta), veio: {outro:?}"),
        }

        // Subcaso C: falha real de pasta proibida no nó fixado NÃO faz failover de modelo nem
        // mascara o motivo de "Onde roda".
        let pedido_pasta_ruim = PedidoEntregaItemCaixa::Nova {
            item_id: 106365,
            email: LEO_EMAIL.to_owned(),
            area_trabalho: "trabalho".to_owned(),
            origem_item: "rotina".to_owned(),
            texto: "Pasta fora da política".to_owned(),
            titulo: "rotina-pasta-ruim".to_owned(),
            agente: "claude".to_owned(),
            modelo: "opus".to_owned(),
            esforco: "max".to_owned(),
            conta: String::new(),
            cwd: "/pasta/proibida/inexistente".to_owned(),
            permissao: Vec::new(),
            conversa: conv_b,
            funcionario_id: Some(func_id),
            area: "trabalho".to_owned(),
            como_pessoa: false,
            forcado: false,
            opcoes: OpcoesExecucaoItem::default(),
        };
        let res_c =
            entregar_nova_pelo_srv(&amb.srv, pool, &amb.nucleo, &pedido_pasta_ruim, agora).await;
        match res_c {
            ResultadoDespachoCaixa::Passageiro(msg) | ResultadoDespachoCaixa::Permanente(msg) => {
                assert!(
                    msg.contains("Onde roda"),
                    "falha de pasta no nó fixado não pode ser mascarada como sem conta: {msg}"
                );
            }
            outro => panic!("esperava recusa por pasta no nó fixado, veio: {outro:?}"),
        }

        // Subcaso D: pedido com `forcado = true` em `antigravity/gemini-helium` NÃO troca de
        // modelo silenciosamente e devolve diagnóstico específico de falta de conta no nó fixado.
        let pedido_forcado = PedidoEntregaItemCaixa::Nova {
            item_id: 106366,
            email: LEO_EMAIL.to_owned(),
            area_trabalho: "trabalho".to_owned(),
            origem_item: "rotina".to_owned(),
            texto: "Forcado em gemini-helium".to_owned(),
            titulo: "rotina-forcada".to_owned(),
            agente: "antigravity".to_owned(),
            modelo: "gemini-helium".to_owned(),
            esforco: "xhigh".to_owned(),
            conta: String::new(),
            cwd: amb.pasta.clone(),
            permissao: Vec::new(),
            conversa: conv_b,
            funcionario_id: Some(func_id),
            area: "trabalho".to_owned(),
            como_pessoa: false,
            forcado: true,
            opcoes: OpcoesExecucaoItem::default(),
        };
        let res_d =
            entregar_nova_pelo_srv(&amb.srv, pool, &amb.nucleo, &pedido_forcado, agora).await;
        match res_d {
            ResultadoDespachoCaixa::Passageiro(msg) | ResultadoDespachoCaixa::Permanente(msg) => {
                assert!(
                    msg.contains("Nenhuma conta elegível disponível agora no nó fixado"),
                    "esperava diagnóstico de sem conta no nó fixado, veio: {msg}"
                );
                assert!(
                    msg.contains("[antigravity · gemini-helium]"),
                    "esperava alvo no diagnóstico, veio: {msg}"
                );
            }
            outro => panic!("pedido forçado não deve fazer failover silencioso: {outro:?}"),
        }
    }

    #[test]
    fn eh_falha_sem_conta_ou_opcao_reconhece_fixado_sem_conta_e_recusa_falha_infra() {
        let det_conta = json!({
            "motivo": "fixado_inelegivel",
            "causa": "sem_conta_elegivel"
        });
        assert!(eh_falha_sem_conta_ou_opcao(
            "distribuicao.sem_no",
            Some(&det_conta),
            "Nenhuma conta elegível disponível agora no nó fixado para o agente/modelo escolhido [antigravity · gemini-helium]."
        ));
        assert!(eh_falha_sem_conta_ou_opcao(
            "conta.nenhuma_elegivel",
            None,
            "Nenhuma conta elegível disponível para este agente neste nó."
        ));
        assert!(eh_falha_sem_conta_ou_opcao(
            "agente.opcao_indisponivel",
            None,
            "Modelo indisponível"
        ));
        assert!(!eh_falha_sem_conta_ou_opcao(
            "distribuicao.sem_no",
            None,
            "O nó fixado em \"Onde roda\" para esta área não pode abrir este trabalho (sem acesso, fora da área, sem a pasta, o agente ou a conta)."
        ));
    }
}
