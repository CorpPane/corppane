//! Anfitrião persistente por sessão (ADR-001).
//!
//! Separa a posse do processo do agente ACP da vida do daemon `motor`:
//! - cada sessão ativa roda um processo destacado `motor anfitriao` em sessão
//!   Unix própria (`setsid`), acessível apenas por soquete Unix `0600` com
//!   `SO_PEERCRED` do mesmo UID + capacidade aleatória de 256 bits em descritor
//!   `0600` (sem credenciais de API no descritor, argv nem ambiente do anfitrião);
//! - quando o `motor` reinicia (atualização `SIGTERM` ou queda `SIGKILL`),
//!   o anfitrião e o agente seguem vivos, mantendo o turno em andamento, o
//!   diário limitado `0600` e as interações pendentes (`session/request_permission`);
//! - ao voltar, o `motor` adota o anfitrião sem repetir `initialize`,
//!   `session/new`, `session/resume` nem `session/load`, recupera a correlação
//!   JSON-RPC (remapeamento monotônico de IDs) e recebe os eventos não
//!   confirmados em ordem causal até confirmar (`ack`) pós-durabilidade no `redb`.
//!
//! Referência arquitetural (Apache-2.0, só conceito; implementação original em Rust):
//! `OrchestratorInc/agent-orchestrator` (`docs/adr/0003-persistent-chat-provider-host.md`
//! e `docs/research/persistent-acp-chat-hosts.md`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use motor_acp::cliente::{self as acp, BlocoPedido, ErroRpc, LinhaAcpTraduzida, ServidorMcp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::armazenamento::hora_agora;
use crate::caminhos::{self, Pastas};
use crate::identidade;
use crate::nucleo::iguais_tempo_constante;
use crate::processo::{self, AmbienteAgente};
use crate::segredos::{self, Segredo};
use crate::sistema::ponte::{Atual as Local, PonteLocal};

/// Versão do protocolo local `motor <-> motor anfitriao`.
pub const VERSAO_ANFITRIAO: u32 = 1;

/// Variável sem segredo no ambiente do processo `motor anfitriao` para validar
/// que o PID realmente pertence à sessão (evita matar PID reaproveitado).
pub const VAR_MARCA_ANFITRIAO: &str = "MOTOR_ANFITRIAO_SESSAO";

/// Quantas linhas de `stderr` do agente ficam retidas enquanto não há controlador.
const TETO_STDERR_DESCONECTADO: usize = 64;

/// Tempo máximo que o anfitrião espera com o agente já morto e sem controlador
/// antes de limpar os arquivos e encerrar.
const GRACA_AGENTE_MORTO: Duration = Duration::from_secs(300);

/// Impressão estável de posse da sessão (ADR-001): contém apenas campos
/// imutáveis da sessão; atributos mutáveis (modo, modelo/esforço, caminho do
/// binário, instruções geradas) ficam de fora para permitir atualização do
/// `motor` e trocas de modo mantendo o anfitrião vivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentidadeDono {
    pub sessao: String,
    pub agente: String,
    pub pasta: String,
    pub perfil: String,
}

/// Descritor `0600` em `$XDG_DATA_HOME/motor/anfitrioes/<sessao>.json`.
/// Nunca carrega chave de API nem segredo do provedor (`M-43`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescritorAnfitriao {
    pub versao: u32,
    pub sessao: String,
    pub host_ns: String,
    pub segredo_b64: String,
    pub soquete: String,
    pub pid_anfitriao: i32,
    pub pid_agente: i32,
    pub dono: IdentidadeDono,
    pub criado_em: String,
}

/// Payload enviado uma única vez no `stdin` do `motor anfitriao` no arranque
/// (pipe em memória, nunca vai para disco nem argv; o buffer é zerado após o parse).
///
/// `vars_ambiente` leva a senha por sessão do servidor HTTP interno do agente (P0, ex.:
/// `OPENCODE_SERVER_PASSWORD`) e `segredo_ambiente` a chave do provedor: as duas cópias são
/// zeradas por [`BootstrapAnfitriao::apagar_segredos`], chamado assim que o ambiente do agente
/// foi montado e de novo no `Drop`.
#[derive(Serialize, Deserialize)]
pub struct BootstrapAnfitriao {
    pub sessao: String,
    pub dono: IdentidadeDono,
    pub executavel: String,
    pub argumentos: Vec<String>,
    pub privilegio_liberado: bool,
    pub vars_ambiente: BTreeMap<String, String>,
    pub segredo_ambiente: Option<(String, String)>,
}

/// Zera, no lugar, o valor de cada variável (as chaves ficam, com valor vazio).
fn zerar_valores_de_ambiente(vars: &mut BTreeMap<String, String>) {
    use zeroize::Zeroize;
    for v in vars.values_mut() {
        v.zeroize();
    }
}

impl BootstrapAnfitriao {
    /// Zera e esvazia as cópias dos valores de ambiente e do segredo do provedor. Depois disso o
    /// bootstrap não serve mais pra montar o ambiente do agente.
    pub fn apagar_segredos(&mut self) {
        use zeroize::Zeroize;
        zerar_valores_de_ambiente(&mut self.vars_ambiente);
        self.vars_ambiente.clear();
        if let Some((_, mut s)) = self.segredo_ambiente.take() {
            s.zeroize();
        }
    }
}

impl Drop for BootstrapAnfitriao {
    fn drop(&mut self) {
        self.apagar_segredos();
    }
}

/// Resposta única escrita pelo `motor anfitriao` no `stdout` ao ficar pronto.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProntoAnfitriao {
    ok: bool,
    #[serde(default)]
    pid_anfitriao: i32,
    #[serde(default)]
    pid_agente: i32,
    #[serde(default)]
    soquete: String,
    #[serde(default)]
    host_ns: String,
    #[serde(default)]
    erro: Option<String>,
}

/// Estado de interação pendente (`session/request_permission`) exposto no snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteracaoResumo {
    pub interacao_id: String,
    pub ev_id: u64,
    pub linha_acp: String,
    pub respondida: bool,
}

/// Estado de turno em andamento retido pelo anfitrião.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnoResumo {
    pub turno_id: String,
    pub concluido: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resultado_ev_id: Option<u64>,
}

/// EP12-06(b): sinalização neutra de trabalho em curso após `PromptFim`
/// (turnos em `AguardandoPassos`/`JanelaSossego`, turno espontâneo ou comandos
/// promovidos em segundo plano com `turno_id: None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrabalhoAtivoResumo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turno_id: Option<String>,
}

/// Fotografia do estado ACP em cache devolvida no aperto de mão `anexar`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAnfitriao {
    pub host_ns: String,
    pub pid_anfitriao: i32,
    pub pid_agente: i32,
    pub agente_vivo: bool,
    #[serde(default)]
    pub anuncio: Option<Value>,
    #[serde(default)]
    pub sessao_acp: Option<String>,
    #[serde(default)]
    pub sessao_resultado: Option<Value>,
    #[serde(default)]
    pub modo_atual: Option<String>,
    #[serde(default)]
    pub opcoes_config: Value,
    #[serde(default)]
    pub turno_ativo: Option<TurnoResumo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trabalho_ativo: Option<TrabalhoAtivoResumo>,
    pub ultimo_ev_id: u64,
    pub ev_ack: u64,
    #[serde(default)]
    pub interacoes_pendentes: Vec<InteracaoResumo>,
}

/// Evento durável registrado no diário `0600` do anfitrião.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum EventoAnfitriao {
    Atualizacao {
        linha_acp: String,
    },
    Permissao {
        interacao_id: String,
        linha_acp: String,
    },
    InteracaoRespondida {
        interacao_id: String,
        resultado: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadados: Option<Value>,
    },
    PedidoNaoAtendido {
        metodo: String,
    },
    LinhaInvalida {
        motivo: String,
    },
    PromptFim {
        turno_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resultado: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        erro_codigo: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        erro_mensagem: Option<String>,
    },
    ErroDiario {
        mensagem: String,
    },
    AgenteFechou {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codigo_saida: Option<i32>,
    },
}

/// Entrada do diário `0600` (uma linha JSON por evento).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistroDiario {
    pub ev_id: u64,
    pub host_ns: String,
    pub evento: EventoAnfitriao,
}

/// Mensagens entregues ao ator `Sessao` pelo cliente conectado ao anfitrião.
#[derive(Debug)]
pub enum MensagemAnfitriao {
    Evento(RegistroDiario),
    ReplayFim { ate_ev_id: u64 },
    Stderr(String),
    Desconectou,
}

/// Resultado da tentativa de adoção de um anfitrião existente na volta do `motor`.
pub enum ResultadoAdocao {
    Adotado {
        cliente: ClienteAnfitriao,
        rx: mpsc::UnboundedReceiver<MensagemAnfitriao>,
        snapshot: Box<SnapshotAnfitriao>,
        descritor: Box<DescritorAnfitriao>,
    },
    Ausente,
    Morto,
    /// PID vivo mas incompatível, não autorizado ou inacessível: falha fechada,
    /// sem destruir o processo nem subir concorrente (ADR-001).
    IncompativelVivo(String),
}

// =========================================================================
// Utilitários de ambiente e arquivos do anfitrião
// =========================================================================

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Confere se `pid` pertence ao processo `motor anfitriao` desta sessão.
pub fn e_anfitriao_da_sessao(pid: i32, sessao: &str) -> bool {
    if pid <= 1 || sessao.is_empty() {
        return false;
    }
    let marca = format!("{VAR_MARCA_ANFITRIAO}={sessao}");
    std::fs::read(format!("/proc/{pid}/environ"))
        .map(|b| b.split(|x| *x == 0).any(|v| v == marca.as_bytes()))
        .unwrap_or(false)
}

/// Remove descritor, diário e soquete de uma sessão (melhor esforço).
pub fn remover_artefatos(pastas: &Pastas, sessao: &str) {
    let _ = std::fs::remove_file(pastas.descritor_anfitriao(sessao));
    let _ = std::fs::remove_file(pastas.diario_anfitriao(sessao));
    let _ = std::fs::remove_file(pastas.soquete_anfitriao(sessao));
}

/// Dispositivo e inode do que está no caminho, sem seguir link: diz se o caminho
/// ainda é o arquivo que este anfitrião criou.
#[cfg(unix)]
fn identidade_no_caminho(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identidade_no_caminho(_: &Path) -> Option<(u64, u64)> {
    None
}

/// Dispositivo e inode de um arquivo aberto.
#[cfg(unix)]
fn identidade_aberta(f: &File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    f.metadata().ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identidade_aberta(_: &File) -> Option<(u64, u64)> {
    None
}

/// O caminho do soquete gravado no descritor não existe mais (nem como link)?
fn soquete_sumiu(caminho: &str) -> bool {
    if caminho.is_empty() {
        return false;
    }
    let p = Path::new(caminho);
    match std::fs::symlink_metadata(p) {
        Ok(_) => false,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            true
        }
        Err(_) => !p.exists(),
    }
}

fn erro_soquete_inexistente(msg: &str) -> bool {
    msg.contains("os error 2") || msg.contains("No such file or directory")
}

/// O soquete que este anfitrião criou sumiu do caminho, ou outro tomou o lugar
/// dele? Sem identidade conhecida (sistema sem inode), nunca.
fn soquete_perdido(caminho: &Path, criado: Option<(u64, u64)>) -> bool {
    criado.is_some() && identidade_no_caminho(caminho) != criado
}

/// Limpeza no fim do próprio anfitrião: só apaga o que ainda é dele. Quando o
/// soquete sumiu (a religada do motor apagou a pasta de execução), outro
/// anfitrião da mesma sessão pode já ter posto soquete, diário e descritor nos
/// mesmos caminhos. Sem identidade conhecida, apaga como `remover_artefatos`.
fn remover_artefatos_proprios(
    pastas: &Pastas,
    sessao: &str,
    soquete: Option<(u64, u64)>,
    diario: Option<(u64, u64)>,
    pid_anfitriao: i32,
) {
    let caminho = pastas.soquete_anfitriao(sessao);
    if soquete.is_none() || identidade_no_caminho(&caminho) == soquete {
        let _ = std::fs::remove_file(&caminho);
    }
    let caminho = pastas.diario_anfitriao(sessao);
    if diario.is_none() || identidade_no_caminho(&caminho) == diario {
        let _ = std::fs::remove_file(&caminho);
    }
    // Descritor de outro anfitrião vivo fica; ilegível ou nosso sai, como antes
    // (um descritor ilegível largado faria a adoção falhar fechada para sempre).
    let de_outro = matches!(
        ler_descritor(pastas, sessao),
        Ok(Some(d)) if d.pid_anfitriao != pid_anfitriao
    );
    if !de_outro {
        let _ = std::fs::remove_file(pastas.descritor_anfitriao(sessao));
    }
}

/// Lê o descritor `0600` conferindo dono e permissões (`M-69`).
pub fn ler_descritor(pastas: &Pastas, sessao: &str) -> Result<Option<DescritorAnfitriao>, String> {
    let arq = pastas.descritor_anfitriao(sessao);
    if !arq.exists() {
        return Ok(None);
    }
    let txt = caminhos::ler_arquivo_do_dono(&arq)?;
    let d: DescritorAnfitriao =
        serde_json::from_str(&txt).map_err(|e| format!("descritor inválido: {e}"))?;
    Ok(Some(d))
}

fn construir_ambiente_do_bootstrap(boot: &BootstrapAnfitriao) -> AmbienteAgente {
    let mut vars: BTreeMap<OsString, OsString> = boot
        .vars_ambiente
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
    vars.insert(OsString::from("MOTOR_SESSAO"), OsString::from(&boot.sessao));
    let segredo = boot
        .segredo_ambiente
        .as_ref()
        .map(|(k, v)| (OsString::from(k), Segredo::novo(v.clone())));
    AmbienteAgente { vars, segredo }
}

/// Monta o `BootstrapAnfitriao` a partir de um `AmbienteAgente` já filtrado por `M-43`/`M-51`.
pub fn preparar_bootstrap(
    sessao: &str,
    dono: IdentidadeDono,
    exe: &Path,
    args: &[String],
    amb: &AmbienteAgente,
    privilegio_liberado: bool,
) -> BootstrapAnfitriao {
    let mut vars_ambiente = BTreeMap::new();
    for (k, v) in &amb.vars {
        if let (Some(ks), Some(vs)) = (k.to_str(), v.to_str()) {
            vars_ambiente.insert(ks.to_owned(), vs.to_owned());
        }
    }
    let segredo_ambiente = amb
        .segredo
        .as_ref()
        .and_then(|(k, s)| k.to_str().map(|ks| (ks.to_owned(), s.expor().to_owned())));
    BootstrapAnfitriao {
        sessao: sessao.to_owned(),
        dono,
        executavel: exe.display().to_string(),
        argumentos: args.to_vec(),
        privilegio_liberado,
        vars_ambiente,
        segredo_ambiente,
    }
}

// =========================================================================
// Lado servidor: `motor anfitriao` (processo destacado por sessão)
// =========================================================================

struct RpcPendenteHost {
    req_id: u64,
    metodo: String,
    sessao_id_pedido: Option<String>,
    geracao_ctrl: u64,
}

struct InteracaoHost {
    interacao_id: String,
    ev_id: u64,
    id_provedor_raw: String,
    linha_acp: String,
    respondida: bool,
}

struct TurnoAtivoHost {
    turno_id: String,
    id_fio: u64,
    resultado_ev_id: Option<u64>,
}

struct ControladorAtivo {
    geracao: u64,
    tx: mpsc::UnboundedSender<String>,
    terminou: oneshot::Receiver<()>,
}

struct EntradaDiario {
    reg: RegistroDiario,
    bytes: u64,
}

fn evento_de_controle(ev: &EventoAnfitriao) -> bool {
    matches!(
        ev,
        EventoAnfitriao::PromptFim { .. }
            | EventoAnfitriao::AgenteFechou { .. }
            | EventoAnfitriao::Permissao { .. }
            | EventoAnfitriao::InteracaoRespondida { .. }
            | EventoAnfitriao::ErroDiario { .. }
    )
}

struct EstadoHost {
    pastas: Pastas,
    sessao: String,
    host_ns: String,
    segredo: String,
    pid_anfitriao: i32,
    pid_agente: i32,
    agente_vivo: bool,
    /// O processo do agente já saiu, mas a saída dele ainda não foi lida até o
    /// fim (a contrapressão do diário cheio parou a leitura): libera o resto.
    agente_saiu: bool,
    agente_morto_desde: Option<Instant>,
    prazo_orfao: Duration,
    ocioso_sem_controlador_desde: Option<Instant>,
    teto_diario: u64,
    bytes_nao_confirmados: u64,
    bytes_arquivo_diario: u64,
    diario_estourou_ev: Option<u64>,
    diario_arq: File,
    diario_mem: VecDeque<EntradaDiario>,
    ultimo_ev_id: u64,
    ev_ack: u64,
    proximo_id_fio: u64,
    proxima_interacao: u64,
    geracao_ctrl: u64,
    controlador: Option<ControladorAtivo>,
    pendentes_rpc: HashMap<u64, RpcPendenteHost>,
    turno_ativo: Option<TurnoAtivoHost>,
    trabalho_ativo: Option<TrabalhoAtivoResumo>,
    interacoes: Vec<InteracaoHost>,
    anuncio: Option<Value>,
    sessao_acp: Option<String>,
    sessao_resultado: Option<Value>,
    modo_atual: Option<String>,
    opcoes_config: Value,
    stderr_retido: VecDeque<String>,
    encerrar: bool,
}

impl EstadoHost {
    fn snapshot(&self) -> SnapshotAnfitriao {
        SnapshotAnfitriao {
            host_ns: self.host_ns.clone(),
            pid_anfitriao: self.pid_anfitriao,
            pid_agente: self.pid_agente,
            agente_vivo: self.agente_vivo,
            anuncio: self.anuncio.clone(),
            sessao_acp: self.sessao_acp.clone(),
            sessao_resultado: self.sessao_resultado.clone(),
            modo_atual: self.modo_atual.clone(),
            opcoes_config: self.opcoes_config.clone(),
            turno_ativo: self.turno_ativo.as_ref().map(|t| TurnoResumo {
                turno_id: t.turno_id.clone(),
                concluido: t.resultado_ev_id.is_some(),
                resultado_ev_id: t.resultado_ev_id,
            }),
            trabalho_ativo: self.trabalho_ativo.clone(),
            ultimo_ev_id: self.ultimo_ev_id,
            ev_ack: self.ev_ack,
            interacoes_pendentes: self
                .interacoes
                .iter()
                .map(|i| InteracaoResumo {
                    interacao_id: i.interacao_id.clone(),
                    ev_id: i.ev_id,
                    linha_acp: i.linha_acp.clone(),
                    respondida: i.respondida,
                })
                .collect(),
        }
    }

    /// Sem controlador e sem como andar: ocioso (sem turno nem interação aberta),
    /// ou travado, com o diário no teto. Sem controlador ninguém o esvazia, e a
    /// contrapressão deixa o agente parado na escrita da própria saída: um
    /// turno em andamento assim não termina sozinho, e o prazo de órfão vale
    /// também para ele (o turno que cabe no diário segue até o fim).
    fn parado_sem_controlador(&self) -> bool {
        if self.controlador.is_some() {
            return false;
        }
        let turno_rodando = self
            .turno_ativo
            .as_ref()
            .is_some_and(|t| t.resultado_ev_id.is_none());
        let trabalho_em_curso = self.trabalho_ativo.is_some();
        let interacao_aberta = self.interacoes.iter().any(|i| !i.respondida);
        (!turno_rodando && !trabalho_em_curso && !interacao_aberta) || self.diario_cheio()
    }

    fn atualizar_relogio_orfao(&mut self) {
        if self.parado_sem_controlador() {
            if self.ocioso_sem_controlador_desde.is_none() {
                self.ocioso_sem_controlador_desde = Some(Instant::now());
            }
        } else {
            self.ocioso_sem_controlador_desde = None;
        }
    }

    fn enviar_ao_controlador(&mut self, msg: &Value) {
        let linha = msg.to_string();
        if let Some(ctrl) = &self.controlador
            && ctrl.tx.send(linha).is_err()
        {
            self.controlador = None;
            self.atualizar_relogio_orfao();
        }
    }

    fn registrar_evento(&mut self, evento: EventoAnfitriao) -> u64 {
        let controle = evento_de_controle(&evento);
        self.ultimo_ev_id = self.ultimo_ev_id.saturating_add(1);
        let reg = RegistroDiario {
            ev_id: self.ultimo_ev_id,
            host_ns: self.host_ns.clone(),
            evento,
        };
        let mut linha = match serde_json::to_string(&reg) {
            Ok(s) => s,
            Err(_) => return reg.ev_id,
        };
        linha.push('\n');
        let tam = linha.len() as u64;
        // O teto mede apenas bytes ainda não confirmados (`ev_id > ev_ack`).
        // Eventos críticos de controle (`PromptFim`, `AgenteFechou`, `Permissao`,
        // `InteracaoRespondida`) nunca são bloqueados pelo teto para que o turno
        // e as interações sempre fechem de forma limpa.
        // Quando uma única linha excede o teto (ou já estamos no teto apesar da
        // contrapressão), emite `ErroDiario` no máximo uma vez por episódio.
        let estouro_teto =
            !controle && (tam > self.teto_diario || self.bytes_nao_confirmados >= self.teto_diario);
        if estouro_teto {
            if self.diario_estourou_ev.is_some() {
                return reg.ev_id;
            }
            let erro = RegistroDiario {
                ev_id: reg.ev_id,
                host_ns: self.host_ns.clone(),
                evento: EventoAnfitriao::ErroDiario {
                    mensagem: format!(
                        "diário do anfitrião atingiu o teto de {} bytes não confirmados",
                        self.teto_diario
                    ),
                },
            };
            self.diario_estourou_ev = Some(erro.ev_id);
            self.diario_mem.push_back(EntradaDiario {
                reg: erro.clone(),
                bytes: 0,
            });
            self.enviar_ao_controlador(&json!({
                "tipo": "evento",
                "ev_id": erro.ev_id,
                "host_ns": erro.host_ns,
                "evento": erro.evento,
            }));
            return erro.ev_id;
        }
        if self.diario_arq.write_all(linha.as_bytes()).is_ok() {
            let _ = self.diario_arq.flush();
            self.bytes_arquivo_diario = self.bytes_arquivo_diario.saturating_add(tam);
        } else if !controle && self.diario_estourou_ev.is_none() {
            let erro = RegistroDiario {
                ev_id: reg.ev_id,
                host_ns: self.host_ns.clone(),
                evento: EventoAnfitriao::ErroDiario {
                    mensagem: "falha ao gravar o diário do anfitrião em disco".into(),
                },
            };
            self.diario_estourou_ev = Some(erro.ev_id);
            self.diario_mem.push_back(EntradaDiario {
                reg: erro.clone(),
                bytes: 0,
            });
            self.enviar_ao_controlador(&json!({
                "tipo": "evento",
                "ev_id": erro.ev_id,
                "host_ns": erro.host_ns,
                "evento": erro.evento,
            }));
            return erro.ev_id;
        }
        let bytes_contados = if controle { 0 } else { tam };
        self.bytes_nao_confirmados = self.bytes_nao_confirmados.saturating_add(bytes_contados);
        self.diario_mem.push_back(EntradaDiario {
            reg: reg.clone(),
            bytes: bytes_contados,
        });
        self.enviar_ao_controlador(&json!({
            "tipo": "evento",
            "ev_id": reg.ev_id,
            "host_ns": reg.host_ns,
            "evento": reg.evento,
        }));
        reg.ev_id
    }

    fn compactar_diario_em_disco(&mut self) {
        let caminho = self.pastas.diario_anfitriao(&self.sessao);
        if self.diario_mem.is_empty() {
            if self.bytes_arquivo_diario > 0
                && let Ok(arq) = OpenOptions::new().write(true).truncate(true).open(&caminho)
            {
                self.diario_arq = arq;
                self.bytes_arquivo_diario = 0;
            }
            return;
        }
        if self.bytes_arquivo_diario >= self.teto_diario
            && self.bytes_arquivo_diario >= self.bytes_nao_confirmados.saturating_mul(2)
        {
            let mut buf = Vec::with_capacity(self.bytes_nao_confirmados as usize);
            for ent in &self.diario_mem {
                if let Ok(linha) = serde_json::to_string(&ent.reg) {
                    buf.extend_from_slice(linha.as_bytes());
                    buf.push(b'\n');
                }
            }
            if caminhos::gravar_privado(&caminho, &buf).is_ok()
                && let Ok(arq) = OpenOptions::new().append(true).open(&caminho)
            {
                self.diario_arq = arq;
                self.bytes_arquivo_diario = buf.len() as u64;
            }
        }
    }

    fn aplicar_ack(&mut self, ate_ev_id: u64) {
        if ate_ev_id > self.ev_ack {
            self.ev_ack = ate_ev_id;
        }
        while self
            .diario_mem
            .front()
            .is_some_and(|e| e.reg.ev_id <= self.ev_ack)
        {
            if let Some(ent) = self.diario_mem.pop_front() {
                self.bytes_nao_confirmados = self.bytes_nao_confirmados.saturating_sub(ent.bytes);
            }
        }
        if self.diario_estourou_ev.is_some_and(|e| e <= self.ev_ack)
            && self.bytes_nao_confirmados < self.teto_diario
        {
            self.diario_estourou_ev = None;
        }
        if self
            .turno_ativo
            .as_ref()
            .and_then(|t| t.resultado_ev_id)
            .is_some_and(|e| e <= self.ev_ack)
        {
            self.turno_ativo = None;
            self.interacoes.retain(|i| !i.respondida);
        }
        self.compactar_diario_em_disco();
        if !self.agente_vivo && self.ev_ack >= self.ultimo_ev_id {
            self.encerrar = true;
        }
    }

    fn atualizar_cache_rpc(&mut self, metodo: &str, sessao_id_pedido: Option<&str>, r: &Value) {
        match metodo {
            "initialize" => {
                self.anuncio = Some(r.clone());
            }
            "session/new" => {
                if let Some(sid) = r["sessionId"].as_str() {
                    self.sessao_acp = Some(sid.to_owned());
                }
                self.sessao_resultado = Some(r.clone());
                if let Some(m) = r["modes"]["currentModeId"].as_str() {
                    self.modo_atual = Some(m.to_owned());
                }
                if let Some(o) = r.get("configOptions")
                    && !o.is_null()
                {
                    self.opcoes_config = o.clone();
                }
            }
            "session/resume" | "session/load" => {
                if let Some(sid) = sessao_id_pedido {
                    self.sessao_acp = Some(sid.to_owned());
                }
                self.sessao_resultado = Some(r.clone());
                if let Some(m) = r["modes"]["currentModeId"].as_str() {
                    self.modo_atual = Some(m.to_owned());
                }
                if let Some(o) = r.get("configOptions")
                    && !o.is_null()
                {
                    self.opcoes_config = o.clone();
                }
            }
            "session/set_mode" => {
                if let Some(m) = sessao_id_pedido {
                    self.modo_atual = Some(m.to_owned());
                }
            }
            "session/set_config_option" => {
                if let Some(o) = r.get("configOptions")
                    && !o.is_null()
                {
                    self.opcoes_config = o.clone();
                }
            }
            _ => {}
        }
    }

    fn diario_cheio(&self) -> bool {
        self.bytes_nao_confirmados >= self.teto_diario || self.diario_estourou_ev.is_some()
    }
}

enum CmdCtrl {
    Anexar {
        versao: u32,
        sessao: String,
        segredo: String,
        desde_ev: u64,
        tx_saida: mpsc::UnboundedSender<String>,
        terminou_escrita: oneshot::Receiver<()>,
        resp: oneshot::Sender<Result<u64, (String, String)>>,
    },
    Desconectou {
        geracao: u64,
    },
    Linha {
        geracao: u64,
        msg: Value,
    },
}

fn escrever_pronto(p: &ProntoAnfitriao) {
    if let Ok(txt) = serde_json::to_string(p) {
        let mut out = std::io::stdout();
        let _ = out.write_all(txt.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

/// Ponto de entrada do subcomando
/// `motor anfitriao --sessao <s> [--teto-diario <bytes>] [--prazo-orfao-s <s>]`.
pub fn rodar_anfitriao(
    pastas: Pastas,
    sessao: String,
    teto_diario: u64,
    prazo_orfao: Duration,
) -> Result<(), String> {
    if !crate::nucleo::id_valido(&sessao) {
        return Err("identificador de sessão inválido".into());
    }
    pastas
        .preparar()
        .map_err(|e| format!("falha ao preparar pastas do anfitrião: {e}"))?;

    // Lê 1 linha de bootstrap do stdin e zera o buffer imediatamente (M-43).
    let mut bruto = Vec::new();
    {
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        lock.read_until(b'\n', &mut bruto)
            .map_err(|e| format!("falha ao ler bootstrap: {e}"))?;
    }
    let parse_res: Result<BootstrapAnfitriao, _> = serde_json::from_slice(&bruto);
    segredos::apagar_bytes(bruto);
    let mut boot = match parse_res {
        Ok(b) => b,
        Err(e) => {
            escrever_pronto(&ProntoAnfitriao {
                ok: false,
                pid_anfitriao: 0,
                pid_agente: 0,
                soquete: String::new(),
                host_ns: String::new(),
                erro: Some(format!("bootstrap inválido: {e}")),
            });
            return Err(format!("bootstrap inválido: {e}"));
        }
    };
    if boot.sessao != sessao {
        let m = "sessão do bootstrap diverge do argumento".to_owned();
        escrever_pronto(&ProntoAnfitriao {
            ok: false,
            pid_anfitriao: 0,
            pid_agente: 0,
            soquete: String::new(),
            host_ns: String::new(),
            erro: Some(m.clone()),
        });
        return Err(m);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime do anfitrião: {e}"))?;

    rt.block_on(async move {
        let amb = construir_ambiente_do_bootstrap(&boot);
        // Zera as cópias do segredo e das variáveis (senha do servidor interno do agente) no
        // bootstrap assim que o AmbienteAgente foi montado: o anfitrião vive dias, o bootstrap
        // não precisa delas nem mais um instante.
        boot.apagar_segredos();
        let exe = PathBuf::from(&boot.executavel);
        let pasta = PathBuf::from(&boot.dono.pasta);
        let mut filho = match processo::subir(
            &exe,
            &boot.argumentos,
            &pasta,
            amb,
            boot.privilegio_liberado,
        ) {
            Ok(f) => f,
            Err(e) => {
                let m = format!("o agente não subiu: {e}");
                escrever_pronto(&ProntoAnfitriao {
                    ok: false,
                    pid_anfitriao: 0,
                    pid_agente: 0,
                    soquete: String::new(),
                    host_ns: String::new(),
                    erro: Some(m.clone()),
                });
                return Err(m);
            }
        };
        let pid_agente = filho.id().unwrap_or(0) as i32;
        if pid_agente > 0 {
            let _ = processo::aplicar_oom_hierarquia(pid_agente, &sessao);
        }
        let (Some(ag_stdin), Some(ag_stdout)) = (filho.stdin.take(), filho.stdout.take()) else {
            processo::matar_arvore(pid_agente);
            let m = "agente sem entrada ou saída padrão".to_owned();
            escrever_pronto(&ProntoAnfitriao {
                ok: false,
                pid_anfitriao: 0,
                pid_agente: 0,
                soquete: String::new(),
                host_ns: String::new(),
                erro: Some(m.clone()),
            });
            return Err(m);
        };
        let ag_stderr = filho.stderr.take();

        let ns_bytes: [u8; 16] = identidade::aleatorio().map_err(|e| {
            processo::matar_arvore(pid_agente);
            format!("aleatório host_ns: {e:?}")
        })?;
        let seg_bytes: [u8; 32] = identidade::aleatorio().map_err(|e| {
            processo::matar_arvore(pid_agente);
            format!("aleatório segredo: {e:?}")
        })?;
        let host_ns = hex_bytes(&ns_bytes);
        let segredo_b64 = URL_SAFE_NO_PAD.encode(seg_bytes);

        let soquete_path = pastas.soquete_anfitriao(&sessao);
        let ouvinte = match Local::ouvir(&soquete_path) {
            Ok(o) => o,
            Err(e) => {
                processo::matar_arvore(pid_agente);
                let m = format!("soquete do anfitrião: {e}");
                escrever_pronto(&ProntoAnfitriao {
                    ok: false,
                    pid_anfitriao: 0,
                    pid_agente: 0,
                    soquete: String::new(),
                    host_ns: String::new(),
                    erro: Some(m.clone()),
                });
                return Err(m);
            }
        };

        // Identidade do soquete recém-criado: se o caminho deixar de ser ele, ninguém
        // mais consegue se anexar a este anfitrião.
        let soquete_criado = identidade_no_caminho(&soquete_path);

        let diario_path = pastas.diario_anfitriao(&sessao);
        let _ = std::fs::remove_file(&diario_path);
        let diario_arq = match caminhos::abrir_privado(&diario_path) {
            Ok(f) => f,
            Err(e) => {
                processo::matar_arvore(pid_agente);
                let _ = std::fs::remove_file(&soquete_path);
                let m = format!("diário do anfitrião: {e}");
                escrever_pronto(&ProntoAnfitriao {
                    ok: false,
                    pid_anfitriao: 0,
                    pid_agente: 0,
                    soquete: String::new(),
                    host_ns: String::new(),
                    erro: Some(m.clone()),
                });
                return Err(m);
            }
        };

        let pid_anfitriao = std::process::id() as i32;
        let descritor = DescritorAnfitriao {
            versao: VERSAO_ANFITRIAO,
            sessao: sessao.clone(),
            host_ns: host_ns.clone(),
            segredo_b64: segredo_b64.clone(),
            soquete: soquete_path.display().to_string(),
            pid_anfitriao,
            pid_agente,
            dono: boot.dono.clone(),
            criado_em: hora_agora(),
        };
        let desc_bytes = serde_json::to_vec(&descritor).map_err(|e| {
            processo::matar_arvore(pid_agente);
            remover_artefatos(&pastas, &sessao);
            format!("serializar descritor: {e}")
        })?;
        if let Err(e) = caminhos::gravar_privado(&pastas.descritor_anfitriao(&sessao), &desc_bytes)
        {
            processo::matar_arvore(pid_agente);
            remover_artefatos(&pastas, &sessao);
            let m = format!("gravar descritor: {e}");
            escrever_pronto(&ProntoAnfitriao {
                ok: false,
                pid_anfitriao: 0,
                pid_agente: 0,
                soquete: String::new(),
                host_ns: String::new(),
                erro: Some(m.clone()),
            });
            return Err(m);
        }

        // Anuncia prontidão ao `motor` em uma única linha no `stdout`.
        escrever_pronto(&ProntoAnfitriao {
            ok: true,
            pid_anfitriao,
            pid_agente,
            soquete: soquete_path.display().to_string(),
            host_ns: host_ns.clone(),
            erro: None,
        });

        // Escritor assíncrono para o `stdin` do agente.
        let (tx_ag_in, mut rx_ag_in) = mpsc::unbounded_channel::<String>();
        let mut w_ag = ag_stdin;
        tokio::spawn(async move {
            while let Some(linha) = rx_ag_in.recv().await {
                if w_ag.write_all(linha.as_bytes()).await.is_err()
                    || w_ag.write_all(b"\n").await.is_err()
                {
                    break;
                }
                let _ = w_ag.flush().await;
            }
        });

        // Leitor de `stderr` do agente (sem nunca gravar segredo em disco).
        let (tx_stderr, mut rx_stderr) = mpsc::unbounded_channel::<String>();
        if let Some(err) = ag_stderr {
            tokio::spawn(async move {
                let mut linhas = BufReader::new(err).lines();
                while let Ok(Some(l)) = linhas.next_line().await {
                    if tx_stderr.send(l).is_err() {
                        break;
                    }
                }
            });
        }

        // Aceitador de conexões no soquete Unix `0600`.
        let (tx_ctrl, mut rx_ctrl) = mpsc::unbounded_channel::<CmdCtrl>();
        let tx_ctrl_acc = tx_ctrl.clone();
        tokio::spawn(async move {
            loop {
                let Ok(stream) = Local::aceitar(&ouvinte).await else {
                    break;
                };
                if Local::conferir_par(&stream).is_err() {
                    continue;
                }
                let tx_c = tx_ctrl_acc.clone();
                tokio::spawn(atender_conexao_ctrl(stream, tx_c));
            }
        });

        let prazo_orfao = prazo_orfao.clamp(
            crate::padroes::PRAZO_ORFAO_ANFITRIAO_MIN,
            crate::padroes::PRAZO_ORFAO_ANFITRIAO_MAX,
        );
        let mut est = EstadoHost {
            pastas: pastas.clone(),
            sessao: sessao.clone(),
            host_ns,
            segredo: segredo_b64,
            pid_anfitriao,
            pid_agente,
            agente_vivo: true,
            agente_saiu: false,
            agente_morto_desde: None,
            prazo_orfao,
            ocioso_sem_controlador_desde: Some(Instant::now()),
            teto_diario: teto_diario.clamp(
                crate::padroes::TETO_DIARIO_ANFITRIAO_MIN_BYTES,
                crate::padroes::TETO_DIARIO_ANFITRIAO_MAX_BYTES,
            ),
            bytes_nao_confirmados: 0,
            bytes_arquivo_diario: 0,
            diario_estourou_ev: None,
            diario_arq,
            diario_mem: VecDeque::new(),
            ultimo_ev_id: 0,
            ev_ack: 0,
            proximo_id_fio: 1,
            proxima_interacao: 0,
            geracao_ctrl: 0,
            controlador: None,
            pendentes_rpc: HashMap::new(),
            turno_ativo: None,
            trabalho_ativo: None,
            interacoes: Vec::new(),
            anuncio: None,
            sessao_acp: None,
            sessao_resultado: None,
            modo_atual: None,
            opcoes_config: Value::Null,
            stderr_retido: VecDeque::new(),
            encerrar: false,
        };

        // Leitor dedicado de `stdout` do agente em canal limitado (cancel-safe no select
        // e aplica contrapressão quando o diário está cheio).
        let (tx_ag_out, mut rx_ag_out) = mpsc::channel::<Option<String>>(32);
        tokio::spawn(async move {
            let mut r_ag = BufReader::new(ag_stdout);
            while let Some(linha) = acp::ler_linha_limitada(&mut r_ag).await {
                if tx_ag_out.send(linha).await.is_err() {
                    break;
                }
            }
        });

        let intervalo_tick =
            (est.prazo_orfao / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
        let mut tick = tokio::time::interval(intervalo_tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // O `stderr` fecha quando o agente sai. Canal fechado devolve `None` na
        // hora, sempre: sem desligar o ramo, o `select!` (em ordem) giraria nele
        // sem chegar ao `tick`, e nenhum prazo do anfitrião seria conferido.
        let mut stderr_aberto = true;
        // Desde quando o soquete sumiu (ou foi trocado) com ninguém anexado.
        let mut soquete_perdido_desde: Option<Instant> = None;

        loop {
            if est.encerrar {
                break;
            }
            // Contrapressão: com o diário no teto, a saída do agente não é lida
            // (ele fica parado na escrita). Quando ele já saiu, o resto que ficou na
            // saída (limitado pelo canal e pelo pipe) é lido até o EOF, para o fim
            // do agente virar evento em vez de ficar represado.
            let pode_ler_agente = est.agente_vivo && (!est.diario_cheio() || est.agente_saiu);
            tokio::select! {
                biased;
                cmd = rx_ctrl.recv() => {
                    let Some(c) = cmd else { break };
                    tratar_cmd_ctrl(&mut est, &tx_ag_in, c, &mut filho).await;
                }
                linha = rx_ag_out.recv(), if pode_ler_agente => {
                    match linha {
                        None => {
                            est.agente_vivo = false;
                            est.agente_morto_desde = Some(Instant::now());
                            // M-74, como no modo direto: o que o agente deixou na sessão
                            // dele (e ele mesmo, se só fechou a saída) sai junto.
                            processo::matar_arvore(est.pid_agente);
                            let codigo_saida = tokio::time::timeout(Duration::from_secs(2), filho.wait())
                                .await
                                .ok()
                                .and_then(Result::ok)
                                .and_then(|s| s.code());
                            // Falha qualquer RPC pendente do controlador atual.
                            let ger_atual = est.controlador.as_ref().map(|c| c.geracao);
                            let pendentes: Vec<_> = est.pendentes_rpc.drain().collect();
                            for (_, p) in pendentes {
                                if ger_atual == Some(p.geracao_ctrl) {
                                    est.enviar_ao_controlador(&json!({
                                        "tipo": "rpc_resp",
                                        "req_id": p.req_id,
                                        "ok": false,
                                        "erro": {"codigo": ErroRpc::CONEXAO_ENCERRADA, "mensagem": "o agente fechou a conexão"}
                                    }));
                                }
                            }
                            est.registrar_evento(EventoAnfitriao::AgenteFechou { codigo_saida });
                        }
                        Some(None) => {
                            est.registrar_evento(EventoAnfitriao::LinhaInvalida {
                                motivo: "linha grande demais".into(),
                            });
                        }
                        Some(Some(l)) => {
                            tratar_linha_agente_no_host(&mut est, &tx_ag_in, l);
                        }
                    }
                }
                err_l = rx_stderr.recv(), if stderr_aberto => {
                    match err_l {
                        None => stderr_aberto = false,
                        Some(l) if est.controlador.is_some() => {
                            est.enviar_ao_controlador(&json!({"tipo": "stderr", "linha": l}));
                        }
                        Some(l) => {
                            if est.stderr_retido.len() >= TETO_STDERR_DESCONECTADO {
                                est.stderr_retido.pop_front();
                            }
                            est.stderr_retido.push_back(l);
                        }
                    }
                }
                _ = tick.tick() => {
                    // Com a leitura parada (diário cheio), o EOF do agente não chega pelo
                    // canal: sem conferir o processo, um agente que morreu ficava zumbi e
                    // "vivo" para sempre.
                    if est.agente_vivo
                        && !est.agente_saiu
                        && est.diario_cheio()
                        && matches!(filho.try_wait(), Ok(Some(_)))
                    {
                        est.agente_saiu = true;
                        // Um filho dele com a saída herdada seguraria o EOF.
                        processo::matar_arvore(est.pid_agente);
                    }
                    est.atualizar_relogio_orfao();
                    // Sem o soquete (a religada do motor apagou a pasta de execução) e
                    // sem controlador, nenhum motor volta a se anexar: o turno ou a
                    // permissão aberta não têm mais quem os leia, e o anfitrião vivo
                    // só faria a sessão recusar subir de novo ("anfitrião vivo
                    // inacessível"). Na segunda conferência seguida, encerra (metade do
                    // intervalo, porque o tick seguinte pode chegar um pouco antes dele).
                    if est.controlador.is_none()
                        && soquete_perdido(&soquete_path, soquete_criado)
                    {
                        if soquete_perdido_desde
                            .get_or_insert_with(Instant::now)
                            .elapsed()
                            >= intervalo_tick / 2
                        {
                            break;
                        }
                    } else {
                        soquete_perdido_desde = None;
                    }
                    let prazo_morto = GRACA_AGENTE_MORTO.min(est.prazo_orfao);
                    if est.controlador.is_none()
                        && ((!est.agente_vivo
                            && est
                                .agente_morto_desde
                                .is_some_and(|t| t.elapsed() >= prazo_morto))
                            || est
                                .ocioso_sem_controlador_desde
                                .is_some_and(|t| t.elapsed() >= est.prazo_orfao))
                    {
                        break;
                    }
                }
            }
        }

        // Garante entrega de qualquer resposta final enfileirada no soquete do controlador.
        if let Some(ctrl) = est.controlador.take() {
            drop(ctrl.tx);
            let _ = tokio::time::timeout(Duration::from_millis(250), ctrl.terminou).await;
        }

        // Encerramento definitivo do anfitrião: garante que a árvore do agente
        // foi encerrada e limpa todos os artefatos locais.
        if est.agente_vivo {
            processo::matar_arvore(est.pid_agente);
            let _ = tokio::time::timeout(Duration::from_secs(2), filho.wait()).await;
        }
        remover_artefatos_proprios(
            &pastas,
            &sessao,
            soquete_criado,
            identidade_aberta(&est.diario_arq),
            pid_anfitriao,
        );
        Ok::<(), String>(())
    })
}

async fn atender_conexao_ctrl(
    stream: <Local as PonteLocal>::Fluxo,
    tx_ctrl: mpsc::UnboundedSender<CmdCtrl>,
) {
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let primeira =
        match tokio::time::timeout(Duration::from_secs(5), acp::ler_linha_limitada(&mut reader))
            .await
        {
            Ok(Some(Some(l))) => l,
            _ => return,
        };
    let Ok(v) = serde_json::from_str::<Value>(&primeira) else {
        return;
    };
    if v["tipo"].as_str() != Some("anexar") {
        return;
    }
    let versao = v["versao"].as_u64().unwrap_or(0) as u32;
    let sessao = v["sessao"].as_str().unwrap_or_default().to_owned();
    let segredo = v["segredo"].as_str().unwrap_or_default().to_owned();
    let desde_ev = v["desde_ev"].as_u64().unwrap_or(0);

    let (tx_saida, mut rx_saida) = mpsc::unbounded_channel::<String>();
    let (tx_terminou, rx_terminou) = oneshot::channel::<()>();
    let (rtx, rrx) = oneshot::channel();
    if tx_ctrl
        .send(CmdCtrl::Anexar {
            versao,
            sessao,
            segredo,
            desde_ev,
            tx_saida,
            terminou_escrita: rx_terminou,
            resp: rtx,
        })
        .is_err()
    {
        return;
    }
    let geracao = match rrx.await {
        Ok(Ok(g)) => g,
        Ok(Err((tipo, msg))) => {
            let linha = json!({"tipo": tipo, "mensagem": msg}).to_string();
            let _ = w.write_all(linha.as_bytes()).await;
            let _ = w.write_all(b"\n").await;
            let _ = w.flush().await;
            return;
        }
        Err(_) => return,
    };

    let tarefa_escrita = tokio::spawn(async move {
        while let Some(linha) = rx_saida.recv().await {
            if w.write_all(linha.as_bytes()).await.is_err()
                || w.write_all(b"\n").await.is_err()
                || w.flush().await.is_err()
            {
                break;
            }
        }
        let _ = tx_terminou.send(());
    });

    while let Some(Some(linha)) = acp::ler_linha_limitada(&mut reader).await {
        if let Ok(msg) = serde_json::from_str::<Value>(&linha)
            && tx_ctrl.send(CmdCtrl::Linha { geracao, msg }).is_err()
        {
            break;
        }
    }
    let _ = tx_ctrl.send(CmdCtrl::Desconectou { geracao });
    tarefa_escrita.abort();
}

async fn tratar_cmd_ctrl(
    est: &mut EstadoHost,
    tx_ag_in: &mpsc::UnboundedSender<String>,
    cmd: CmdCtrl,
    filho: &mut tokio::process::Child,
) {
    match cmd {
        CmdCtrl::Anexar {
            versao,
            sessao,
            segredo,
            desde_ev,
            tx_saida,
            terminou_escrita,
            resp,
        } => {
            if versao != VERSAO_ANFITRIAO {
                let _ = resp.send(Err((
                    "erro_anexar".into(),
                    format!("versão incompatível: {versao}"),
                )));
                return;
            }
            if sessao != est.sessao
                || !iguais_tempo_constante(segredo.as_bytes(), est.segredo.as_bytes())
            {
                let _ = resp.send(Err(("nao_autorizado".into(), "segredo inválido".into())));
                return;
            }
            if let Some(atual) = &est.controlador {
                if !atual.tx.is_closed() {
                    let _ = resp.send(Err((
                        "ocupado".into(),
                        "outro controlador já está anexado a este anfitrião".into(),
                    )));
                    return;
                }
                est.controlador = None;
            }
            // Se o controlador já persistiu até `desde_ev`, adianta o ack.
            if desde_ev > est.ev_ack {
                est.aplicar_ack(desde_ev);
            }
            est.geracao_ctrl = est.geracao_ctrl.saturating_add(1);
            let ger = est.geracao_ctrl;
            let snap = est.snapshot();
            let anexado = json!({"tipo": "anexado", "snapshot": snap});
            if tx_saida.send(anexado.to_string()).is_err() {
                let _ = resp.send(Err(("erro_anexar".into(), "canal fechado".into())));
                return;
            }
            // Reproduz em ordem causal todos os eventos do diário com `ev_id > desde_ev`.
            let mut ultimo_reproduzido = desde_ev;
            for ent in &est.diario_mem {
                let reg = &ent.reg;
                if reg.ev_id > desde_ev {
                    ultimo_reproduzido = reg.ev_id;
                    let msg = json!({
                        "tipo": "evento",
                        "ev_id": reg.ev_id,
                        "host_ns": reg.host_ns,
                        "evento": reg.evento,
                    });
                    let _ = tx_saida.send(msg.to_string());
                }
            }
            let _ = tx_saida
                .send(json!({"tipo": "replay_fim", "ate_ev_id": ultimo_reproduzido}).to_string());
            for l in est.stderr_retido.drain(..) {
                let _ = tx_saida.send(json!({"tipo": "stderr", "linha": l}).to_string());
            }
            est.controlador = Some(ControladorAtivo {
                geracao: ger,
                tx: tx_saida,
                terminou: terminou_escrita,
            });
            est.atualizar_relogio_orfao();
            let _ = resp.send(Ok(ger));
        }
        CmdCtrl::Desconectou { geracao } => {
            if est
                .controlador
                .as_ref()
                .is_some_and(|c| c.geracao == geracao)
            {
                est.controlador = None;
                est.atualizar_relogio_orfao();
            }
        }
        CmdCtrl::Linha { geracao, msg } => {
            if !est
                .controlador
                .as_ref()
                .is_some_and(|c| c.geracao == geracao)
            {
                return;
            }
            match msg["tipo"].as_str() {
                Some("rpc") => {
                    let req_id = msg["req_id"].as_u64().unwrap_or(0);
                    let metodo = msg["metodo"].as_str().unwrap_or_default().to_owned();
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);
                    if !est.agente_vivo {
                        est.enviar_ao_controlador(&json!({
                            "tipo": "rpc_resp",
                            "req_id": req_id,
                            "ok": false,
                            "erro": {"codigo": ErroRpc::CONEXAO_ENCERRADA, "mensagem": "o agente não está mais vivo"}
                        }));
                        return;
                    }
                    let id_fio = est.proximo_id_fio;
                    est.proximo_id_fio = est.proximo_id_fio.saturating_add(1);
                    let sessao_id_pedido = match metodo.as_str() {
                        "session/resume" | "session/load" => {
                            params["sessionId"].as_str().map(str::to_owned)
                        }
                        "session/set_mode" => params["modeId"].as_str().map(str::to_owned),
                        _ => None,
                    };
                    est.pendentes_rpc.insert(
                        id_fio,
                        RpcPendenteHost {
                            req_id,
                            metodo: metodo.clone(),
                            sessao_id_pedido,
                            geracao_ctrl: geracao,
                        },
                    );
                    let linha = json!({
                        "jsonrpc": "2.0",
                        "id": id_fio,
                        "method": metodo,
                        "params": params,
                    })
                    .to_string();
                    if tx_ag_in.send(linha).is_err() {
                        est.pendentes_rpc.remove(&id_fio);
                        est.enviar_ao_controlador(&json!({
                            "tipo": "rpc_resp",
                            "req_id": req_id,
                            "ok": false,
                            "erro": {"codigo": ErroRpc::CONEXAO_ENCERRADA, "mensagem": "entrada do agente fechada"}
                        }));
                    }
                }
                Some("prompt") => {
                    let req_id = msg["req_id"].as_u64().unwrap_or(0);
                    let turno_id = msg["turno_id"].as_str().unwrap_or_default().to_owned();
                    let injetado = msg["injetado"].as_bool().unwrap_or(false);
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);
                    if !est.agente_vivo {
                        est.enviar_ao_controlador(&json!({
                            "tipo": "rpc_resp",
                            "req_id": req_id,
                            "ok": false,
                            "erro": {"codigo": ErroRpc::CONEXAO_ENCERRADA, "mensagem": "o agente não está mais vivo"}
                        }));
                        return;
                    }
                    if !injetado && let Some(ativo) = &est.turno_ativo {
                        if ativo.turno_id == turno_id {
                            est.enviar_ao_controlador(&json!({
                                "tipo": "rpc_resp",
                                "req_id": req_id,
                                "ok": true,
                                "resultado": {"ja_ativo": true, "id_fio": ativo.id_fio}
                            }));
                        } else {
                            est.enviar_ao_controlador(&json!({
                                "tipo": "rpc_resp",
                                "req_id": req_id,
                                "ok": false,
                                "erro": {"codigo": -32002, "mensagem": "já existe turno ativo ou não confirmado no anfitrião"}
                            }));
                        }
                        return;
                    }
                    let id_fio = est.proximo_id_fio;
                    est.proximo_id_fio = est.proximo_id_fio.saturating_add(1);
                    if injetado {
                        est.pendentes_rpc.insert(
                            id_fio,
                            RpcPendenteHost {
                                req_id,
                                metodo: "session/prompt".into(),
                                sessao_id_pedido: None,
                                geracao_ctrl: geracao,
                            },
                        );
                    } else {
                        est.turno_ativo = Some(TurnoAtivoHost {
                            turno_id,
                            id_fio,
                            resultado_ev_id: None,
                        });
                    }
                    let linha = json!({
                        "jsonrpc": "2.0",
                        "id": id_fio,
                        "method": "session/prompt",
                        "params": params,
                    })
                    .to_string();
                    if tx_ag_in.send(linha).is_err() {
                        if injetado {
                            est.pendentes_rpc.remove(&id_fio);
                        } else {
                            est.turno_ativo = None;
                        }
                        est.enviar_ao_controlador(&json!({
                            "tipo": "rpc_resp",
                            "req_id": req_id,
                            "ok": false,
                            "erro": {"codigo": ErroRpc::CONEXAO_ENCERRADA, "mensagem": "entrada do agente fechada"}
                        }));
                    } else if !injetado {
                        est.enviar_ao_controlador(&json!({
                            "tipo": "rpc_resp",
                            "req_id": req_id,
                            "ok": true,
                            "resultado": {"iniciado": true, "id_fio": id_fio}
                        }));
                    }
                }
                Some("cancelar") => {
                    let sessao_acp = msg["sessao_acp"].as_str().unwrap_or_default();
                    let linha = json!({
                        "jsonrpc": "2.0",
                        "method": "session/cancel",
                        "params": {"sessionId": sessao_acp},
                    })
                    .to_string();
                    let _ = tx_ag_in.send(linha);
                }
                Some("responder_permissao") => {
                    let req_id = msg["req_id"].as_u64().unwrap_or(0);
                    let interacao_id = msg["interacao_id"].as_str().unwrap_or_default().to_owned();
                    let resultado = msg.get("resultado").cloned().unwrap_or(Value::Null);
                    let metadados = msg.get("metadados").cloned().filter(|v| !v.is_null());
                    let idx = est
                        .interacoes
                        .iter()
                        .position(|i| i.interacao_id == interacao_id);
                    match idx {
                        None => {
                            est.enviar_ao_controlador(&json!({
                                "tipo": "rpc_resp",
                                "req_id": req_id,
                                "ok": true,
                                "resultado": {"situacao": "nao_encontrada"}
                            }));
                        }
                        Some(i) if est.interacoes[i].respondida => {
                            est.enviar_ao_controlador(&json!({
                                "tipo": "rpc_resp",
                                "req_id": req_id,
                                "ok": true,
                                "resultado": {"situacao": "ja_respondida"}
                            }));
                        }
                        Some(i) => {
                            let id_raw = est.interacoes[i].id_provedor_raw.clone();
                            est.interacoes[i].respondida = true;
                            // Registra no diário ANTES de soltar o agente (ordem causal, ADR-001).
                            let ev_id =
                                est.registrar_evento(EventoAnfitriao::InteracaoRespondida {
                                    interacao_id,
                                    resultado: resultado.clone(),
                                    metadados,
                                });
                            let id_val: Value =
                                serde_json::from_str(&id_raw).unwrap_or(Value::Null);
                            let linha = json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "result": resultado,
                            })
                            .to_string();
                            let _ = tx_ag_in.send(linha);
                            est.enviar_ao_controlador(&json!({
                                "tipo": "rpc_resp",
                                "req_id": req_id,
                                "ok": true,
                                "resultado": {"situacao": "enviada", "ev_id": ev_id}
                            }));
                        }
                    }
                }
                Some("ack") => {
                    let ate = msg["ate_ev_id"].as_u64().unwrap_or(0);
                    est.aplicar_ack(ate);
                }
                Some("trabalho_ativo") => {
                    let ativo = msg["ativo"].as_bool().unwrap_or(false);
                    let turno_id = msg["turno_id"].as_str().map(str::to_owned);
                    est.trabalho_ativo = if ativo {
                        Some(TrabalhoAtivoResumo { turno_id })
                    } else {
                        None
                    };
                    est.atualizar_relogio_orfao();
                }
                Some("encerrar") => {
                    let req_id = msg["req_id"].as_u64().unwrap_or(0);
                    if est.agente_vivo {
                        processo::matar_arvore(est.pid_agente);
                        let _ = tokio::time::timeout(Duration::from_secs(2), filho.wait()).await;
                        est.agente_vivo = false;
                    }
                    est.enviar_ao_controlador(&json!({
                        "tipo": "rpc_resp",
                        "req_id": req_id,
                        "ok": true,
                        "resultado": {"encerrado": true}
                    }));
                    est.encerrar = true;
                }
                _ => {}
            }
        }
    }
}

fn tratar_linha_agente_no_host(
    est: &mut EstadoHost,
    tx_ag_in: &mpsc::UnboundedSender<String>,
    linha: String,
) {
    match acp::traduzir_linha_agente(&linha) {
        LinhaAcpTraduzida::Resposta { id, resultado } => {
            if let Some(turno_id) = est
                .turno_ativo
                .as_ref()
                .filter(|t| t.id_fio == id)
                .map(|t| t.turno_id.clone())
            {
                let ev = match resultado {
                    Ok(v) => EventoAnfitriao::PromptFim {
                        turno_id,
                        ok: true,
                        resultado: Some(v),
                        erro_codigo: None,
                        erro_mensagem: None,
                    },
                    Err(e) => EventoAnfitriao::PromptFim {
                        turno_id,
                        ok: false,
                        resultado: None,
                        erro_codigo: Some(e.codigo),
                        erro_mensagem: Some(e.mensagem),
                    },
                };
                let ev_id = est.registrar_evento(ev);
                if let Some(t) = est.turno_ativo.as_mut() {
                    t.resultado_ev_id = Some(ev_id);
                }
                est.atualizar_relogio_orfao();
            } else if let Some(pend) = est.pendentes_rpc.remove(&id) {
                if let Ok(r) = &resultado {
                    est.atualizar_cache_rpc(&pend.metodo, pend.sessao_id_pedido.as_deref(), r);
                }
                if est
                    .controlador
                    .as_ref()
                    .is_some_and(|c| c.geracao == pend.geracao_ctrl)
                {
                    let msg = match resultado {
                        Ok(r) => json!({
                            "tipo": "rpc_resp",
                            "req_id": pend.req_id,
                            "ok": true,
                            "resultado": r,
                        }),
                        Err(e) => json!({
                            "tipo": "rpc_resp",
                            "req_id": pend.req_id,
                            "ok": false,
                            "erro": {"codigo": e.codigo, "mensagem": e.mensagem},
                        }),
                    };
                    est.enviar_ao_controlador(&msg);
                }
            }
        }
        LinhaAcpTraduzida::Atualizacao { atualizacao, .. } => {
            match &atualizacao {
                acp::Atualizacao::ModoAtual(m) => {
                    est.modo_atual = Some(m.clone());
                }
                acp::Atualizacao::OpcoesConfig(v) if !v.is_null() => {
                    est.opcoes_config = v.clone();
                }
                _ => {}
            }
            est.registrar_evento(EventoAnfitriao::Atualizacao { linha_acp: linha });
        }
        LinhaAcpTraduzida::Permissao { id, .. } => {
            est.proxima_interacao = est.proxima_interacao.saturating_add(1);
            let interacao_id = format!("{}:{}", est.host_ns, est.proxima_interacao);
            let ev_id = est.registrar_evento(EventoAnfitriao::Permissao {
                interacao_id: interacao_id.clone(),
                linha_acp: linha.clone(),
            });
            est.interacoes.push(InteracaoHost {
                interacao_id,
                ev_id,
                id_provedor_raw: id.0,
                linha_acp: linha,
                respondida: false,
            });
            est.atualizar_relogio_orfao();
        }
        LinhaAcpTraduzida::PermissaoMalFormada { id } => {
            let id_val: Value = serde_json::from_str(&id.0).unwrap_or(Value::Null);
            let _ = tx_ag_in.send(
                json!({"jsonrpc": "2.0", "id": id_val, "error": {"code": -32602, "message": "parâmetros inválidos"}})
                    .to_string(),
            );
            est.registrar_evento(EventoAnfitriao::LinhaInvalida {
                motivo: "pedido de permissão mal formado".into(),
            });
        }
        LinhaAcpTraduzida::PedidoOutro { id, metodo } => {
            let id_val: Value = serde_json::from_str(&id.0).unwrap_or(Value::Null);
            let _ = tx_ag_in.send(
                json!({"jsonrpc": "2.0", "id": id_val, "error": {"code": -32601, "message": "método não atendido por este cliente"}})
                    .to_string(),
            );
            est.registrar_evento(EventoAnfitriao::PedidoNaoAtendido { metodo });
        }
        LinhaAcpTraduzida::LinhaInvalida(motivo) => {
            est.registrar_evento(EventoAnfitriao::LinhaInvalida { motivo });
        }
        LinhaAcpTraduzida::NotificacaoOutro => {}
    }
}

// =========================================================================
// Lado cliente (usado pelo daemon `motor`)
// =========================================================================

type PendentesCliente = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, ErroRpc>>>>>;

/// Conexão exclusiva do `motor` com o anfitrião persistente de uma sessão.
#[derive(Clone)]
pub struct ClienteAnfitriao {
    escrita: mpsc::UnboundedSender<String>,
    pendentes: PendentesCliente,
    proximo: Arc<AtomicU64>,
}

impl ClienteAnfitriao {
    #[cfg(test)]
    pub(crate) fn de_teste() -> (Self, mpsc::UnboundedReceiver<String>, PendentesCliente) {
        let (tx, rx) = mpsc::unbounded_channel();
        let pendentes = Arc::new(Mutex::new(HashMap::new()));
        let cli = Self {
            escrita: tx,
            pendentes: pendentes.clone(),
            proximo: Arc::new(AtomicU64::new(1)),
        };
        (cli, rx, pendentes)
    }

    fn pedir_bruto(&self, mut msg: Value) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        let req_id = self.proximo.fetch_add(1, Ordering::Relaxed);
        msg["req_id"] = json!(req_id);
        let (tx, rx) = oneshot::channel();
        self.pendentes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(req_id, tx);
        if self.escrita.send(msg.to_string()).is_err()
            && let Some(tx) = self
                .pendentes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&req_id)
        {
            let _ = tx.send(Err(ErroRpc {
                codigo: ErroRpc::CONEXAO_ENCERRADA,
                mensagem: "conexão com o anfitrião encerrada".into(),
            }));
        }
        rx
    }

    async fn pedir_e_esperar(&self, msg: Value) -> Result<Value, ErroRpc> {
        self.pedir_bruto(msg).await.unwrap_or_else(|_| {
            Err(ErroRpc {
                codigo: ErroRpc::CONEXAO_ENCERRADA,
                mensagem: "conexão com o anfitrião encerrada".into(),
            })
        })
    }

    pub async fn inicializar(&self, nome: &str, versao: &str) -> Result<acp::Anuncio, ErroRpc> {
        let r = self
            .pedir_e_esperar(json!({
                "tipo": "rpc",
                "metodo": "initialize",
                "params": motor_acp::pedido_inicializacao(nome, versao),
            }))
            .await?;
        Ok(acp::anuncio_do_resultado(&r))
    }

    pub async fn nova_sessao(
        &self,
        cwd: &str,
        mcp: &[ServidorMcp],
        meta: &Value,
        instrucoes: Option<&str>,
    ) -> Result<acp::SessaoAgente, ErroRpc> {
        let params = acp::params_sessao(cwd, mcp, meta, instrucoes);
        let r = self
            .pedir_e_esperar(json!({
                "tipo": "rpc",
                "metodo": "session/new",
                "params": params,
            }))
            .await?;
        let id = r["sessionId"]
            .as_str()
            .ok_or_else(|| ErroRpc {
                codigo: -32603,
                mensagem: "session/new sem sessionId".into(),
            })?
            .to_owned();
        Ok(acp::sessao_do_resultado(id, &r))
    }

    pub async fn reabrir_sessao(
        &self,
        anuncio: &acp::Anuncio,
        id: &str,
        cwd: &str,
        mcp: &[ServidorMcp],
        meta: &Value,
    ) -> Result<acp::SessaoAgente, ErroRpc> {
        let mut params = acp::params_sessao(cwd, mcp, meta, None);
        params["sessionId"] = json!(id);
        let metodo = if anuncio.retoma_sessao {
            "session/resume"
        } else if anuncio.carrega_sessao {
            "session/load"
        } else {
            return Err(ErroRpc {
                codigo: -32601,
                mensagem: "o agente não retoma nem recarrega sessão".into(),
            });
        };
        let r = self
            .pedir_e_esperar(json!({
                "tipo": "rpc",
                "metodo": metodo,
                "params": params,
            }))
            .await?;
        Ok(acp::sessao_do_resultado(id.to_owned(), &r))
    }

    pub async fn definir_modo(&self, sessao_acp: &str, modo: &str) -> Result<(), ErroRpc> {
        self.pedir_e_esperar(json!({
            "tipo": "rpc",
            "metodo": "session/set_mode",
            "params": {"sessionId": sessao_acp, "modeId": modo},
        }))
        .await
        .map(|_| ())
    }

    pub async fn definir_opcao(
        &self,
        sessao_acp: &str,
        opcao: &str,
        valor: &str,
    ) -> Result<Value, ErroRpc> {
        let r = self
            .pedir_e_esperar(json!({
                "tipo": "rpc",
                "metodo": "session/set_config_option",
                "params": {"sessionId": sessao_acp, "configId": opcao, "value": valor},
            }))
            .await?;
        Ok(r.get("configOptions").cloned().unwrap_or(Value::Null))
    }

    pub fn enviar_prompt(
        &self,
        turno_id: &str,
        sessao_acp: &str,
        blocos: &[BlocoPedido],
        meta: &Value,
        injetado: bool,
    ) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        let params = acp::params_prompt(sessao_acp, blocos, meta);
        self.pedir_bruto(json!({
            "tipo": "prompt",
            "turno_id": turno_id,
            "injetado": injetado,
            "params": params,
        }))
    }

    /// Envia `_session/steering` via RPC comum do anfitrião, sem alterar `turno_ativo`
    /// e compatível com anfitriões já vivos adotados após reinício do motor.
    pub fn enviar_steering(
        &self,
        sessao_acp: &str,
        blocos: &[BlocoPedido],
        meta: &Value,
    ) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        let params = acp::params_steering(sessao_acp, blocos, meta);
        self.pedir_bruto(json!({
            "tipo": "rpc",
            "metodo": acp::METODO_STEERING,
            "params": params,
        }))
    }

    pub fn cancelar(&self, sessao_acp: &str) {
        let _ = self
            .escrita
            .send(json!({"tipo": "cancelar", "sessao_acp": sessao_acp}).to_string());
    }

    pub fn responder_permissao(
        &self,
        interacao_id: &str,
        resultado: Value,
        metadados: Option<Value>,
    ) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        let mut msg = json!({
            "tipo": "responder_permissao",
            "interacao_id": interacao_id,
            "resultado": resultado,
        });
        if let Some(m) = metadados {
            msg["metadados"] = m;
        }
        self.pedir_bruto(msg)
    }

    pub fn ack(&self, ate_ev_id: u64) {
        let _ = self
            .escrita
            .send(json!({"tipo": "ack", "ate_ev_id": ate_ev_id}).to_string());
    }

    /// EP12-06(b): informa ao anfitrião se há trabalho em andamento após `PromptFim`
    /// (turnos reais abertos, turnos espontâneos ou comandos promovidos em 2º plano).
    pub fn trabalho_ativo(&self, ativo: bool, turno_id: Option<&str>) {
        let mut msg = json!({"tipo": "trabalho_ativo", "ativo": ativo});
        if let Some(tid) = turno_id {
            msg["turno_id"] = json!(tid);
        }
        let _ = self.escrita.send(msg.to_string());
    }

    pub async fn encerrar(&self) -> Result<(), String> {
        match tokio::time::timeout(
            Duration::from_secs(3),
            self.pedir_e_esperar(json!({"tipo": "encerrar"})),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("tempo esgotado encerrando o anfitrião".into()),
        }
    }
}

enum ErroAnexar {
    Ocupado,
    NaoAutorizado(String),
    Transporte(String),
}

async fn conectar_uma_vez(
    desc: &DescritorAnfitriao,
    desde_ev: u64,
) -> Result<
    (
        ClienteAnfitriao,
        mpsc::UnboundedReceiver<MensagemAnfitriao>,
        SnapshotAnfitriao,
    ),
    ErroAnexar,
> {
    let stream = Local::conectar(Path::new(&desc.soquete))
        .await
        .map_err(|e| ErroAnexar::Transporte(e.to_string()))?;
    Local::conferir_par(&stream).map_err(ErroAnexar::NaoAutorizado)?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let ola = json!({
        "tipo": "anexar",
        "versao": VERSAO_ANFITRIAO,
        "sessao": desc.sessao,
        "segredo": desc.segredo_b64,
        "desde_ev": desde_ev,
    })
    .to_string();
    w.write_all(ola.as_bytes())
        .await
        .map_err(ErroAnfitriao::erro_io)?;
    w.write_all(b"\n").await.map_err(ErroAnfitriao::erro_io)?;
    w.flush().await.map_err(ErroAnfitriao::erro_io)?;

    let primeira =
        tokio::time::timeout(Duration::from_secs(5), acp::ler_linha_limitada(&mut reader))
            .await
            .map_err(|_| {
                ErroAnexar::Transporte("tempo esgotado no aperto de mão do anfitrião".into())
            })?
            .and_then(|x| x)
            .ok_or_else(|| ErroAnexar::Transporte("anfitrião fechou antes de responder".into()))?;
    let v: Value = serde_json::from_str(&primeira)
        .map_err(|e| ErroAnexar::Transporte(format!("resposta inválida do anfitrião: {e}")))?;

    match v["tipo"].as_str() {
        Some("anexado") => {
            let snap: SnapshotAnfitriao = serde_json::from_value(v["snapshot"].clone())
                .map_err(|e| ErroAnexar::Transporte(format!("snapshot inválido: {e}")))?;
            let (tx_escrita, mut rx_escrita) = mpsc::unbounded_channel::<String>();
            let (tx_msg, rx_msg) = mpsc::unbounded_channel::<MensagemAnfitriao>();
            let pendentes: PendentesCliente = Arc::new(Mutex::new(HashMap::new()));

            tokio::spawn(async move {
                while let Some(linha) = rx_escrita.recv().await {
                    if w.write_all(linha.as_bytes()).await.is_err()
                        || w.write_all(b"\n").await.is_err()
                        || w.flush().await.is_err()
                    {
                        break;
                    }
                }
            });

            let p2 = pendentes.clone();
            tokio::spawn(async move {
                while let Some(Some(linha)) = acp::ler_linha_limitada(&mut reader).await {
                    let Ok(m) = serde_json::from_str::<Value>(&linha) else {
                        continue;
                    };
                    match m["tipo"].as_str() {
                        Some("rpc_resp") => {
                            let req_id = m["req_id"].as_u64().unwrap_or(0);
                            if let Some(tx) =
                                p2.lock().unwrap_or_else(|e| e.into_inner()).remove(&req_id)
                            {
                                let r = if m["ok"].as_bool() == Some(true) {
                                    Ok(m.get("resultado").cloned().unwrap_or(Value::Null))
                                } else {
                                    Err(ErroRpc {
                                        codigo: m["erro"]["codigo"].as_i64().unwrap_or(-32603),
                                        mensagem: m["erro"]["mensagem"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_owned(),
                                    })
                                };
                                let _ = tx.send(r);
                            }
                        }
                        Some("evento") => {
                            if let Ok(ev) =
                                serde_json::from_value::<EventoAnfitriao>(m["evento"].clone())
                            {
                                let reg = RegistroDiario {
                                    ev_id: m["ev_id"].as_u64().unwrap_or(0),
                                    host_ns: m["host_ns"].as_str().unwrap_or_default().to_owned(),
                                    evento: ev,
                                };
                                let _ = tx_msg.send(MensagemAnfitriao::Evento(reg));
                            }
                        }
                        Some("replay_fim") => {
                            let ate_ev_id = m["ate_ev_id"].as_u64().unwrap_or(0);
                            let _ = tx_msg.send(MensagemAnfitriao::ReplayFim { ate_ev_id });
                        }
                        Some("stderr") => {
                            if let Some(l) = m["linha"].as_str() {
                                let _ = tx_msg.send(MensagemAnfitriao::Stderr(l.to_owned()));
                            }
                        }
                        _ => {}
                    }
                }
                for (_, tx) in p2.lock().unwrap_or_else(|e| e.into_inner()).drain() {
                    let _ = tx.send(Err(ErroRpc {
                        codigo: ErroRpc::CONEXAO_ENCERRADA,
                        mensagem: "conexão com o anfitrião fechou".into(),
                    }));
                }
                let _ = tx_msg.send(MensagemAnfitriao::Desconectou);
            });

            Ok((
                ClienteAnfitriao {
                    escrita: tx_escrita,
                    pendentes,
                    proximo: Arc::new(AtomicU64::new(1)),
                },
                rx_msg,
                snap,
            ))
        }
        Some("ocupado") => Err(ErroAnexar::Ocupado),
        Some("nao_autorizado") => Err(ErroAnexar::NaoAutorizado(
            v["mensagem"]
                .as_str()
                .unwrap_or("não autorizado")
                .to_owned(),
        )),
        _ => Err(ErroAnexar::Transporte(
            v["mensagem"]
                .as_str()
                .unwrap_or("falha ao anexar ao anfitrião")
                .to_owned(),
        )),
    }
}

struct ErroAnfitriao;
impl ErroAnfitriao {
    fn erro_io(e: std::io::Error) -> ErroAnexar {
        ErroAnexar::Transporte(e.to_string())
    }
}

/// Sobe um novo processo destacado `motor anfitriao` e anexa a ele.
pub async fn subir(
    exe_motor: &Path,
    pastas: &Pastas,
    boot: BootstrapAnfitriao,
    teto_diario: u64,
    prazo_orfao: Duration,
) -> Result<
    (
        ClienteAnfitriao,
        mpsc::UnboundedReceiver<MensagemAnfitriao>,
        SnapshotAnfitriao,
        DescritorAnfitriao,
    ),
    String,
> {
    pastas
        .preparar()
        .map_err(|e| format!("pastas do anfitrião: {e}"))?;
    let sessao = boot.sessao.clone();
    let mut vars: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    vars.insert(OsString::from(VAR_MARCA_ANFITRIAO), OsString::from(&sessao));
    let amb_host = AmbienteAgente {
        vars,
        segredo: None,
    };
    let args = vec![
        "anfitriao".into(),
        "--sessao".into(),
        sessao.clone(),
        "--teto-diario".into(),
        teto_diario.to_string(),
        "--prazo-orfao-s".into(),
        prazo_orfao.as_secs_f64().to_string(),
        "--config".into(),
        pastas.config.display().to_string(),
        "--dados".into(),
        pastas.dados.display().to_string(),
        "--execucao".into(),
        pastas.execucao.display().to_string(),
    ];
    let mut cmd = processo::preparar(
        exe_motor,
        &args,
        Path::new(&boot.dono.pasta),
        amb_host,
        boot.privilegio_liberado,
    )
    .map_err(|e| format!("preparar anfitrião: {e}"))?;
    // Evita SIGPIPE no anfitrião quando o daemon `motor` sai ou cai.
    cmd.stderr(Stdio::null());
    let mut filho = cmd.spawn().map_err(|e| format!("subir anfitrião: {e}"))?;
    let pid_host = filho.id().unwrap_or(0) as i32;

    let (Some(mut host_in), Some(host_out)) = (filho.stdin.take(), filho.stdout.take()) else {
        processo::matar_arvore(pid_host);
        return Err("anfitrião sem pipes de inicialização".into());
    };

    // Envia bootstrap uma única vez pelo pipe em memória e zera os bytes logo após.
    let mut payload = serde_json::to_vec(&boot).map_err(|e| {
        processo::matar_arvore(pid_host);
        format!("serializar bootstrap: {e}")
    })?;
    payload.push(b'\n');
    let envio_ok = host_in.write_all(&payload).await.and(host_in.flush().await);
    segredos::apagar_bytes(payload);
    drop(host_in);
    if let Err(e) = envio_ok {
        processo::matar_arvore(pid_host);
        return Err(format!("enviar bootstrap ao anfitrião: {e}"));
    }

    let mut r = BufReader::new(host_out);
    let linha = match tokio::time::timeout(Duration::from_secs(15), acp::ler_linha_limitada(&mut r))
        .await
    {
        Ok(Some(Some(l))) => l,
        _ => {
            processo::matar_arvore(pid_host);
            remover_artefatos(pastas, &sessao);
            return Err("o anfitrião não confirmou inicialização no prazo".into());
        }
    };
    drop(r);

    let pronto: ProntoAnfitriao = serde_json::from_str(&linha).map_err(|e| {
        processo::matar_arvore(pid_host);
        remover_artefatos(pastas, &sessao);
        format!("resposta de inicialização do anfitrião inválida: {e}")
    })?;
    if !pronto.ok {
        processo::matar_arvore(pid_host);
        remover_artefatos(pastas, &sessao);
        return Err(pronto
            .erro
            .unwrap_or_else(|| "o anfitrião falhou ao subir o agente".into()));
    }
    // Solta o handle `Child` sem esperar: o anfitrião é destacado (`kill_on_drop(false)`).
    drop(filho);

    let desc = ler_descritor(pastas, &sessao)?
        .ok_or_else(|| "descritor do anfitrião ausente após inicialização".to_owned())?;
    let (cliente, rx, snap) = match conectar_uma_vez(&desc, 0).await {
        Ok(ok) => ok,
        Err(e) => {
            encerrar_por_descritor(pastas, &desc);
            let m = match e {
                ErroAnexar::Ocupado => "anfitrião recém-criado ocupado".into(),
                ErroAnexar::NaoAutorizado(s) | ErroAnexar::Transporte(s) => s,
            };
            return Err(format!("falha ao anexar ao anfitrião recém-criado: {m}"));
        }
    };
    Ok((cliente, rx, snap, desc))
}

/// Tenta adotar um anfitrião vivo gravado para `dono`, aguardando a liberação de
/// um controlador anterior se estiver em transição de religada.
pub async fn adotar(
    pastas: &Pastas,
    dono: &IdentidadeDono,
    host_ns_esperado: Option<&str>,
    desde_ev: u64,
) -> ResultadoAdocao {
    let desc = match ler_descritor(pastas, &dono.sessao) {
        Ok(None) => return ResultadoAdocao::Ausente,
        Ok(Some(d)) => d,
        Err(motivo) => {
            // Descritor ilegível ou com permissões violadas: falha fechada.
            return ResultadoAdocao::IncompativelVivo(motivo);
        }
    };
    if let Some(ns) = host_ns_esperado
        && desc.host_ns != ns
    {
        if e_anfitriao_da_sessao(desc.pid_anfitriao, &dono.sessao) {
            return ResultadoAdocao::IncompativelVivo(
                "namespace (host_ns) do anfitrião diverge da sessão gravada".into(),
            );
        }
        remover_artefatos(pastas, &dono.sessao);
        return ResultadoAdocao::Morto;
    }
    if desc.versao != VERSAO_ANFITRIAO {
        if e_anfitriao_da_sessao(desc.pid_anfitriao, &dono.sessao) {
            return ResultadoAdocao::IncompativelVivo(format!(
                "versão do anfitrião ({}) incompatível com este motor ({VERSAO_ANFITRIAO})",
                desc.versao
            ));
        }
        remover_artefatos(pastas, &dono.sessao);
        return ResultadoAdocao::Morto;
    }
    if desc.dono != *dono {
        if e_anfitriao_da_sessao(desc.pid_anfitriao, &dono.sessao) {
            return ResultadoAdocao::IncompativelVivo(
                "identidade de posse do anfitrião diverge da sessão gravada".into(),
            );
        }
        remover_artefatos(pastas, &dono.sessao);
        return ResultadoAdocao::Morto;
    }

    // Até 5 s esperando um controlador anterior desconectar durante atualização.
    let limite = Instant::now() + Duration::from_secs(5);
    loop {
        match conectar_uma_vez(&desc, desde_ev).await {
            Ok((cliente, rx, snapshot)) => {
                return ResultadoAdocao::Adotado {
                    cliente,
                    rx,
                    snapshot: Box::new(snapshot),
                    descritor: Box::new(desc),
                };
            }
            Err(ErroAnexar::Ocupado) if Instant::now() < limite => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(ErroAnexar::Ocupado) => {
                return ResultadoAdocao::IncompativelVivo(
                    "outro controlador permaneceu anexado ao anfitrião".into(),
                );
            }
            Err(ErroAnexar::NaoAutorizado(m)) => {
                if e_anfitriao_da_sessao(desc.pid_anfitriao, &dono.sessao) {
                    return ResultadoAdocao::IncompativelVivo(m);
                }
                remover_artefatos(pastas, &dono.sessao);
                return ResultadoAdocao::Morto;
            }
            Err(ErroAnexar::Transporte(m)) => {
                if e_anfitriao_da_sessao(desc.pid_anfitriao, &dono.sessao) {
                    // Soquete sumido do caminho (a religada do motor apagou a pasta de
                    // execução): ninguém volta a se anexar a este anfitrião, e com
                    // turno ou permissão aberta ele ficava vivo por horas travando a sessão
                    // em "inacessível". O de agora sai sozinho em segundos; o de uma versão
                    // anterior não sabe. Encerra o órfão (marca da sessão conferida) e segue
                    // como morto, para o caminho M-58 subir um novo.
                    if soquete_sumiu(&desc.soquete) || erro_soquete_inexistente(&m) {
                        if processo::e_da_sessao(desc.pid_agente, &dono.sessao) {
                            processo::matar_arvore(desc.pid_agente);
                        }
                        processo::matar_arvore(desc.pid_anfitriao);
                        remover_artefatos(pastas, &dono.sessao);
                        return ResultadoAdocao::Morto;
                    }
                    // O anfitrião ainda pode estar fechando a conexão antiga; tenta mais um pouco.
                    if Instant::now() < limite {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    return ResultadoAdocao::IncompativelVivo(format!(
                        "anfitrião vivo (pid {}) inacessível: {m}",
                        desc.pid_anfitriao
                    ));
                }
                // Anfitrião morreu de fato: limpa eventual agente órfão verificado e artefatos.
                if processo::e_da_sessao(desc.pid_agente, &dono.sessao) {
                    processo::matar_arvore(desc.pid_agente);
                }
                remover_artefatos(pastas, &dono.sessao);
                return ResultadoAdocao::Morto;
            }
        }
    }
}

/// Indica se ainda existe um anfitrião vivo (ou descritor ilegível/incompatível
/// que exige falha fechada) associado a `sessao`, evitando sobrescrever o soquete
/// ou subir um segundo anfitrião concorrente (ADR-001).
pub fn tem_anfitriao_vivo(pastas: &Pastas, sessao: &str) -> bool {
    match ler_descritor(pastas, sessao) {
        Ok(None) => false,
        Ok(Some(desc)) => {
            if !e_anfitriao_da_sessao(desc.pid_anfitriao, sessao) {
                return false;
            }
            if soquete_sumiu(&desc.soquete) {
                // Soquete sumiu com processo órfão vivo: não impede novo anfitrião nem trava Retentar.
                if processo::e_da_sessao(desc.pid_agente, sessao) {
                    processo::matar_arvore(desc.pid_agente);
                }
                processo::matar_arvore(desc.pid_anfitriao);
                remover_artefatos(pastas, sessao);
                return false;
            }
            true
        }
        // Descritor ilegível: o processo (se houver) é achado pela marca no
        // ambiente, e um descritor corrompido não trava a sessão para sempre.
        Err(_) => algum_anfitriao_vivo(sessao),
    }
}

/// Há um processo `motor anfitriao` vivo desta sessão, sem depender do descritor?
fn algum_anfitriao_vivo(sessao: &str) -> bool {
    std::fs::read_dir("/proc").is_ok_and(|d| {
        d.flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<i32>().ok())
            .any(|pid| e_anfitriao_da_sessao(pid, sessao))
    })
}

/// Apaga as pastas efêmeras da sessão (M-47), salvo se um anfitrião vivo que
/// este motor não adotou (ADR-001) ainda as usa.
pub fn limpar_pastas_sem_anfitriao(pastas: &Pastas, sessao: &str) {
    if !tem_anfitriao_vivo(pastas, sessao) {
        processo::limpar_pastas_da_sessao(&pastas.pastas_da_sessao(sessao));
    }
}

/// Encerra um anfitrião conhecido (verificando marca de ambiente) e limpa
/// artefatos e as pastas efêmeras da sessão (M-47): o agente já morreu.
pub fn encerrar_por_descritor(pastas: &Pastas, desc: &DescritorAnfitriao) {
    if processo::e_da_sessao(desc.pid_agente, &desc.sessao) {
        processo::matar_arvore(desc.pid_agente);
    }
    if e_anfitriao_da_sessao(desc.pid_anfitriao, &desc.sessao) {
        processo::matar_arvore(desc.pid_anfitriao);
    }
    remover_artefatos(pastas, &desc.sessao);
    processo::limpar_pastas_da_sessao(&pastas.pastas_da_sessao(&desc.sessao));
}

/// Reconciliação conservadora de órfãos na subida (ADR-001):
/// só encerra um anfitrião compatível quando o armazenamento durável comprova
/// que a sessão não está mais aberta (`fechada` ou ausente). Descritor
/// incompatível ou ilegível é preservado.
pub async fn reconciliar_orfaos(pastas: &Pastas, sessoes_abertas: &HashSet<String>) {
    let Ok(dir) = std::fs::read_dir(pastas.anfitrioes()) else {
        return;
    };
    for ent in dir.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(txt) = caminhos::ler_arquivo_do_dono(&p) else {
            continue;
        };
        let Ok(desc) = serde_json::from_str::<DescritorAnfitriao>(&txt) else {
            continue;
        };
        if desc.versao != VERSAO_ANFITRIAO || sessoes_abertas.contains(&desc.sessao) {
            continue;
        }
        // Sessão comprovadamente encerrada ou inexistente: tenta desligamento autenticado.
        if let Ok((cli, _rx, _snap)) = conectar_uma_vez(&desc, 0).await {
            let _ = cli.encerrar().await;
        }
        encerrar_por_descritor(pastas, &desc);
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    /// Revisão (baixo do P0): a cópia da senha do servidor interno que viaja no bootstrap
    /// é zerada no lugar e some do bootstrap, sem perder o ambiente que o agente recebe.
    #[test]
    fn bootstrap_apaga_a_copia_da_senha_do_servidor_interno() {
        const SENHA: &str = "senha-aleatoria-da-sessao-0123456789";
        let mut vars = BTreeMap::new();
        vars.insert(
            OsString::from("OPENCODE_SERVER_PASSWORD"),
            OsString::from(SENHA),
        );
        vars.insert(OsString::from("PATH"), OsString::from("/usr/bin"));
        let amb = AmbienteAgente {
            vars,
            segredo: Some((
                OsString::from("CHAVE_DO_PROVEDOR"),
                Segredo::novo("sk-teste-bootstrap".to_owned()),
            )),
        };
        let dono = IdentidadeDono {
            sessao: "s-1".into(),
            agente: "opencode".into(),
            pasta: "/tmp/proj".into(),
            perfil: "p1".into(),
        };
        let mut boot = preparar_bootstrap("s-1", dono, Path::new("/bin/true"), &[], &amb, false);
        assert_eq!(
            boot.vars_ambiente
                .get("OPENCODE_SERVER_PASSWORD")
                .map(String::as_str),
            Some(SENHA)
        );
        assert!(boot.segredo_ambiente.is_some());

        // O ambiente do agente sai inteiro do bootstrap antes de ele ser apagado.
        let do_agente = construir_ambiente_do_bootstrap(&boot);
        assert_eq!(
            do_agente
                .vars
                .get(&OsString::from("OPENCODE_SERVER_PASSWORD")),
            Some(&OsString::from(SENHA))
        );
        assert_eq!(
            do_agente.segredo.as_ref().map(|(_, s)| s.expor()),
            Some("sk-teste-bootstrap")
        );

        // Zerar no lugar: o valor fica vazio no MESMO buffer (a capacidade continua lá), em vez
        // de só soltar a memória com a senha dentro.
        let mut copia = boot.vars_ambiente.clone();
        zerar_valores_de_ambiente(&mut copia);
        assert_eq!(copia.len(), 2, "as chaves ficam");
        for (k, v) in &copia {
            assert!(v.is_empty(), "{k} deveria estar zerada");
        }
        assert!(
            copia["OPENCODE_SERVER_PASSWORD"].capacity() >= SENHA.len(),
            "o buffer da senha é zerado no lugar, não trocado"
        );

        boot.apagar_segredos();
        assert!(boot.vars_ambiente.is_empty());
        assert!(boot.segredo_ambiente.is_none());
        // Idempotente (o `Drop` chama de novo) e o bootstrap apagado não serializa segredo.
        boot.apagar_segredos();
        let cru = serde_json::to_string(&boot).expect("serializa");
        assert!(!cru.contains(SENHA) && !cru.contains("sk-teste-bootstrap"));
        drop(boot);
    }

    #[test]
    fn descritor_nao_leva_segredo_de_api() {
        let dono = IdentidadeDono {
            sessao: "s-1".into(),
            agente: "claude".into(),
            pasta: "/tmp/proj".into(),
            perfil: "p1".into(),
        };
        let desc = DescritorAnfitriao {
            versao: VERSAO_ANFITRIAO,
            sessao: "s-1".into(),
            host_ns: "0123456789abcdef0123456789abcdef".into(),
            segredo_b64: "segredo-local-soquete".into(),
            soquete: "/tmp/h/0123456789abcdef.sock".into(),
            pid_anfitriao: 100,
            pid_agente: 101,
            dono: dono.clone(),
            criado_em: "2026-11-30T08:00:00.000Z".into(),
        };
        let s = serde_json::to_string(&desc).expect("serializa");
        let volta: DescritorAnfitriao = serde_json::from_str(&s).expect("deserializa");
        assert_eq!(volta.dono, dono);
        assert_eq!(volta.versao, VERSAO_ANFITRIAO);
        assert!(!s.contains("ANTHROPIC_API_KEY"));
        // Campos mutáveis (como modo) não fazem parte da identidade de posse.
        let v: Value = serde_json::from_str(&s).expect("json");
        assert_eq!(
            v["dono"].as_object().expect("objeto dono").len(),
            4,
            "IdentidadeDono deve conter apenas sessao/agente/pasta/perfil"
        );
    }

    #[test]
    fn caminho_soquete_curto_cabe_em_sun_path() {
        let p = Pastas {
            config: PathBuf::from("/tmp/um/caminho/relativamente/longo/config"),
            dados: PathBuf::from("/tmp/um/caminho/relativamente/longo/dados"),
            execucao: PathBuf::from("/tmp/um/caminho/relativamente/longo/run"),
        };
        let sock = p.soquete_anfitriao("0196f8e2-9c31-7b4d-8e52-abcdef012345");
        assert!(sock.to_string_lossy().len() < 100);
        assert!(sock.to_string_lossy().ends_with(".sock"));
    }

    #[tokio::test]
    async fn bf12_prompt_injetado_aguarda_resposta_e_propaga_erro_do_agente() {
        let raiz = std::env::temp_dir().join(format!("motor-host-bf12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        std::fs::create_dir_all(&raiz).unwrap();
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        let diario_path = raiz.join("diario.jsonl");
        let diario_arq = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&diario_path)
            .unwrap();
        let (tx_ctrl, mut rx_ctrl) = mpsc::unbounded_channel::<String>();
        let (tx_ag_in, mut rx_ag_in) = mpsc::unbounded_channel::<String>();
        let (_term_tx, term_rx) = oneshot::channel();
        let mut est = EstadoHost {
            pastas: p,
            sessao: "s-bf12".into(),
            host_ns: "0123456789abcdef0123456789abcdef".into(),
            segredo: "seg".into(),
            pid_anfitriao: 100,
            pid_agente: 101,
            agente_vivo: true,
            agente_saiu: false,
            agente_morto_desde: None,
            prazo_orfao: Duration::from_secs(60),
            ocioso_sem_controlador_desde: None,
            teto_diario: 1 << 20,
            bytes_nao_confirmados: 0,
            bytes_arquivo_diario: 0,
            diario_estourou_ev: None,
            diario_arq,
            diario_mem: VecDeque::new(),
            ultimo_ev_id: 0,
            ev_ack: 0,
            proximo_id_fio: 10,
            proxima_interacao: 0,
            geracao_ctrl: 1,
            controlador: Some(ControladorAtivo {
                geracao: 1,
                tx: tx_ctrl,
                terminou: term_rx,
            }),
            pendentes_rpc: HashMap::new(),
            turno_ativo: Some(TurnoAtivoHost {
                turno_id: "t-1".into(),
                id_fio: 1,
                resultado_ev_id: None,
            }),
            trabalho_ativo: None,
            interacoes: Vec::new(),
            anuncio: None,
            sessao_acp: Some("acp-1".into()),
            sessao_resultado: None,
            modo_atual: None,
            opcoes_config: Value::Null,
            stderr_retido: VecDeque::new(),
            encerrar: false,
        };
        let mut filho = tokio::process::Command::new("cmd")
            .arg("/c")
            .arg("exit 0")
            .spawn()
            .unwrap_or_else(|_| {
                tokio::process::Command::new("true")
                    .spawn()
                    .expect("spawn dummy")
            });

        // Envia prompt injetado: não deve responder `rpc_resp` antes do agente responder.
        tratar_cmd_ctrl(
            &mut est,
            &tx_ag_in,
            CmdCtrl::Linha {
                geracao: 1,
                msg: json!({
                    "tipo": "prompt",
                    "req_id": 77,
                    "turno_id": "t-1",
                    "injetado": true,
                    "params": {"sessionId": "acp-1", "prompt": []}
                }),
            },
            &mut filho,
        )
        .await;
        let linha_ag = rx_ag_in.try_recv().expect("enviou ao agente");
        let v_ag: Value = serde_json::from_str(&linha_ag).unwrap();
        let id_fio = v_ag["id"].as_u64().unwrap();
        assert!(
            rx_ctrl.try_recv().is_err(),
            "não pode responder sucesso ao controlador antes da resposta do agente"
        );

        // Agente recusa o prompt injetado -> anfitrião propaga `ok: false` para req_id=77.
        tratar_linha_agente_no_host(
            &mut est,
            &tx_ag_in,
            json!({
                "jsonrpc": "2.0",
                "id": id_fio,
                "error": {"code": -32002, "message": "ocupado"}
            })
            .to_string(),
        );
        let resp_txt = rx_ctrl.try_recv().expect("recebeu rpc_resp");
        let resp: Value = serde_json::from_str(&resp_txt).unwrap();
        assert_eq!(resp["req_id"], 77);
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["erro"]["codigo"], -32002);

        let _ = filho.wait().await;
        let _ = std::fs::remove_dir_all(&raiz);
    }

    #[tokio::test]
    async fn steering_rpc_responde_imediato_sem_alterar_turno_ativo() {
        let raiz = std::env::temp_dir().join(format!("motor-host-steering-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        std::fs::create_dir_all(&raiz).unwrap();
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        let diario_arq = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(raiz.join("diario.jsonl"))
            .unwrap();
        let (tx_ctrl, mut rx_ctrl) = mpsc::unbounded_channel::<String>();
        let (tx_ag_in, mut rx_ag_in) = mpsc::unbounded_channel::<String>();
        let (_term_tx, term_rx) = oneshot::channel();
        let mut est = EstadoHost {
            pastas: p,
            sessao: "s-steer".into(),
            host_ns: "0123456789abcdef0123456789abcdef".into(),
            segredo: "seg".into(),
            pid_anfitriao: 100,
            pid_agente: 101,
            agente_vivo: true,
            agente_saiu: false,
            agente_morto_desde: None,
            prazo_orfao: Duration::from_secs(60),
            ocioso_sem_controlador_desde: None,
            teto_diario: 1 << 20,
            bytes_nao_confirmados: 0,
            bytes_arquivo_diario: 0,
            diario_estourou_ev: None,
            diario_arq,
            diario_mem: VecDeque::new(),
            ultimo_ev_id: 0,
            ev_ack: 0,
            proximo_id_fio: 20,
            proxima_interacao: 0,
            geracao_ctrl: 1,
            controlador: Some(ControladorAtivo {
                geracao: 1,
                tx: tx_ctrl,
                terminou: term_rx,
            }),
            pendentes_rpc: HashMap::new(),
            turno_ativo: Some(TurnoAtivoHost {
                turno_id: "t-1".into(),
                id_fio: 1,
                resultado_ev_id: None,
            }),
            trabalho_ativo: None,
            interacoes: Vec::new(),
            anuncio: Some(
                json!({"protocolVersion": 1, "_meta": {"steering": {"supported": true}}}),
            ),
            sessao_acp: Some("acp-1".into()),
            sessao_resultado: None,
            modo_atual: None,
            opcoes_config: Value::Null,
            stderr_retido: VecDeque::new(),
            encerrar: false,
        };
        let mut filho = tokio::process::Command::new("true")
            .spawn()
            .expect("spawn dummy");

        tratar_cmd_ctrl(
            &mut est,
            &tx_ag_in,
            CmdCtrl::Linha {
                geracao: 1,
                msg: json!({
                    "tipo": "rpc",
                    "req_id": 88,
                    "metodo": acp::METODO_STEERING,
                    "params": acp::params_steering(
                        "acp-1",
                        &[BlocoPedido::Texto("foca no github".into())],
                        &json!({"origem": "pessoa", "prioridade": "entrar_ja"}),
                    )
                }),
            },
            &mut filho,
        )
        .await;

        let linha_ag = rx_ag_in.try_recv().expect("enviou steering ao agente");
        let v_ag: Value = serde_json::from_str(&linha_ag).unwrap();
        assert_eq!(v_ag["method"], acp::METODO_STEERING);
        assert_eq!(
            v_ag["params"]["_meta"]["steering"]["idleBehavior"],
            "promptRequired"
        );
        let id_fio = v_ag["id"].as_u64().unwrap();
        assert_eq!(est.turno_ativo.as_ref().unwrap().id_fio, 1);

        tratar_linha_agente_no_host(
            &mut est,
            &tx_ag_in,
            json!({"jsonrpc": "2.0", "id": id_fio, "result": {"outcome": "injected"}}).to_string(),
        );
        let resp_txt = rx_ctrl.try_recv().expect("recebeu rpc_resp");
        let resp: Value = serde_json::from_str(&resp_txt).unwrap();
        assert_eq!(resp["req_id"], 88);
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["resultado"]["outcome"], "injected");
        assert_eq!(est.turno_ativo.as_ref().unwrap().turno_id, "t-1");
        assert!(est.turno_ativo.as_ref().unwrap().resultado_ev_id.is_none());

        let _ = filho.wait().await;
        let _ = std::fs::remove_dir_all(&raiz);
    }
}
