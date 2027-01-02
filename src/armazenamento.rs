//! Armazenamento local (M-17, M-22, M-30..M-34, M-66, M-72).
//!
//! Um arquivo redb, `0600`, numa pasta `0700`, com **um escritor só**: o
//! processo do motor segura uma trava exclusiva (`flock`) em
//! `armazenamento.trava` enquanto vive; um segundo motor no mesmo usuário
//! não sobe. Toda mudança é uma transação: ou grava tudo, ou nada, e uma
//! falha no meio (inclusive disco cheio) não corrompe o arquivo (M-72).
//!
//! Tabelas: `meta`, `eventos` (seq → envelope já mascarado), `ev_sessao`
//! (índice sessão+seq), `comandos` (chave de idempotência → registro),
//! `sessoes`, `pedidos` (pedidos de permissão), `saidas` (saída completa de
//! comando, M-36).
//!
//! Eventos: cada um recebe `seq` crescente por nó, sem buraco (M-30), é
//! mascarado (M-38) e gravado antes de ser mandado (M-31). Fica até o
//! servidor confirmar; o descarte normal (M-34) só tira evento já
//! confirmado. Os degraus do M-72 estão em `retencao` e em `Transacao::evento`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};

use crate::caminhos::{self, Pastas};
use crate::contrato;
use crate::mascara::{self, Mascara};
use crate::politica::Config;
use crate::sistema::diversos::{self as sistema, Diversos};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const EVENTOS: TableDefinition<u64, &[u8]> = TableDefinition::new("eventos");
const EV_SESSAO: TableDefinition<(&str, u64), ()> = TableDefinition::new("ev_sessao");
const COMANDOS: TableDefinition<&str, &[u8]> = TableDefinition::new("comandos");
const SESSOES: TableDefinition<&str, &[u8]> = TableDefinition::new("sessoes");
const PEDIDOS: TableDefinition<&str, &[u8]> = TableDefinition::new("pedidos");
const PERGUNTAS: TableDefinition<&str, &[u8]> = TableDefinition::new("perguntas");
const SAIDAS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("saidas");
const SAIDAS_ORDEM: TableDefinition<u64, (&str, &str)> = TableDefinition::new("saidas_ordem");

/// Erro de armazenamento. `cheio` quando o disco não tem espaço (M-72).
#[derive(Debug, Clone)]
pub struct ErroArm {
    pub cheio: bool,
    pub msg: String,
}

impl std::fmt::Display for ErroArm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for ErroArm {}

fn erro<E: std::fmt::Display>(e: E) -> ErroArm {
    let msg = e.to_string();
    // ENOSPC (28), EDQUOT (122, cota do usuário) e EFBIG (27, teto de
    // tamanho de arquivo): em todos, o armazenamento não tem como crescer.
    let cheio = [
        "os error 28)",
        "os error 122)",
        "os error 27)",
        "No space left",
        "StorageFull",
    ]
    .iter()
    .any(|m| msg.contains(m));
    ErroArm { cheio, msg }
}

impl ErroArm {
    pub fn para_contrato(&self) -> contrato::Erro {
        if self.cheio {
            contrato::Erro::novo(
                contrato::ARMAZENAMENTO_CHEIO,
                "O disco do armazenamento local está cheio.",
            )
        } else {
            contrato::Erro::novo(
                contrato::ARMAZENAMENTO_FALHOU,
                format!("Falha ao gravar o armazenamento local: {}", self.msg),
            )
        }
    }
}

pub type Res<T> = Result<T, ErroArm>;

/// Hora RFC 3339 em UTC com milissegundos.
pub fn hora_agora() -> String {
    hora_de(time::OffsetDateTime::now_utc())
}

pub fn hora_de(t: time::OffsetDateTime) -> String {
    let f = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    );
    t.to_offset(time::UtcOffset::UTC)
        .format(&f)
        .unwrap_or_default()
}

pub fn agora_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Gravação em lote (entrega 8). Cada `escrever` é uma transação do redb.
/// As que só têm eventos de volume (pedaço de texto, uso, plano,
/// ferramenta, sinal de vida) e o registro da sessão confirmam com
/// `Durability::None`, sem `fsync`. O lote fecha com uma transação
/// `Durability::Immediate`, que torna durável tudo o que veio antes dela
/// (documentação do redb, `Durability`). Isso acontece quando:
/// - passa `PRAZO_LOTE` desde a primeira gravação do lote;
/// - o lote chega a `TETO_LOTE_GRAVACOES` gravações ou `TETO_LOTE_BYTES`;
/// - a gravação tem evento de estado, comando (chave de idempotência e
///   resultado) ou pedido de permissão: ela mesma fecha o lote, na hora;
/// - alguém espera a durabilidade (`esperar_duravel`, antes de responder
///   a um comando) ou o motor sai.
///
/// M-31: o envio só lê até `seq_duravel`, o último `seq` de um lote já
/// fechado. M-30, M-32: o `seq` é dado dentro da transação, junto com o
/// `proximo_seq` em `meta`. Se o motor cair com o lote aberto, os dois
/// voltam juntos ao último lote fechado, e nenhum número que não ficou
/// durável chegou a sair.
///
/// Lote em memória (perf/motor-redb-lote-20261223). Antes, cada pedaço de
/// streaming era uma transação própria (registro inteiro da sessão em
/// `sessoes`, `eventos`, `ev_sessao`, `meta`), e o lote fechava com `fsync`
/// 5 ms depois: na prática um `fsync` e duas ou três transações por pedaço,
/// cada uma regravando as páginas das árvores que tocou (~48 GB/dia).
/// Agora `gravar_volume` só guarda o evento de volume (e o registro mais
/// novo da sessão) em memória, sem `seq`; a primeira transação seguinte,
/// seja qual for, grava tudo isso antes do que ela traz, em ordem, e fecha
/// o lote (`Immediate`). Sem outra transação, quem grava é `fechar_lote`, ao
/// vencer `PRAZO_LOTE` ou passar dos tetos. Invariante: **toda transação
/// esvazia o lote em memória**, e a que o esvazia é durável; por isso
/// `geracao_atual` conta o lote em memória como a próxima geração. Numa
/// queda do processo só se perde o que estava em memória (pedaços de texto,
/// uso, plano, ferramenta, sinal de vida); evento de estado, comando,
/// pedido e pergunta continuam fechando na hora, com `fsync`.
pub const PRAZO_LOTE: std::time::Duration = std::time::Duration::from_millis(250);
/// Prazo para gravar apenas o avanço de `confirmado_ate` quando o nó fica ocioso
/// (sem eventos novos em andamento). Durante atividade, `confirmado_ate` pega carona
/// de graça na próxima transação de eventos/estado sem disparar um `fsync` próprio.
pub const PRAZO_LOTE_CONFIRMACAO: std::time::Duration = std::time::Duration::from_secs(5);
/// Prazo original do lote, sem lote em memória, para comparação. (Entre os dois
/// houve 50 ms, ainda com uma transação por pedaço.)
pub const PRAZO_LOTE_ANTIGO: std::time::Duration = std::time::Duration::from_millis(5);
pub const TETO_LOTE_GRAVACOES: u64 = 256;
pub const TETO_LOTE_BYTES: u64 = 1024 * 1024;
/// Fração alvo do teto após a poda (`3/4` = 75%): evita disparar uma transação
/// `Durability::Immediate` (com `fsync`) a cada novo evento quando o registro está no teto.
const HISTERESE_PODA_NUM: u64 = 3;
const HISTERESE_PODA_DEN: u64 = 4;
/// Piso de tamanho em disco (256 MiB) a partir do qual o boot tenta compactar um arquivo
/// `armazenamento.redb` muito maior que o conteúdo lógico guardado nele.
const PISO_COMPACTACAO_BOOT_BYTES: u64 = 256 * 1024 * 1024;
/// Teto de tamanho em disco (512 MiB) para compactação síncrona no boot: arquivos de vários GiB
/// levam >10 min em `CompactionMode::Balanced` e deixam o nó desconectado durante o deploy
/// (3.928 MiB -> 10m15s em 27/12/2026). Acima desse teto, só compacta no boot com
/// `CORPPANE_COMPACTAR_BOOT=1`.
const TETO_COMPACTACAO_BOOT_SINCRONA_BYTES: u64 = 512 * 1024 * 1024;

/// Eventos que não fecham o lote (os de volume). Todo o resto é evento de
/// estado e fecha o lote na hora (M-72).
pub fn evento_de_volume(nome: &str) -> bool {
    matches!(
        nome,
        "mensagem.pedaco" | "uso" | "plano" | "ferramenta" | "no.estado"
    )
}

/// Um evento a gravar.
#[derive(Debug, Clone)]
pub struct EventoNovo {
    pub nome: &'static str,
    pub sessao: Option<String>,
    pub turno: Option<String>,
    pub dados: Value,
}

impl EventoNovo {
    pub fn novo(
        nome: &'static str,
        sessao: Option<&str>,
        turno: Option<&str>,
        dados: Value,
    ) -> Self {
        EventoNovo {
            nome,
            sessao: sessao.map(str::to_owned),
            turno: turno.map(str::to_owned),
            dados,
        }
    }
}

/// Lacuna aberta de uma sessão (M-72, degrau 2).
#[derive(Debug, Clone)]
struct Lacuna {
    seq_anterior: u64,
    de_hora: String,
    ate_hora: String,
    pedacos: u64,
    bytes: u64,
    /// `disco_cheio` quando vem de um lote perdido (entrega 8).
    motivo: Option<&'static str>,
}

/// Contadores do registro de eventos, mantidos em memória sob a trava de
/// escrita e gravados em `meta`.
#[derive(Debug, Clone)]
struct Contadores {
    epoca: String,
    proximo_seq: u64,
    confirmado_ate: u64,
    bytes_nao_confirmados: u64,
    bytes_total: u64,
    proxima_saida_seq: u64,
    saidas_bytes: u64,
    lacunas: HashMap<String, Lacuna>,
    /// Transações confirmadas desde a abertura (com e sem `fsync`).
    geracao: u64,
    /// O lote aberto: gravações sem `fsync`, bytes e hora da primeira.
    lote_gravacoes: u64,
    lote_bytes: u64,
    lote_desde: Option<std::time::Instant>,
    /// Hora em que `confirmado_ate` avançou em memória sem commit próprio ainda.
    confirmado_sujo_desde: Option<std::time::Instant>,
    /// Eventos de volume de cada sessão no lote aberto. Se o lote se
    /// perder (falha de escrita ao fechar), viram `lacuna` (M-72).
    lote_sessoes: HashMap<String, Lacuna>,
    /// Lote em memória: registro mais novo de cada sessão (sem repetir a
    /// sessão) e eventos de volume com a hora em que chegaram, em ordem.
    /// Ainda sem `seq`: ganham o número na transação que os grava.
    pend_sessoes: Vec<(String, Value)>,
    pend_eventos: Vec<(EventoNovo, String)>,
    /// Tamanho aproximado do lote em memória (para o teto).
    pend_bytes: u64,
}

impl Contadores {
    fn tem_pendentes(&self) -> bool {
        !self.pend_eventos.is_empty() || !self.pend_sessoes.is_empty()
    }
}

/// Situação do registro de eventos frente aos degraus do M-72.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Retencao {
    pub nao_confirmados: u64,
    pub bytes_nao_confirmados: u64,
    pub degrau: u8,
}

/// Resultado de `Armazenamento::encerrar`: lista de sessões lida antes de
/// fechar o arquivo, eventuais erros e tempos por etapa para diagnóstico.
#[derive(Debug, Default)]
pub struct SaidaArmazenamento {
    pub sessoes: Vec<Value>,
    pub erro_lote: Option<ErroArm>,
    pub erro_fechar: Option<ErroArm>,
    pub lote_ms: u128,
    pub sessoes_ms: u128,
    pub fechar_db_ms: u128,
}

pub struct Armazenamento {
    /// `None` entre fechar e reabrir depois de uma falha de escrita (o redb
    /// recusa tudo depois de um erro de E/S até ser reaberto) ou após `encerrar`.
    db: RwLock<Option<Database>>,
    arquivo: PathBuf,
    /// `encerrar()` já fechou o banco na saída do motor (distinto de `cheio`).
    fechado: AtomicBool,
    /// Gravações duráveis usam `set_quick_repair(true)` (estado do alocador +
    /// commit em 2 fases) para reabrir em milissegundos mesmo após SIGKILL.
    reparo_rapido: AtomicBool,
    /// Se o redb precisou rodar reparo completo na abertura deste arquivo.
    reparou_na_abertura: bool,
    /// M-72: a última escrita falhou por falta de espaço.
    cheio: AtomicBool,
    /// Acordado quando o armazenamento passa a estar cheio.
    pub aviso_cheio: Notify,
    /// Última conferência do espaço livre e o resultado.
    espaco: Mutex<(Option<std::time::Instant>, bool)>,
    _trava: File,
    escrita: Mutex<Contadores>,
    pub mascara: Arc<Mascara>,
    cfg: Config,
    /// Acordado quando há evento novo **durável** (o envio espera aqui).
    pub novo_evento: Notify,
    /// Último `seq` durável (de um lote fechado).
    seq_duravel: std::sync::atomic::AtomicU64,
    /// Última geração durável.
    duravel: watch::Sender<u64>,
    /// Faixas `(antes, depois]` de gerações que podem não ter sobrevivido a uma
    /// reabertura do banco (disco cheio): eram as do lote aberto, sem `fsync`.
    /// Elas nunca entram em `duravel`, mas um fechamento seguinte passa delas: quem
    /// confirma algo por geração (o ACK ao anfitrião, ADR-001) confere aqui.
    perdidas: Mutex<Vec<(u64, u64)>>,
    /// Acordado quando um lote abre.
    pub lote_aberto: Notify,
    /// Pedido para fechar o lote já.
    pub fechar_ja: Notify,
    /// A última tentativa de fechar o lote falhou.
    lote_falhou: AtomicBool,
    /// `gravar_volume` guarda em memória (padrão). Desligado, volta ao
    /// comportamento antigo: uma transação por chamada (medição e recuo).
    lote_em_memoria: AtomicBool,
    /// Prazo do lote em microssegundos (padrão `PRAZO_LOTE`).
    prazo_lote_us: std::sync::atomic::AtomicU64,
    /// Só nos testes de unidade (fora do binário): toda escrita falha como
    /// disco cheio, sem passar pelo redb, para exercitar quem desfaz.
    #[cfg(test)]
    pub(crate) falhar_escritas: AtomicBool,
    /// Com `falhar_escritas`: quantas gravações ainda passam antes de falhar.
    #[cfg(test)]
    pub(crate) passam_antes_de_falhar: std::sync::atomic::AtomicI64,
}

/// Registro de um comando que muda estado (M-15, M-17).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistroComando {
    pub nome: String,
    /// Resumo SHA-256 do conteúdo canônico (`nome` + `dados`).
    pub conteudo: String,
    pub hora_ms: u64,
    /// `None` enquanto o comando não terminou.
    pub resposta: Option<RespostaGuardada>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RespostaGuardada {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resultado: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erro: Option<contrato::Erro>,
}

pub struct Transacao<'a> {
    tx: redb::WriteTransaction,
    c: &'a mut Contadores,
    arm: &'a Armazenamento,
    gravados: u64,
    /// A transação tem evento de estado, comando ou pedido: fecha o lote.
    estado: bool,
    bytes: u64,
    /// Eventos de volume com sessão: (sessão, hora, é pedaço, bytes do texto).
    volume: Vec<(String, String, bool, u64)>,
}

/// Bytes livres (para quem não é administrador) no disco de `p`.
fn espaco_livre(p: &std::path::Path) -> Option<u64> {
    sistema::Atual::espaco_livre(p).ok()
}

/// O mesmo `statvfs` para o bloco `carga` de `no.estado` (revisão 9).
pub fn espaco_livre_em(p: &std::path::Path) -> Option<u64> {
    espaco_livre(p)
}

/// `(total_bytes, livre_bytes)` no disco de `p` para o bloco `carga`.
pub fn espaco_disco_em(p: &std::path::Path) -> Option<(u64, u64)> {
    sistema::Atual::espaco_disco(p).ok()
}

fn trava_exclusiva(f: &File) -> std::io::Result<()> {
    sistema::Atual::trava_exclusiva(f)
}

impl Armazenamento {
    pub fn abrir(pastas: &Pastas, mascara: Arc<Mascara>, cfg: Config) -> Res<Self> {
        pastas.preparar().map_err(erro)?;
        let trava = caminhos::abrir_privado(&pastas.trava()).map_err(erro)?;
        trava_exclusiva(&trava).map_err(|e| ErroArm {
            cheio: false,
            msg: format!("outro motor já usa este armazenamento ({e})"),
        })?;
        let arquivo = pastas.armazenamento();
        // Remove eventual arquivo temporário de reconstrução interrompida em boot anterior.
        let _ = std::fs::remove_file(arquivo.with_file_name("armazenamento.redb.reconstruir"));
        // Cria o arquivo `0600` antes de o redb abrir (M-66).
        drop(caminhos::abrir_privado(&arquivo).map_err(erro)?);
        let eh_corrompido = |e: &redb::DatabaseError| match e {
            redb::DatabaseError::Storage(redb::StorageError::Corrupted(_)) => true,
            redb::DatabaseError::Storage(redb::StorageError::Io(io)) => {
                io.kind() == std::io::ErrorKind::InvalidData
            }
            _ => false,
        };
        let t0_abrir = std::time::Instant::now();
        let reparou = Arc::new(AtomicBool::new(false));
        let abrir_redb = |caminho: &std::path::Path, flag: &Arc<AtomicBool>| {
            flag.store(false, Ordering::SeqCst);
            let f = flag.clone();
            Database::builder()
                .set_repair_callback(move |_| {
                    f.store(true, Ordering::SeqCst);
                })
                .create(caminho)
        };
        let mut db = match abrir_redb(&arquivo, &reparou) {
            Ok(db) => db,
            Err(motivo) if eh_corrompido(&motivo) => {
                // Queda abrupta do host/VM (ex.: reboot do Windows com Docker Desktop) pode
                // corromper todas as raízes do redb quando há lote sem fsync. Isola a cópia
                // corrompida e abre um banco limpo (nova época; pareamento e perfis ficam intactos).
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let quarentena =
                    arquivo.with_file_name(format!("armazenamento.redb.corrompido-{ts}"));
                let _ = std::fs::rename(&arquivo, &quarentena);
                eprintln!(
                    "motor: armazenamento.redb corrompido ({motivo}); movido para {} e recriado com nova época",
                    quarentena.display()
                );
                drop(caminhos::abrir_privado(&arquivo).map_err(erro)?);
                abrir_redb(&arquivo, &reparou).map_err(erro)?
            }
            Err(e) => return Err(erro(e)),
        };
        let reparou_na_abertura = reparou.load(Ordering::SeqCst);
        let mut tx = db.begin_write().map_err(erro)?;
        {
            for t in [META, COMANDOS, SESSOES, PEDIDOS, PERGUNTAS] {
                tx.open_table(t).map_err(erro)?;
            }
            tx.open_table(EVENTOS).map_err(erro)?;
            tx.open_table(EV_SESSAO).map_err(erro)?;
            tx.open_table(SAIDAS).map_err(erro)?;
            tx.open_table(SAIDAS_ORDEM).map_err(erro)?;
        }
        let mut c = {
            let (
                epoca,
                proximo_seq,
                confirmado_ate,
                bytes_nao_confirmados,
                bytes_total,
                saidas_opt,
            ) = {
                let mut meta = tx.open_table(META).map_err(erro)?;
                let ler = |m: &redb::Table<&str, &[u8]>, k: &str| -> Res<Option<Value>> {
                    Ok(m.get(k)
                        .map_err(erro)?
                        .and_then(|v| serde_json::from_slice(v.value()).ok()))
                };
                let epoca = match ler(&meta, "epoca")?.and_then(|v| v.as_str().map(str::to_owned)) {
                    Some(e) => e,
                    None => {
                        let e = uuid::Uuid::new_v4().to_string();
                        meta.insert("epoca", serde_json::to_vec(&e).map_err(erro)?.as_slice())
                            .map_err(erro)?;
                        e
                    }
                };
                let num = |k: &str, p: u64| -> Res<u64> {
                    Ok(ler(&meta, k)?.and_then(|v| v.as_u64()).unwrap_or(p))
                };
                let saidas_opt = if meta.get("saidas_bytes").map_err(erro)?.is_some() {
                    Some((num("proxima_saida_seq", 1)?, num("saidas_bytes", 0)?))
                } else {
                    None
                };
                (
                    epoca,
                    num("proximo_seq", 1)?,
                    num("confirmado_ate", 0)?,
                    num("bytes_nao_confirmados", 0)?,
                    num("bytes_total", 0)?,
                    saidas_opt,
                )
            };
            let (proxima_saida_seq, saidas_bytes) = match saidas_opt {
                Some(par) => par,
                None => {
                    let (prox, bytes) = backfill_saidas_no_boot(&tx, cfg.teto_saidas_bytes)?;
                    let mut meta = tx.open_table(META).map_err(erro)?;
                    meta.insert(
                        "proxima_saida_seq",
                        serde_json::to_vec(&prox).map_err(erro)?.as_slice(),
                    )
                    .map_err(erro)?;
                    meta.insert(
                        "saidas_bytes",
                        serde_json::to_vec(&bytes).map_err(erro)?.as_slice(),
                    )
                    .map_err(erro)?;
                    (prox, bytes)
                }
            };
            Contadores {
                proximo_seq,
                confirmado_ate,
                bytes_nao_confirmados,
                bytes_total,
                proxima_saida_seq,
                saidas_bytes,
                epoca,
                lacunas: HashMap::new(),
                geracao: 0,
                lote_gravacoes: 0,
                lote_bytes: 0,
                lote_desde: None,
                confirmado_sujo_desde: None,
                lote_sessoes: HashMap::new(),
                pend_sessoes: Vec::new(),
                pend_eventos: Vec::new(),
                pend_bytes: 0,
            }
        };
        tx.set_quick_repair(true);
        tx.commit().map_err(erro)?;
        // Em arquivos já grandes (>= 256 MiB), poda eventos confirmados, saídas excedentes
        // e comandos vencidos antes da decisão de reconstrução compacta, garantindo que um
        // arquivo inchado (ex.: 4 GiB em produção) encolha de verdade na primeira subida.
        let mut tam_disco_log = 0u64;
        if let Ok(meta_arq) = std::fs::metadata(&arquivo) {
            let tam_disco = meta_arq.len();
            tam_disco_log = tam_disco;
            let mut poda_falhou = false;
            if tam_disco >= PISO_COMPACTACAO_BOOT_BYTES
                && let Err(e) = podar_no_boot_se_grande(&db, &mut c, &cfg)
            {
                eprintln!("motor: poda no boot falhou ({e}); reabrindo armazenamento limpo");
                db = reabrir_db_limpo(db, &arquivo)?;
                poda_falhou = true;
            }
            if !poda_falhou && deve_reconstruir_no_boot(tam_disco, &c, &cfg) {
                let bytes_vivos = c.bytes_total.saturating_add(c.saidas_bytes);
                let (db_atual, reconstruido) =
                    reconstruir_compacto_no_boot(db, &arquivo, tam_disco, bytes_vivos)?;
                db = db_atual;
                if let Some(novo_tam) = reconstruido {
                    tam_disco_log = novo_tam;
                } else {
                    let forcar_compactacao = std::env::var("CORPPANE_COMPACTAR_BOOT")
                        .ok()
                        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "sim"));
                    if tam_disco > TETO_COMPACTACAO_BOOT_SINCRONA_BYTES && !forcar_compactacao {
                        eprintln!(
                            "motor: armazenamento.redb ({} MiB) acima do limite de compactação síncrona no boot ({} MiB) e sem espaço para reconstrução atômica; pulando para não atrasar a conexão",
                            tam_disco >> 20,
                            TETO_COMPACTACAO_BOOT_SINCRONA_BYTES >> 20
                        );
                    } else {
                        let (db_pos, _, novo_tam) = compactar_no_boot(db, &arquivo, tam_disco)?;
                        db = db_pos;
                        tam_disco_log = novo_tam;
                    }
                }
            }
        }
        let abrir_ms = t0_abrir.elapsed().as_millis();
        if reparou_na_abertura || abrir_ms >= 250 || tam_disco_log >= 64 * 1024 * 1024 {
            eprintln!(
                "motor: armazenamento aberto em {abrir_ms}ms ({} MiB, reparo={reparou_na_abertura})",
                tam_disco_log >> 20
            );
        }
        let seq_duravel = c.proximo_seq - 1;
        Ok(Armazenamento {
            db: RwLock::new(Some(db)),
            arquivo,
            fechado: AtomicBool::new(false),
            reparo_rapido: AtomicBool::new(true),
            reparou_na_abertura,
            cheio: AtomicBool::new(false),
            aviso_cheio: Notify::new(),
            espaco: Mutex::new((None, false)),
            _trava: trava,
            escrita: Mutex::new(c),
            mascara,
            cfg,
            novo_evento: Notify::new(),
            seq_duravel: std::sync::atomic::AtomicU64::new(seq_duravel),
            duravel: watch::channel(0).0,
            perdidas: Mutex::new(Vec::new()),
            lote_aberto: Notify::new(),
            fechar_ja: Notify::new(),
            lote_falhou: AtomicBool::new(false),
            lote_em_memoria: AtomicBool::new(true),
            prazo_lote_us: std::sync::atomic::AtomicU64::new(PRAZO_LOTE.as_micros() as u64),
            #[cfg(test)]
            falhar_escritas: AtomicBool::new(false),
            #[cfg(test)]
            passam_antes_de_falhar: std::sync::atomic::AtomicI64::new(0),
        })
    }

    fn erro_encerrado() -> ErroArm {
        ErroArm {
            cheio: false,
            msg: "armazenamento encerrado".into(),
        }
    }

    /// Se o redb precisou de reparo completo ao abrir o arquivo.
    pub fn reparou_na_abertura(&self) -> bool {
        self.reparou_na_abertura
    }

    /// Liga ou desliga `set_quick_repair(true)` nas gravações duráveis (ligado por padrão).
    pub fn definir_reparo_rapido(&self, ligado: bool) {
        self.reparo_rapido.store(ligado, Ordering::SeqCst);
    }

    /// Se `set_quick_repair(true)` está ativo nas gravações duráveis.
    pub fn reparo_rapido(&self) -> bool {
        self.reparo_rapido.load(Ordering::SeqCst)
    }

    /// O armazenamento já foi encerrado para saída limpa do motor.
    pub fn esta_fechado(&self) -> bool {
        self.fechado.load(Ordering::SeqCst)
    }

    fn com_db<R>(&self, f: impl FnOnce(&Database) -> Res<R>) -> Res<R> {
        let g = self.db.read().expect("db");
        match g.as_ref() {
            Some(d) => f(d),
            None if self.esta_fechado() => Err(Self::erro_encerrado()),
            None => Err(ErroArm {
                cheio: self.esta_cheio(),
                msg: "armazenamento fechado depois de uma falha de escrita".into(),
            }),
        }
    }

    fn ler(&self) -> Res<redb::ReadTransaction> {
        self.com_db(|d| d.begin_read().map_err(erro))
    }

    /// M-72 (contrato, seção 9.1): abaixo da reserva de espaço livre no
    /// disco do armazenamento vale o degrau 2. Conferido no máximo uma vez
    /// por segundo (`statvfs`).
    fn pouco_espaco(&self) -> bool {
        if self.cfg.reserva_disco_bytes == 0 {
            return false;
        }
        let mut g = self.espaco.lock().expect("espaco");
        if g.0
            .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(1))
        {
            return g.1;
        }
        let livre = espaco_livre(&self.arquivo);
        let pouco = livre.is_some_and(|l| l < self.cfg.reserva_disco_bytes);
        if pouco && !g.1 {
            eprintln!(
                "motor: menos de {} bytes livres no disco do armazenamento: degrau 2 do M-72",
                self.cfg.reserva_disco_bytes
            );
        }
        *g = (Some(std::time::Instant::now()), pouco);
        pouco
    }

    /// M-72: o armazenamento está sem espaço (a última escrita falhou assim).
    pub fn esta_cheio(&self) -> bool {
        self.cheio.load(Ordering::SeqCst)
    }

    /// Marca a falha. Falta de espaço, ou qualquer falha enquanto já está
    /// cheio (o redb passa a dizer só "erro de E/S anterior"), conta como
    /// cheio. Na primeira, acorda quem vigia o disco.
    fn falha(&self, mut e: ErroArm) -> ErroArm {
        if e.cheio || self.esta_cheio() {
            e.cheio = true;
            if !self.cheio.swap(true, Ordering::SeqCst) {
                eprintln!("motor: armazenamento local sem espaço: {}", e.msg);
                self.aviso_cheio.notify_one();
            }
        }
        e
    }

    /// Fecha e reabre o banco depois de uma falha de escrita (o redb não
    /// aceita mais nada até isso). A reabertura confere o arquivo e volta
    /// à última transação confirmada: nada pela metade fica valendo.
    pub fn reabrir(&self) -> Res<()> {
        let _escrita = self.escrita.lock().expect("trava de escrita");
        if self.esta_fechado() {
            return Err(Self::erro_encerrado());
        }
        let mut g = self.db.write().expect("db");
        *g = None;
        let novo = Database::create(&self.arquivo).map_err(erro)?;
        // O que estava no lote aberto (sem `fsync`) pode ter voltado com a
        // reabertura: os contadores voltam com ele, lidos do arquivo. Nada
        // desse lote tinha saído (M-31).
        let mut c = _escrita;
        {
            let tx = novo.begin_read().map_err(erro)?;
            let meta = tx.open_table(META).map_err(erro)?;
            let num = |k: &str, p: u64| -> Res<u64> {
                Ok(meta
                    .get(k)
                    .map_err(erro)?
                    .and_then(|v| serde_json::from_slice::<Value>(v.value()).ok())
                    .and_then(|v| v.as_u64())
                    .unwrap_or(p))
            };
            c.proximo_seq = num("proximo_seq", 1)?;
            c.confirmado_ate = num("confirmado_ate", 0)?;
            c.bytes_nao_confirmados = num("bytes_nao_confirmados", 0)?;
            c.bytes_total = num("bytes_total", 0)?;
            c.proxima_saida_seq = num("proxima_saida_seq", 1)?;
            c.saidas_bytes = num("saidas_bytes", 0)?;
        }
        // M-72: o que o lote perdido tinha de cada sessão vira `lacuna`
        // antes do próximo evento gravado dela.
        let ultimo = c.proximo_seq - 1;
        for (s, mut l) in std::mem::take(&mut c.lote_sessoes) {
            l.seq_anterior = ultimo;
            match c.lacunas.get_mut(&s) {
                Some(x) => {
                    x.pedacos += l.pedacos;
                    x.bytes += l.bytes;
                    x.ate_hora = l.ate_hora;
                }
                None => {
                    c.lacunas.insert(s, l);
                }
            }
        }
        // M-72: se o lote em memória falhou por disco cheio, os pedaços de texto que
        // não couberam no arquivo também viram `lacuna` (`motivo: "disco_cheio"`) antes
        // do próximo evento gravado da sessão.
        if self.esta_cheio() && !c.pend_eventos.is_empty() {
            let mut manter = Vec::new();
            let mut bytes_manter = 0u64;
            for (ev, hora) in std::mem::take(&mut c.pend_eventos) {
                if ev.nome == "mensagem.pedaco"
                    && let Some(s) = ev.sessao.as_deref()
                {
                    let b = ev.dados["texto"].as_str().map_or(0, str::len) as u64;
                    let l = c.lacunas.entry(s.to_owned()).or_insert_with(|| Lacuna {
                        seq_anterior: ultimo,
                        de_hora: hora.clone(),
                        ate_hora: hora.clone(),
                        pedacos: 0,
                        bytes: 0,
                        motivo: Some("disco_cheio"),
                    });
                    l.ate_hora = hora;
                    l.pedacos += 1;
                    l.bytes += b;
                } else {
                    bytes_manter += ev.dados["texto"].as_str().map_or(0, str::len) as u64 + 160;
                    manter.push((ev, hora));
                }
            }
            c.pend_eventos = manter;
            c.pend_bytes = bytes_manter;
        }
        *g = Some(novo);
        drop(g);
        // O lote aberto pode não ter sobrevivido: as gerações dele não se
        // publicam como duráveis. Ficam marcadas como perdidas, e quem
        // esperava por elas regrava o estado inteiro (ver `geracao_perdida_em`).
        let antes = *self.duravel.borrow();
        if c.geracao > antes {
            let mut p = self.perdidas.lock().unwrap_or_else(|e| e.into_inner());
            match p.last_mut() {
                // Disco cheio por várias voltas: as faixas se encostam.
                Some((ini, fim)) if *fim >= antes => {
                    *ini = (*ini).min(antes);
                    *fim = (*fim).max(c.geracao);
                }
                _ => p.push((antes, c.geracao)),
            }
        }
        self.zerar_lote(&mut c);
        Ok(())
    }

    /// Depois de uma transação confirmada. `fechou`: foi `Immediate`, e
    /// tudo até aqui está em disco.
    fn depois_do_commit(&self, c: &mut Contadores, fechou: bool, bytes: u64) {
        c.geracao += 1;
        if fechou {
            if self.cheio.swap(false, Ordering::SeqCst) {
                eprintln!("motor: armazenamento local voltou a gravar");
            }
            self.lote_fechado(c);
        } else {
            c.lote_gravacoes += 1;
            c.lote_bytes += bytes;
            if c.lote_desde.is_none() {
                c.lote_desde = Some(std::time::Instant::now());
                self.lote_aberto.notify_one();
            }
        }
    }

    /// Zera os contadores do lote aberto e passa `seq_duravel` ao que está no
    /// arquivo, sem publicar geração nenhuma como durável.
    fn zerar_lote(&self, c: &mut Contadores) {
        c.lote_sessoes.clear();
        self.lote_falhou.store(false, Ordering::SeqCst);
        c.lote_gravacoes = 0;
        c.lote_bytes = 0;
        c.confirmado_sujo_desde = None;
        // O lote em memória (se a reabertura o deixou) segue esperando o
        // próximo fechamento: o prazo recomeça.
        c.lote_desde = if c.tem_pendentes() {
            self.lote_aberto.notify_one();
            Some(std::time::Instant::now())
        } else {
            None
        };
        let seq = c.proximo_seq - 1;
        let antes = self.seq_duravel.swap(seq, Ordering::SeqCst);
        if seq != antes {
            self.novo_evento.notify_waiters();
        }
    }

    /// Um lote fechou de verdade (`fsync` feito): a geração atual é durável.
    fn lote_fechado(&self, c: &mut Contadores) {
        self.zerar_lote(c);
        self.duravel.send_replace(c.geracao);
    }

    /// A próxima transação fecha o lote por tamanho?
    fn fecha_lote(c: &Contadores, bytes: u64) -> bool {
        c.lote_gravacoes + 1 >= TETO_LOTE_GRAVACOES || c.lote_bytes + bytes >= TETO_LOTE_BYTES
    }

    fn gravar_lote_travado(&self, c: &mut Contadores) -> Res<()> {
        if c.lote_desde.is_none() && !c.tem_pendentes() && c.confirmado_sujo_desde.is_none() {
            return Ok(());
        }
        let falhou = |e: ErroArm| {
            self.lote_falhou.store(true, Ordering::SeqCst);
            self.falha(e)
        };
        let copia = c.clone();
        let tx = self
            .com_db(|d| d.begin_write().map_err(erro))
            .map_err(falhou)?;
        let mut t = Transacao {
            tx,
            c: &mut *c,
            arm: self,
            gravados: 0,
            estado: true,
            bytes: 0,
            volume: Vec::new(),
        };
        let r = t.drenar_pendentes().and_then(|_| t.gravar_contadores());
        let mut tx = t.tx;
        if let Err(e) = r {
            let _ = tx.abort();
            *c = copia;
            return Err(falhou(e));
        }
        tx.set_quick_repair(self.reparo_rapido());
        if let Err(e) = tx.commit() {
            *c = copia;
            return Err(falhou(erro(e)));
        }
        self.depois_do_commit(c, true, 0);
        Ok(())
    }

    /// Fecha o lote aberto: uma transação `Immediate` que grava o lote em
    /// memória e os contadores (inclusive `confirmado_ate`) e torna durável
    /// tudo o que veio antes dela.
    pub fn fechar_lote(&self) -> Res<()> {
        let mut c = self.escrita.lock().expect("trava de escrita");
        if self.esta_fechado() {
            return Ok(());
        }
        if c.lote_desde.is_none() && !c.tem_pendentes() && c.confirmado_sujo_desde.is_none() {
            return Ok(());
        }
        self.gravar_lote_travado(&mut c)?;
        // Os eventos de volume entram por aqui, e não só por `escrever`: o
        // teto do registro vale também num streaming longo sem evento de estado.
        let precisa_podar = self.precisa_podar(&c);
        drop(c);
        if precisa_podar && !self.esta_fechado() {
            let _ = self.podar();
        }
        Ok(())
    }

    /// Saída limpa do motor (SIGTERM): grava o último lote sem podar, lê a
    /// lista atual de sessões e fecha o `Database` do redb imediatamente, antes
    /// da limpeza de processos e pastas. Garante que mesmo um `SIGKILL` logo
    /// depois encontre o arquivo limpo e abra sem varredura completa.
    pub fn encerrar(&self) -> SaidaArmazenamento {
        self.fechado.store(true, Ordering::SeqCst);
        self.lote_aberto.notify_waiters();
        self.fechar_ja.notify_waiters();
        self.aviso_cheio.notify_waiters();

        let mut c = self.escrita.lock().unwrap_or_else(|e| e.into_inner());
        if self.db.read().unwrap_or_else(|e| e.into_inner()).is_none() {
            return SaidaArmazenamento::default();
        }

        let t_lote = std::time::Instant::now();
        let erro_lote = self.gravar_lote_travado(&mut c).err();
        let lote_ms = t_lote.elapsed().as_millis();

        let t_ses = std::time::Instant::now();
        let sessoes = self.ler_sessoes_sem_drenar().unwrap_or_default();
        let sessoes_ms = t_ses.elapsed().as_millis();

        let t_db = std::time::Instant::now();
        let db = {
            let mut g = self.db.write().unwrap_or_else(|e| e.into_inner());
            g.take()
        };
        let erro_fechar = match db {
            Some(d) => d.close().map_err(erro).err(),
            None => None,
        };
        let fechar_db_ms = t_db.elapsed().as_millis();

        SaidaArmazenamento {
            sessoes,
            erro_lote,
            erro_fechar,
            lote_ms,
            sessoes_ms,
            fechar_db_ms,
        }
    }

    /// Guarda eventos de volume (pedaço, uso, plano, ferramenta, sinal de
    /// vida) e o registro da sessão no lote em memória, sem transação. A
    /// próxima transação (ou `fechar_lote`, no prazo) grava tudo em ordem.
    ///
    /// Evento que não é de volume, disco cheio ou lote em memória desligado:
    /// grava na hora, numa transação, como antes (`escrever`).
    pub fn gravar_volume(&self, sessao: Option<(&str, &Value)>, evs: Vec<EventoNovo>) -> Res<()> {
        if self.esta_fechado() {
            return Err(Self::erro_encerrado());
        }
        let direto = !self.lote_em_memoria()
            || self.esta_cheio()
            || evs.iter().any(|e| !evento_de_volume(e.nome));
        if direto {
            return self.escrever(|t| {
                if let Some((id, v)) = sessao {
                    t.sessao(id, v)?;
                }
                for ev in evs {
                    t.evento(ev)?;
                }
                Ok(())
            });
        }
        let mut c = self.escrita.lock().expect("trava de escrita");
        if self.esta_fechado() {
            return Err(Self::erro_encerrado());
        }
        if let Some((id, v)) = sessao {
            if let Some(i) = c.pend_sessoes.iter().position(|(s, _)| s == id) {
                c.pend_sessoes[i].1 = v.clone();
            } else {
                c.pend_sessoes.push((id.to_owned(), v.clone()));
            }
        }
        let hora = hora_agora();
        for ev in evs {
            let tam = ev.dados["texto"].as_str().map_or(0, str::len) as u64 + 160;
            c.pend_bytes += tam;
            c.pend_eventos.push((ev, hora.clone()));
        }
        if c.lote_desde.is_none() {
            c.lote_desde = Some(std::time::Instant::now());
            self.lote_aberto.notify_one();
        }
        if c.pend_eventos.len() as u64 >= TETO_LOTE_GRAVACOES || c.pend_bytes >= TETO_LOTE_BYTES {
            self.fechar_ja.notify_one();
        }
        Ok(())
    }

    /// Liga ou desliga o lote em memória (desligado = comportamento antigo,
    /// com `PRAZO_LOTE_ANTIGO`). Para medição e recuo.
    pub fn definir_lote_em_memoria(&self, ligado: bool) {
        if !ligado {
            let _ = self.fechar_lote();
        }
        self.lote_em_memoria.store(ligado, Ordering::SeqCst);
        let prazo = if ligado {
            PRAZO_LOTE
        } else {
            PRAZO_LOTE_ANTIGO
        };
        self.prazo_lote_us
            .store(prazo.as_micros() as u64, Ordering::SeqCst);
    }

    /// O lote em memória está ligado.
    pub fn lote_em_memoria(&self) -> bool {
        // Testes de unidade que simulam falha de escrita contam as
        // transações de `escrever`: com a falha ligada, grava na hora.
        #[cfg(test)]
        if self.falhar_escritas.load(Ordering::SeqCst) {
            return false;
        }
        self.lote_em_memoria.load(Ordering::SeqCst)
    }

    /// Prazo do lote em vigor.
    pub fn prazo_lote(&self) -> std::time::Duration {
        std::time::Duration::from_micros(self.prazo_lote_us.load(Ordering::SeqCst))
    }

    /// Hora da primeira gravação do lote aberto.
    /// Quando só há avanço de `confirmado_ate` pendente em memória (sem eventos/sessões),
    /// aguarda `PRAZO_LOTE_CONFIRMACAO` de ociosidade antes de disparar um commit próprio.
    pub fn lote_desde(&self) -> Option<std::time::Instant> {
        let c = self.escrita.lock().expect("trava");
        if let Some(t) = c.lote_desde {
            return Some(t);
        }
        if let Some(t_conf) = c.confirmado_sujo_desde
            && t_conf.elapsed() >= PRAZO_LOTE_CONFIRMACAO
        {
            return Some(t_conf);
        }
        None
    }

    /// Espera até que tudo o que foi gravado até agora esteja durável. Se
    /// o lote está aberto, pede que feche já (M-15, M-17: resposta de
    /// comando só depois de durável).
    ///
    /// Com o armazenamento falhando, o lote não fecha: devolve o erro, e quem
    /// ia responder manda o erro no lugar.
    pub async fn esperar_duravel(&self) -> Res<()> {
        let alvo = self.geracao_atual();
        let mut rx = self.duravel.subscribe();
        loop {
            if *rx.borrow_and_update() >= alvo {
                return Ok(());
            }
            if self.esta_fechado() {
                return Err(Self::erro_encerrado());
            }
            if self.esta_cheio() || self.lote_falhou.load(Ordering::SeqCst) {
                return Err(ErroArm {
                    cheio: self.esta_cheio(),
                    msg: "o lote de gravação não fechou".into(),
                });
            }
            self.fechar_ja.notify_one();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), rx.changed()).await;
        }
    }

    /// Último `seq` durável: o envio não passa dele (M-31).
    pub fn seq_duravel(&self) -> u64 {
        self.seq_duravel.load(Ordering::SeqCst)
    }

    /// Geração atual de escrita (confirmada em memória; durável quando `observar_duravel()` a alcança).
    /// Com lote em memória, conta como a próxima geração: a transação que o
    /// grava é a próxima, sempre `Immediate` (ver `PRAZO_LOTE`), e o ACK ao
    /// anfitrião só sai quando ela for durável.
    pub fn geracao_atual(&self) -> u64 {
        let c = self.escrita.lock().unwrap_or_else(|e| e.into_inner());
        c.geracao + u64::from(c.tem_pendentes())
    }

    /// Receptor de `watch` que avança sempre que um lote fecha de forma durável (ADR-001).
    /// Uma geração que está numa faixa perdida (ver `geracao_perdida_em`) pode ser menor
    /// que o valor daqui sem estar em disco: quem confirma por geração confere as duas coisas.
    pub fn observar_duravel(&self) -> watch::Receiver<u64> {
        self.duravel.subscribe()
    }

    /// `true` quando alguma geração de `(antes, ate]` era do lote que uma
    /// reabertura do banco (disco cheio) pode ter descartado: o que se gravou
    /// nessa janela não se confirma, e o estado tem de ser regravado inteiro
    /// antes. A janela, e não só a última geração: a reabertura (noutra thread)
    /// pode cair entre a gravação e a leitura da geração, e a gravação de outra
    /// sessão logo depois já é de uma geração posterior à faixa.
    pub fn geracao_perdida_em(&self, antes: u64, ate: u64) -> bool {
        self.perdidas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|&(ini, fim)| ini.max(antes) < fim.min(ate))
    }

    /// Roda `f` numa transação de escrita. Ou grava tudo, ou nada.
    pub fn escrever<R>(&self, f: impl FnOnce(&mut Transacao<'_>) -> Res<R>) -> Res<R> {
        #[cfg(test)]
        if self.falhar_escritas.load(Ordering::SeqCst)
            && self.passam_antes_de_falhar.fetch_sub(1, Ordering::SeqCst) <= 0
        {
            return Err(self.falha(ErroArm {
                cheio: true,
                msg: "falha de escrita simulada no teste".into(),
            }));
        }
        let mut guarda = self.escrita.lock().expect("trava de escrita");
        if self.esta_fechado() {
            return Err(Self::erro_encerrado());
        }
        let copia = guarda.clone();
        let tx = self
            .com_db(|d| d.begin_write().map_err(erro))
            .map_err(|e| self.falha(e))?;
        let mut t = Transacao {
            tx,
            c: &mut guarda,
            arm: self,
            gravados: 0,
            estado: false,
            bytes: 0,
            volume: Vec::new(),
        };
        // O lote em memória vai antes do que esta transação traz (ordem dos
        // `seq`), e a transação que o grava é durável (invariante do lote).
        let drenou = match t.drenar_pendentes() {
            Ok(d) => d,
            Err(e) => {
                let _ = t.tx.abort();
                *guarda = copia;
                return Err(self.falha(e));
            }
        };
        let r = match f(&mut t) {
            Ok(r) => r,
            Err(e) => {
                let _ = t.tx.abort();
                *guarda = copia;
                return Err(self.falha(e));
            }
        };
        let bytes = t.bytes;
        let volume = std::mem::take(&mut t.volume);
        // Com o disco cheio, toda gravação fecha o lote: a falha aparece
        // para quem gravou, como antes (M-72).
        let fechar = t.estado || drenou || Self::fecha_lote(t.c, bytes) || self.esta_cheio();
        let reparo_rapido = self.reparo_rapido();
        let r_commit = t.gravar_contadores().and_then(|_| {
            let mut tx = t.tx;
            if fechar {
                tx.set_quick_repair(reparo_rapido);
            } else {
                tx.set_durability(Durability::None).map_err(erro)?;
            }
            tx.commit().map_err(erro)
        });
        if let Err(e) = r_commit {
            *guarda = copia;
            return Err(self.falha(e));
        }
        if !fechar {
            for (s, hora, pedaco, b) in volume {
                let l = guarda.lote_sessoes.entry(s).or_insert_with(|| Lacuna {
                    seq_anterior: 0,
                    de_hora: hora.clone(),
                    ate_hora: hora.clone(),
                    pedacos: 0,
                    bytes: 0,
                    motivo: Some("disco_cheio"),
                });
                l.ate_hora = hora;
                if pedaco {
                    l.pedacos += 1;
                    l.bytes += b;
                }
            }
        }
        self.depois_do_commit(&mut guarda, fechar, bytes);
        let precisa_podar = self.precisa_podar(&guarda);
        drop(guarda);
        if precisa_podar && !self.esta_fechado() {
            let _ = self.podar();
        }
        Ok(r)
    }

    pub fn epoca(&self) -> String {
        self.escrita.lock().expect("trava").epoca.clone()
    }

    pub fn ultimo_seq(&self) -> u64 {
        self.escrita.lock().expect("trava").proximo_seq - 1
    }

    pub fn confirmado_ate(&self) -> u64 {
        self.escrita.lock().expect("trava").confirmado_ate
    }

    /// M-72: em que degrau está o registro.
    pub fn retencao(&self) -> Retencao {
        let c = self.escrita.lock().expect("trava");
        self.retencao_de(&c)
    }

    fn retencao_de(&self, c: &Contadores) -> Retencao {
        let n = c.proximo_seq - 1 - c.confirmado_ate;
        let b = c.bytes_nao_confirmados;
        let degrau = if n >= self.cfg.degrau2_eventos
            || b >= self.cfg.degrau2_bytes
            || self.pouco_espaco()
        {
            2
        } else if n >= self.cfg.degrau1_eventos || b >= self.cfg.degrau1_bytes {
            1
        } else {
            0
        };
        Retencao {
            nao_confirmados: n,
            bytes_nao_confirmados: b,
            degrau,
        }
    }

    /// O servidor confirmou até `ate` (M-31). Devolve `false` se `ate` é
    /// maior que o último evento gravado.
    pub fn confirmar(&self, ate: u64) -> Res<bool> {
        let mut c = self.escrita.lock().expect("trava");
        let ultimo = c.proximo_seq - 1;
        let ate_valido = ate.min(ultimo);
        if ate_valido <= c.confirmado_ate {
            return Ok(ate <= ultimo);
        }
        // A confirmação entra no lote, sem transação própria: muda só em
        // memória e vai para `meta` na próxima transação (`gravar_contadores`),
        // que `fechar_lote` faz no prazo. Perdê-la numa queda só faz o servidor
        // receber de novo o que já tem.
        let mut liberados = 0u64;
        {
            let tx = self.ler()?;
            let ev = tx.open_table(EVENTOS).map_err(erro)?;
            for r in ev.range(c.confirmado_ate + 1..=ate_valido).map_err(erro)? {
                let (_, v) = r.map_err(erro)?;
                liberados += v.value().len() as u64;
            }
        }
        c.confirmado_ate = ate_valido;
        c.bytes_nao_confirmados = c.bytes_nao_confirmados.saturating_sub(liberados);
        if self.lote_em_memoria() {
            // Não abre lote curto de streaming: pega carona na próxima gravação e só
            // força commit próprio após `PRAZO_LOTE_CONFIRMACAO` de ociosidade (ou na saída).
            c.confirmado_sujo_desde
                .get_or_insert_with(std::time::Instant::now);
        } else if c.lote_desde.is_none() {
            c.lote_desde = Some(std::time::Instant::now());
            self.lote_aberto.notify_one();
        }
        Ok(ate <= ultimo)
    }

    fn teto_confirmados(&self) -> u64 {
        self.cfg
            .teto_confirmados_bytes
            .min(self.cfg.teto_registro_bytes)
    }

    fn precisa_podar_eventos(&self, c: &Contadores) -> bool {
        let confirmados = c.bytes_total.saturating_sub(c.bytes_nao_confirmados);
        confirmados > 0
            && (c.bytes_total > self.cfg.teto_registro_bytes
                || confirmados > self.teto_confirmados())
    }

    fn precisa_podar_saidas(&self, c: &Contadores) -> bool {
        self.cfg.teto_saidas_bytes > 0 && c.saidas_bytes > self.cfg.teto_saidas_bytes
    }

    /// O registro passou do teto (total ou de confirmados) ou `saidas` passou do teto.
    fn precisa_podar(&self, c: &Contadores) -> bool {
        self.precisa_podar_eventos(c) || self.precisa_podar_saidas(c)
    }

    /// M-34 e M-36: tira eventos mais antigos **já confirmados** e saídas mais antigas
    /// em bloco até 75% do respectivo teto (histerese de 25% para evitar uma
    /// transação+fsync de poda a cada gravação). Evento não confirmado não sai por aqui.
    fn podar(&self) -> Res<()> {
        let mut c = self.escrita.lock().expect("trava");
        if self.esta_fechado() || !self.precisa_podar(&c) {
            return Ok(());
        }
        let alvo_total = (self
            .cfg
            .teto_registro_bytes
            .saturating_mul(HISTERESE_PODA_NUM))
            / HISTERESE_PODA_DEN;
        let alvo_confirmados =
            (self.teto_confirmados().saturating_mul(HISTERESE_PODA_NUM)) / HISTERESE_PODA_DEN;
        let alvo_saidas = (self
            .cfg
            .teto_saidas_bytes
            .saturating_mul(HISTERESE_PODA_NUM))
            / HISTERESE_PODA_DEN;
        let copia = c.clone();
        let tx = self
            .com_db(|d| d.begin_write().map_err(erro))
            .map_err(|e| self.falha(e))?;
        let mut t = Transacao {
            tx,
            c: &mut c,
            arm: self,
            gravados: 0,
            estado: true,
            bytes: 0,
            volume: Vec::new(),
        };
        let r = t.drenar_pendentes().and_then(|_| {
            let mut removidos = 0u64;
            if self.precisa_podar_eventos(t.c) {
                removidos += t.podar_eventos_ate(alvo_total, alvo_confirmados)?;
            }
            if self.precisa_podar_saidas(t.c) {
                removidos += t.podar_saidas_ate(alvo_saidas)?;
            }
            t.gravar_contadores().map(|_| removidos)
        });
        match r {
            // Nada confirmado para tirar: desfaz sem `fsync`, e o lote em
            // memória (se havia) volta a esperar o próximo fechamento.
            Ok(0) => {
                let _ = t.tx.abort();
                *c = copia;
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                let _ = t.tx.abort();
                *c = copia;
                return Err(self.falha(e));
            }
        }
        t.tx.set_quick_repair(self.reparo_rapido());
        if let Err(e) = t.tx.commit() {
            *c = copia;
            return Err(self.falha(erro(e)));
        }
        self.depois_do_commit(&mut c, true, 0);
        Ok(())
    }

    /// Leitura que precisa ver o que já foi entregue a `gravar_volume`
    /// (histórico, registro da sessão): grava o lote em memória antes. Sem
    /// lote em memória não faz nada. Se a gravação falhar (disco cheio), a
    /// leitura segue com o que está no arquivo, como antes do lote em
    /// memória: ler não passa a falhar por causa dele.
    fn drenar_para_ler(&self) -> Res<()> {
        let tem = self
            .escrita
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tem_pendentes();
        if tem && let Err(e) = self.escrever(|_| Ok(())) {
            eprintln!("motor: lote em memória não gravou antes da leitura: {e}");
        }
        Ok(())
    }

    /// Eventos com `seq` em `[desde, ...)`, até `limite`, como bytes do envelope.
    pub fn eventos_desde(&self, desde: u64, limite: usize) -> Res<Vec<(u64, Vec<u8>)>> {
        self.drenar_para_ler()?;
        let tx = self.ler()?;
        let ev = tx.open_table(EVENTOS).map_err(erro)?;
        let mut v = Vec::new();
        for r in ev.range(desde..).map_err(erro)? {
            let (k, val) = r.map_err(erro)?;
            v.push((k.value(), val.value().to_vec()));
            if v.len() >= limite {
                break;
            }
        }
        Ok(v)
    }

    /// Como `eventos_desde`, mas só os duráveis (M-31): é o que o envio lê.
    pub fn eventos_duraveis_desde(&self, desde: u64, limite: usize) -> Res<Vec<(u64, Vec<u8>)>> {
        let ate = self.seq_duravel();
        if desde > ate {
            return Ok(Vec::new());
        }
        let tx = self.ler()?;
        let ev = tx.open_table(EVENTOS).map_err(erro)?;
        let mut v = Vec::new();
        for r in ev.range(desde..=ate).map_err(erro)? {
            let (k, val) = r.map_err(erro)?;
            v.push((k.value(), val.value().to_vec()));
            if v.len() >= limite {
                break;
            }
        }
        Ok(v)
    }

    /// Primeiro `seq` ainda guardado.
    pub fn primeiro_seq(&self) -> Res<Option<u64>> {
        let tx = self.ler()?;
        let ev = tx.open_table(EVENTOS).map_err(erro)?;
        Ok(ev.first().map_err(erro)?.map(|(k, _)| k.value()))
    }

    /// Eventos de uma sessão com `seq > desde`, até `limite`. Devolve
    /// também se há mais.
    pub fn eventos_da_sessao(
        &self,
        sessao: &str,
        desde: u64,
        limite: usize,
    ) -> Res<(Vec<Value>, bool)> {
        self.drenar_para_ler()?;
        let tx = self.ler()?;
        let idx = tx.open_table(EV_SESSAO).map_err(erro)?;
        let ev = tx.open_table(EVENTOS).map_err(erro)?;
        let mut v = Vec::new();
        let mut mais = false;
        for r in idx
            .range((sessao, desde.saturating_add(1))..=(sessao, u64::MAX))
            .map_err(erro)?
        {
            let (k, _) = r.map_err(erro)?;
            if v.len() >= limite {
                mais = true;
                break;
            }
            let seq = k.value().1;
            if let Some(b) = ev.get(seq).map_err(erro)?
                && let Ok(j) = serde_json::from_slice::<Value>(b.value())
            {
                v.push(j);
            }
        }
        Ok((v, mais))
    }

    pub fn comando(&self, chave: &str) -> Res<Option<RegistroComando>> {
        let tx = self.ler()?;
        let t = tx.open_table(COMANDOS).map_err(erro)?;
        Ok(t.get(chave)
            .map_err(erro)?
            .and_then(|v| serde_json::from_slice(v.value()).ok()))
    }

    fn ler_sessoes_sem_drenar(&self) -> Res<Vec<Value>> {
        let tx = self.ler()?;
        let t = tx.open_table(SESSOES).map_err(erro)?;
        let mut v = Vec::new();
        for r in t.iter().map_err(erro)? {
            let (_, val) = r.map_err(erro)?;
            if let Ok(j) = serde_json::from_slice(val.value()) {
                v.push(j);
            }
        }
        Ok(v)
    }

    pub fn sessoes(&self) -> Res<Vec<Value>> {
        self.drenar_para_ler()?;
        self.ler_sessoes_sem_drenar()
    }

    pub fn sessao(&self, id: &str) -> Res<Option<Value>> {
        self.drenar_para_ler()?;
        let tx = self.ler()?;
        let t = tx.open_table(SESSOES).map_err(erro)?;
        Ok(t.get(id)
            .map_err(erro)?
            .and_then(|v| serde_json::from_slice(v.value()).ok()))
    }

    pub fn pedido(&self, id: &str) -> Res<Option<Value>> {
        let tx = self.ler()?;
        let t = tx.open_table(PEDIDOS).map_err(erro)?;
        Ok(t.get(id)
            .map_err(erro)?
            .and_then(|v| serde_json::from_slice(v.value()).ok()))
    }

    pub fn pedidos(&self) -> Res<Vec<Value>> {
        let tx = self.ler()?;
        let t = tx.open_table(PEDIDOS).map_err(erro)?;
        let mut v = Vec::new();
        for r in t.iter().map_err(erro)? {
            let (_, val) = r.map_err(erro)?;
            if let Ok(j) = serde_json::from_slice(val.value()) {
                v.push(j);
            }
        }
        Ok(v)
    }

    pub fn pergunta(&self, id: &str) -> Res<Option<Value>> {
        let tx = self.ler()?;
        let t = tx.open_table(PERGUNTAS).map_err(erro)?;
        Ok(t.get(id)
            .map_err(erro)?
            .and_then(|v| serde_json::from_slice(v.value()).ok()))
    }

    pub fn perguntas(&self) -> Res<Vec<Value>> {
        let tx = self.ler()?;
        let t = tx.open_table(PERGUNTAS).map_err(erro)?;
        let mut v = Vec::new();
        for r in t.iter().map_err(erro)? {
            let (_, val) = r.map_err(erro)?;
            if let Ok(j) = serde_json::from_slice(val.value()) {
                v.push(j);
            }
        }
        Ok(v)
    }

    pub fn saida(&self, sessao: &str, chamada: &str) -> Res<Option<String>> {
        let tx = self.ler()?;
        let t = tx.open_table(SAIDAS).map_err(erro)?;
        Ok(t.get((sessao, chamada))
            .map_err(erro)?
            .map(|v| String::from_utf8_lossy(v.value()).into_owned()))
    }

    /// Comandos lembrados por mais que a janela (M-15) são esquecidos; os que
    /// ficaram sem resposta porque o motor caiu ganham um erro guardado.
    pub fn arrumar_comandos(&self) -> Res<()> {
        let limite = agora_ms().saturating_sub(self.cfg.janela_idempotencia.as_millis() as u64);
        self.escrever(|t| {
            let mut tab = t.tx.open_table(COMANDOS).map_err(erro)?;
            let mut mudar = Vec::new();
            for r in tab.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                if let Ok(reg) = serde_json::from_slice::<RegistroComando>(v.value()) {
                    mudar.push((k.value().to_owned(), reg));
                }
            }
            for (k, mut reg) in mudar {
                if reg.hora_ms < limite {
                    tab.remove(k.as_str()).map_err(erro)?;
                } else if reg.resposta.is_none() {
                    reg.resposta = Some(RespostaGuardada {
                        ok: false,
                        resultado: None,
                        erro: Some(contrato::Erro {
                            pode_repetir: false,
                            ..contrato::Erro::novo(
                                contrato::COMANDO_INTERROMPIDO,
                                "O motor reiniciou antes de terminar este comando. Mande de novo com outra chave.",
                            )
                        }),
                    });
                    tab.insert(k.as_str(), serde_json::to_vec(&reg).unwrap().as_slice()).map_err(erro)?;
                }
            }
            Ok(())
        })
    }
}

impl Drop for Armazenamento {
    fn drop(&mut self) {
        if self.esta_fechado() {
            return;
        }
        if let Err(e) = self.fechar_lote() {
            eprintln!("motor: falha ao fechar o último lote: {e}");
        }
    }
}

impl Transacao<'_> {
    fn gravar_contadores(&mut self) -> Res<()> {
        let mut meta = self.tx.open_table(META).map_err(erro)?;
        for (k, v) in [
            ("proximo_seq", self.c.proximo_seq),
            ("confirmado_ate", self.c.confirmado_ate),
            ("bytes_nao_confirmados", self.c.bytes_nao_confirmados),
            ("bytes_total", self.c.bytes_total),
            ("proxima_saida_seq", self.c.proxima_saida_seq),
            ("saidas_bytes", self.c.saidas_bytes),
        ] {
            meta.insert(k, serde_json::to_vec(&v).map_err(erro)?.as_slice())
                .map_err(erro)?;
        }
        Ok(())
    }

    /// Grava o lote em memória (registros de sessão e eventos, em ordem,
    /// com a hora em que chegaram). Devolve se havia algo.
    fn drenar_pendentes(&mut self) -> Res<bool> {
        if !self.c.tem_pendentes() {
            return Ok(false);
        }
        let sessoes = std::mem::take(&mut self.c.pend_sessoes);
        let eventos = std::mem::take(&mut self.c.pend_eventos);
        self.c.pend_bytes = 0;
        for (id, v) in &sessoes {
            self.sessao(id, v)?;
        }
        for (ev, hora) in eventos {
            self.evento_em(ev, hora)?;
        }
        Ok(true)
    }

    /// M-34: tira os eventos mais antigos **já confirmados** até caber em
    /// `alvo_total` e `alvo_confirmados`. Evento não confirmado não sai por aqui.
    /// Devolve quantos saíram.
    fn podar_eventos_ate(&mut self, alvo_total: u64, alvo_confirmados: u64) -> Res<u64> {
        let mut removidos = 0u64;
        let mut ev = self.tx.open_table(EVENTOS).map_err(erro)?;
        let mut idx = self.tx.open_table(EV_SESSAO).map_err(erro)?;
        while self.c.bytes_total > alvo_total
            || self
                .c
                .bytes_total
                .saturating_sub(self.c.bytes_nao_confirmados)
                > alvo_confirmados
        {
            let Some((seq, tam, sessao)) = ev.first().map_err(erro)?.map(|(k, v)| {
                let s = serde_json::from_slice::<Value>(v.value())
                    .ok()
                    .and_then(|j| j["sessao"].as_str().map(str::to_owned));
                (k.value(), v.value().len() as u64, s)
            }) else {
                break;
            };
            if seq > self.c.confirmado_ate {
                break;
            }
            ev.remove(seq).map_err(erro)?;
            if let Some(s) = sessao {
                idx.remove((s.as_str(), seq)).map_err(erro)?;
            }
            self.c.bytes_total = self.c.bytes_total.saturating_sub(tam);
            removidos += 1;
        }
        Ok(removidos)
    }

    /// M-36: tira as saídas mais antigas (FIFO via `SAIDAS_ORDEM`) até `saidas_bytes <= alvo`.
    fn podar_saidas_ate(&mut self, alvo: u64) -> Res<u64> {
        let mut removidos = 0u64;
        let mut ord = self.tx.open_table(SAIDAS_ORDEM).map_err(erro)?;
        let mut saidas = self.tx.open_table(SAIDAS).map_err(erro)?;
        while self.c.saidas_bytes > alvo {
            let Some((seq, sessao, chamada)) = ord
                .first()
                .map_err(erro)?
                .map(|(k, v)| (k.value(), v.value().0.to_owned(), v.value().1.to_owned()))
            else {
                self.c.saidas_bytes = 0;
                break;
            };
            ord.remove(seq).map_err(erro)?;
            if let Some(val) = saidas
                .remove((sessao.as_str(), chamada.as_str()))
                .map_err(erro)?
            {
                self.c.saidas_bytes = self.c.saidas_bytes.saturating_sub(val.value().len() as u64);
                removidos += 1;
            }
        }
        Ok(removidos)
    }

    fn gravar_envelope(&mut self, mut ev: EventoNovo, hora: String) -> Res<u64> {
        let seq = self.c.proximo_seq;
        let mascarado = self.arm.mascara.valor(&mut ev.dados);
        let sinais = if matches!(ev.nome, "mensagem.pedaco" | "no.estado" | "uso" | "plano") {
            Vec::new()
        } else {
            mascara::sinais(&ev.dados)
        };
        let mut env = json!({
            "v": 1, "tipo": "evento", "seq": seq, "epoca": self.c.epoca, "nome": ev.nome,
            "hora": hora, "dados": ev.dados,
        });
        if let Some(s) = &ev.sessao {
            env["sessao"] = json!(s);
        }
        if let Some(t) = &ev.turno {
            env["turno"] = json!(t);
        }
        if !sinais.is_empty() {
            env["sinais_texto"] = Value::Array(sinais);
        }
        if mascarado {
            env["mascarado"] = json!(true);
        }
        let bytes = serde_json::to_vec(&env).map_err(erro)?;
        if !evento_de_volume(ev.nome) {
            self.estado = true;
        } else if let Some(s) = &ev.sessao {
            let pedaco = ev.nome == "mensagem.pedaco";
            let b = if pedaco {
                ev.dados["texto"].as_str().map_or(0, str::len) as u64
            } else {
                0
            };
            self.volume.push((s.clone(), hora.clone(), pedaco, b));
        }
        self.bytes += bytes.len() as u64;
        {
            let mut t = self.tx.open_table(EVENTOS).map_err(erro)?;
            t.insert(seq, bytes.as_slice()).map_err(erro)?;
        }
        if let Some(s) = &ev.sessao {
            let mut idx = self.tx.open_table(EV_SESSAO).map_err(erro)?;
            idx.insert((s.as_str(), seq), ()).map_err(erro)?;
        }
        self.c.proximo_seq += 1;
        self.c.bytes_nao_confirmados += bytes.len() as u64;
        self.c.bytes_total += bytes.len() as u64;
        self.gravados += 1;
        Ok(seq)
    }

    fn fechar_lacuna(&mut self, sessao: &str) -> Res<()> {
        if let Some(l) = self.c.lacunas.remove(sessao) {
            let dados = json!({
                "seq_anterior": l.seq_anterior, "de_hora": l.de_hora, "ate_hora": l.ate_hora,
                "pedacos": l.pedacos, "bytes": l.bytes,
            });
            let mut dados = dados;
            if let Some(m) = l.motivo {
                dados["motivo"] = json!(m);
            }
            self.gravar_envelope(
                EventoNovo::novo("lacuna", Some(sessao), None, dados),
                hora_agora(),
            )?;
        }
        Ok(())
    }

    /// Grava um evento (M-30, M-31, M-38, M-73). No degrau 2 do M-72,
    /// pedaço de texto não é gravado e devolve `None`; antes do próximo
    /// evento gravado da sessão vai um `lacuna`.
    pub fn evento(&mut self, ev: EventoNovo) -> Res<Option<u64>> {
        self.evento_em(ev, hora_agora())
    }

    /// Como `evento`, com a hora em que o evento chegou (lote em memória).
    fn evento_em(&mut self, ev: EventoNovo, hora: String) -> Res<Option<u64>> {
        let degrau = self.arm.retencao_de(self.c).degrau;
        if ev.nome == "mensagem.pedaco" && degrau >= 2 {
            let s = ev.sessao.clone().unwrap_or_default();
            let tam = ev.dados["texto"].as_str().map_or(0, str::len) as u64;
            let ultimo = self.c.proximo_seq - 1;
            let l = self.c.lacunas.entry(s).or_insert_with(|| Lacuna {
                seq_anterior: ultimo,
                de_hora: hora.clone(),
                ate_hora: hora.clone(),
                pedacos: 0,
                bytes: 0,
                motivo: None,
            });
            l.ate_hora = hora;
            l.pedacos += 1;
            l.bytes += tam;
            return Ok(None);
        }
        if let Some(s) = ev.sessao.clone() {
            self.fechar_lacuna(&s)?;
        }
        self.gravar_envelope(ev, hora).map(Some)
    }

    pub fn sessao(&mut self, id: &str, v: &Value) -> Res<()> {
        let mut v = v.clone();
        self.arm.mascara.valor(&mut v);
        let v = &v;
        let mut t = self.tx.open_table(SESSOES).map_err(erro)?;
        t.insert(id, serde_json::to_vec(v).map_err(erro)?.as_slice())
            .map_err(erro)?;
        Ok(())
    }

    pub fn pedido(&mut self, id: &str, v: &Value) -> Res<()> {
        let mut v = v.clone();
        self.arm.mascara.valor(&mut v);
        let v = &v;
        self.estado = true;
        let mut t = self.tx.open_table(PEDIDOS).map_err(erro)?;
        t.insert(id, serde_json::to_vec(v).map_err(erro)?.as_slice())
            .map_err(erro)?;
        Ok(())
    }

    /// CONV-50: persiste pergunta estruturada de formulário (distinta de `PEDIDOS`).
    pub fn pergunta(&mut self, id: &str, v: &Value) -> Res<()> {
        let mut v = v.clone();
        self.arm.mascara.valor(&mut v);
        let v = &v;
        self.estado = true;
        let mut t = self.tx.open_table(PERGUNTAS).map_err(erro)?;
        t.insert(id, serde_json::to_vec(v).map_err(erro)?.as_slice())
            .map_err(erro)?;
        Ok(())
    }

    /// M-15, M-17: comando, chave e resultado fecham o lote na hora.
    pub fn comando(&mut self, chave: &str, r: &RegistroComando) -> Res<()> {
        self.estado = true;
        let mut t = self.tx.open_table(COMANDOS).map_err(erro)?;
        t.insert(chave, serde_json::to_vec(r).map_err(erro)?.as_slice())
            .map_err(erro)?;
        Ok(())
    }

    /// Remove uma chave de comando que falhou com erro transitório repetível sem efeito,
    /// permitindo que a retentativa com a mesma `Idempotency-Key` reexecute.
    pub fn remover_comando(&mut self, chave: &str) -> Res<()> {
        self.estado = true;
        let mut t = self.tx.open_table(COMANDOS).map_err(erro)?;
        t.remove(chave).map_err(erro)?;
        Ok(())
    }

    /// Guarda a saída completa de uma chamada (M-36), já mascarada e cortada
    /// no teto. Mantém índice FIFO em `SAIDAS_ORDEM` e contador `saidas_bytes`.
    pub fn saida(&mut self, sessao: &str, chamada: &str, texto: &str, teto: usize) -> Res<()> {
        let mascarado = self.arm.mascara.texto(texto);
        let t0 = mascarado.as_deref().unwrap_or(texto);
        let mut fim = t0.len().min(teto);
        while !t0.is_char_boundary(fim) {
            fim -= 1;
        }
        let novo_tam = fim as u64;
        let anterior = {
            let mut t = self.tx.open_table(SAIDAS).map_err(erro)?;
            t.insert((sessao, chamada), &t0.as_bytes()[..fim])
                .map_err(erro)?
                .map(|v| v.value().len() as u64)
        };
        match anterior {
            Some(ant_tam) => {
                self.c.saidas_bytes = self
                    .c
                    .saidas_bytes
                    .saturating_sub(ant_tam)
                    .saturating_add(novo_tam);
            }
            None => {
                let seq = self.c.proxima_saida_seq;
                let mut ord = self.tx.open_table(SAIDAS_ORDEM).map_err(erro)?;
                ord.insert(seq, (sessao, chamada)).map_err(erro)?;
                self.c.proxima_saida_seq = seq.saturating_add(1);
                self.c.saidas_bytes = self.c.saidas_bytes.saturating_add(novo_tam);
            }
        }
        Ok(())
    }
}

/// Migração única no boot para bancos criados antes de `SAIDAS_ORDEM`: calcula o total
/// atual em `SAIDAS`, poda o excesso acima de `teto_saidas_bytes` (priorizando remover
/// saídas de sessões já fechadas) e preenche `SAIDAS_ORDEM` em ordem determinística.
fn backfill_saidas_no_boot(tx: &redb::WriteTransaction, teto_saidas_bytes: u64) -> Res<(u64, u64)> {
    let mut saidas = tx.open_table(SAIDAS).map_err(erro)?;
    if saidas.first().map_err(erro)?.is_none() {
        return Ok((1, 0));
    }
    let ativas: HashSet<String> = {
        let sessoes = tx.open_table(SESSOES).map_err(erro)?;
        let mut s = HashSet::new();
        for r in sessoes.iter().map_err(erro)? {
            let (k, v) = r.map_err(erro)?;
            let fechada = serde_json::from_slice::<Value>(v.value())
                .ok()
                .and_then(|j| j["estado"].as_str().map(|e| e == "fechada"))
                .unwrap_or(false);
            if !fechada {
                s.insert(k.value().to_owned());
            }
        }
        s
    };
    // Coleta apenas metadados (sem copiar payloads para RAM).
    let mut entradas: Vec<(bool, String, String, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    for r in saidas.iter().map_err(erro)? {
        let (k, v) = r.map_err(erro)?;
        let (ses, ch) = k.value();
        let tam = v.value().len() as u64;
        total_bytes = total_bytes.saturating_add(tam);
        entradas.push((ativas.contains(ses), ses.to_owned(), ch.to_owned(), tam));
    }
    // Sessões fechadas vêm primeiro (descartadas antes das ativas se exceder o teto).
    entradas.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut removidas = 0u64;
    let mut bytes_removidos = 0u64;
    let mut inicio_mantidas = 0usize;
    if teto_saidas_bytes > 0 && total_bytes > teto_saidas_bytes {
        let alvo = (teto_saidas_bytes.saturating_mul(HISTERESE_PODA_NUM)) / HISTERESE_PODA_DEN;
        let mut restante = total_bytes;
        for (idx, (_, ses, ch, tam)) in entradas.iter().enumerate() {
            if restante <= alvo {
                inicio_mantidas = idx;
                break;
            }
            saidas.remove((ses.as_str(), ch.as_str())).map_err(erro)?;
            restante = restante.saturating_sub(*tam);
            removidas += 1;
            bytes_removidos = bytes_removidos.saturating_add(*tam);
            inicio_mantidas = idx + 1;
        }
        total_bytes = restante;
    }
    drop(saidas);

    let mut ord = tx.open_table(SAIDAS_ORDEM).map_err(erro)?;
    let mut prox_seq = 1u64;
    for (_, ses, ch, _) in &entradas[inicio_mantidas..] {
        ord.insert(prox_seq, (ses.as_str(), ch.as_str()))
            .map_err(erro)?;
        prox_seq = prox_seq.saturating_add(1);
    }
    if removidas > 0 || total_bytes >= 16 * 1024 * 1024 {
        eprintln!(
            "motor: índice de saidas inicializado no boot: removidas {removidas} ({} MiB), mantidas {} ({} MiB)",
            bytes_removidos >> 20,
            entradas.len().saturating_sub(inicio_mantidas),
            total_bytes >> 20
        );
    }
    Ok((prox_seq, total_bytes))
}

/// Fecha uma instância `redb::Database` possivelmente envenenada após erro de E/S
/// (`PreviousIo`) durante manutenção no boot e reabre o arquivo limpo na última
/// transação válida.
fn reabrir_db_limpo(db: Database, arquivo: &Path) -> Res<Database> {
    drop(db);
    Database::open(arquivo).map_err(erro)
}

/// Grava um commit vazio com `set_quick_repair(true)` para manter `ALLOCATOR_STATE_TABLE`
/// quente após reconstrução ou compactação no boot. Se a escrita falhar (ex.: `ENOSPC`/`EIO`),
/// fecha e reabre o arquivo para nunca devolver um `Database` envenenado com `PreviousIo`.
fn garantir_reparo_rapido_ou_reabrir(db: Database, arquivo: &Path) -> Res<Database> {
    let res = (|| -> Res<()> {
        let mut tx = db.begin_write().map_err(erro)?;
        tx.set_quick_repair(true);
        tx.commit().map_err(erro)?;
        Ok(())
    })();
    match res {
        Ok(()) => Ok(db),
        Err(e) => {
            eprintln!(
                "motor: falha ao gravar quick_repair no boot ({e}); reabrindo armazenamento limpo"
            );
            reabrir_db_limpo(db, arquivo)
        }
    }
}

/// Decide no boot se vale reconstruir/compactar `armazenamento.redb` em disco.
/// Considera `c.bytes_nao_confirmados` no teto lógico para que um nó desconectado
/// com backlog grande (até `teto_registro_bytes`, ex.: 600 MiB) não dispare
/// reconstrução inútil a cada reinício enquanto estiver offline.
fn deve_reconstruir_no_boot(tam_disco: u64, c: &Contadores, cfg: &Config) -> bool {
    let teto_eventos_vivo = cfg
        .teto_confirmados_bytes
        .min(cfg.teto_registro_bytes)
        .saturating_add(c.bytes_nao_confirmados)
        .min(cfg.teto_registro_bytes.max(c.bytes_nao_confirmados));
    let teto_logico = teto_eventos_vivo.saturating_add(cfg.teto_saidas_bytes);
    let folga_extra = PISO_COMPACTACAO_BOOT_BYTES.max(teto_logico / 2);
    let limite_folga = teto_logico
        .max(PISO_COMPACTACAO_BOOT_BYTES)
        .saturating_add(folga_extra);
    let bytes_vivos = c.bytes_total.saturating_add(c.saidas_bytes);
    let muito_vazio = tam_disco >= PISO_COMPACTACAO_BOOT_BYTES
        && tam_disco > bytes_vivos.saturating_mul(2).max(128 * 1024 * 1024);
    tam_disco > limite_folga || muito_vazio
}

/// Poda no boot (somente quando o arquivo em disco já está >= 256 MiB) eventos
/// confirmados excedentes, saídas excedentes e comandos expirados antes de avaliar
/// a reconstrução compacta. Em qualquer erro, restaura `c` para o estado anterior.
fn podar_no_boot_se_grande(db: &Database, c: &mut Contadores, cfg: &Config) -> Res<()> {
    let teto_conf = cfg.teto_confirmados_bytes.min(cfg.teto_registro_bytes);
    let confirmados = c.bytes_total.saturating_sub(c.bytes_nao_confirmados);
    let podar_ev =
        confirmados > 0 && (c.bytes_total > cfg.teto_registro_bytes || confirmados > teto_conf);
    let podar_sd = cfg.teto_saidas_bytes > 0 && c.saidas_bytes > cfg.teto_saidas_bytes;
    let limite_cmd = agora_ms().saturating_sub(cfg.janela_idempotencia.as_millis() as u64);

    let copia = c.clone();
    let res = (|| -> Res<(u64, u64, u64)> {
        let mut tx = db.begin_write().map_err(erro)?;
        let mut removidos_ev = 0u64;
        let mut removidos_sd = 0u64;
        let mut removidos_cmd = 0u64;

        if podar_ev {
            let alvo_total =
                (cfg.teto_registro_bytes.saturating_mul(HISTERESE_PODA_NUM)) / HISTERESE_PODA_DEN;
            let alvo_conf = (teto_conf.saturating_mul(HISTERESE_PODA_NUM)) / HISTERESE_PODA_DEN;
            let mut ev = tx.open_table(EVENTOS).map_err(erro)?;
            let mut idx = tx.open_table(EV_SESSAO).map_err(erro)?;
            while c.bytes_total > alvo_total
                || c.bytes_total.saturating_sub(c.bytes_nao_confirmados) > alvo_conf
            {
                let Some((seq, tam, sessao)) = ev.first().map_err(erro)?.map(|(k, v)| {
                    let s = serde_json::from_slice::<Value>(v.value())
                        .ok()
                        .and_then(|j| j["sessao"].as_str().map(str::to_owned));
                    (k.value(), v.value().len() as u64, s)
                }) else {
                    break;
                };
                if seq > c.confirmado_ate {
                    break;
                }
                ev.remove(seq).map_err(erro)?;
                if let Some(s) = sessao {
                    idx.remove((s.as_str(), seq)).map_err(erro)?;
                }
                c.bytes_total = c.bytes_total.saturating_sub(tam);
                removidos_ev += 1;
            }
        }

        if podar_sd {
            let alvo_sd =
                (cfg.teto_saidas_bytes.saturating_mul(HISTERESE_PODA_NUM)) / HISTERESE_PODA_DEN;
            let mut ord = tx.open_table(SAIDAS_ORDEM).map_err(erro)?;
            let mut saidas = tx.open_table(SAIDAS).map_err(erro)?;
            while c.saidas_bytes > alvo_sd {
                let Some((seq, sessao, chamada)) = ord
                    .first()
                    .map_err(erro)?
                    .map(|(k, v)| (k.value(), v.value().0.to_owned(), v.value().1.to_owned()))
                else {
                    c.saidas_bytes = 0;
                    break;
                };
                ord.remove(seq).map_err(erro)?;
                if let Some(val) = saidas
                    .remove((sessao.as_str(), chamada.as_str()))
                    .map_err(erro)?
                {
                    c.saidas_bytes = c.saidas_bytes.saturating_sub(val.value().len() as u64);
                    removidos_sd += 1;
                }
            }
        }

        {
            let mut tab = tx.open_table(COMANDOS).map_err(erro)?;
            let mut expirados = Vec::new();
            for r in tab.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                if let Ok(reg) = serde_json::from_slice::<RegistroComando>(v.value())
                    && reg.hora_ms < limite_cmd
                {
                    expirados.push(k.value().to_owned());
                }
            }
            for k in expirados {
                tab.remove(k.as_str()).map_err(erro)?;
                removidos_cmd += 1;
            }
        }

        if removidos_ev == 0 && removidos_sd == 0 && removidos_cmd == 0 {
            let _ = tx.abort();
            return Ok((0, 0, 0));
        }

        {
            let mut meta = tx.open_table(META).map_err(erro)?;
            for (k, v) in [
                ("proximo_seq", c.proximo_seq),
                ("confirmado_ate", c.confirmado_ate),
                ("bytes_nao_confirmados", c.bytes_nao_confirmados),
                ("bytes_total", c.bytes_total),
                ("proxima_saida_seq", c.proxima_saida_seq),
                ("saidas_bytes", c.saidas_bytes),
            ] {
                meta.insert(k, serde_json::to_vec(&v).map_err(erro)?.as_slice())
                    .map_err(erro)?;
            }
        }
        tx.set_quick_repair(true);
        tx.commit().map_err(erro)?;
        Ok((removidos_ev, removidos_sd, removidos_cmd))
    })();

    match res {
        Ok((0, 0, 0)) => Ok(()),
        Ok((removidos_ev, removidos_sd, removidos_cmd)) => {
            eprintln!(
                "motor: poda no boot concluída: eventos={removidos_ev}, saidas={removidos_sd}, comandos={removidos_cmd} (vivos: eventos={} MiB, saidas={} MiB)",
                c.bytes_total >> 20,
                c.saidas_bytes >> 20
            );
            Ok(())
        }
        Err(e) => {
            *c = copia;
            Err(e)
        }
    }
}

/// Reconstrói `armazenamento.redb` copiando apenas os registros vivos de todas as
/// 9 tabelas para um arquivo temporário `0600` e trocando-o atomicamente com `rename`.
/// Muito mais rápido que `redb::compact(Balanced)` em arquivos multi-GiB fragmentados
/// (segundos em vez de >10 minutos) e à prova de queda antes do `rename`.
fn reconstruir_compacto_no_boot(
    db: Database,
    arquivo: &Path,
    tam_disco: u64,
    bytes_vivos: u64,
) -> Res<(Database, Option<u64>)> {
    let minimo_livre = bytes_vivos
        .saturating_mul(2)
        .saturating_add(128 * 1024 * 1024);
    if let Some(livre) = espaco_livre(arquivo)
        && livre < minimo_livre
    {
        eprintln!(
            "motor: reconstrução compacta pulada por pouco espaço livre ({} MiB livres < {} MiB necessários)",
            livre >> 20,
            minimo_livre >> 20
        );
        return Ok((db, None));
    }

    let t0 = std::time::Instant::now();
    let tmp = arquivo.with_file_name("armazenamento.redb.reconstruir");
    let _ = std::fs::remove_file(&tmp);

    let copia = (|| -> Res<()> {
        drop(caminhos::abrir_privado(&tmp).map_err(erro)?);
        let novo = Database::create(&tmp).map_err(erro)?;
        let rtx = db.begin_read().map_err(erro)?;
        let mut wtx = novo.begin_write().map_err(erro)?;

        for def in [META, COMANDOS, SESSOES, PEDIDOS, PERGUNTAS] {
            let src = rtx.open_table(def).map_err(erro)?;
            let mut dst = wtx.open_table(def).map_err(erro)?;
            for r in src.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                dst.insert(k.value(), v.value()).map_err(erro)?;
            }
        }
        {
            let src = rtx.open_table(EVENTOS).map_err(erro)?;
            let mut dst = wtx.open_table(EVENTOS).map_err(erro)?;
            for r in src.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                dst.insert(k.value(), v.value()).map_err(erro)?;
            }
        }
        {
            let src = rtx.open_table(EV_SESSAO).map_err(erro)?;
            let mut dst = wtx.open_table(EV_SESSAO).map_err(erro)?;
            for r in src.iter().map_err(erro)? {
                let (k, _) = r.map_err(erro)?;
                dst.insert(k.value(), ()).map_err(erro)?;
            }
        }
        {
            let src = rtx.open_table(SAIDAS).map_err(erro)?;
            let mut dst = wtx.open_table(SAIDAS).map_err(erro)?;
            for r in src.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                dst.insert(k.value(), v.value()).map_err(erro)?;
            }
        }
        {
            let src = rtx.open_table(SAIDAS_ORDEM).map_err(erro)?;
            let mut dst = wtx.open_table(SAIDAS_ORDEM).map_err(erro)?;
            for r in src.iter().map_err(erro)? {
                let (k, v) = r.map_err(erro)?;
                dst.insert(k.value(), v.value()).map_err(erro)?;
            }
        }

        drop(rtx);
        wtx.set_quick_repair(true);
        wtx.commit().map_err(erro)?;
        novo.close().map_err(erro)?;
        File::open(&tmp).and_then(|f| f.sync_all()).map_err(erro)?;
        Ok(())
    })();

    if let Err(e) = copia {
        let _ = std::fs::remove_file(&tmp);
        eprintln!(
            "motor: reconstrução compacta de armazenamento.redb falhou antes da troca ({e}); reabrindo arquivo original"
        );
        let reaberto = reabrir_db_limpo(db, arquivo)?;
        return Ok((reaberto, None));
    }

    if let Err(e) = db.close() {
        let _ = std::fs::remove_file(&tmp);
        eprintln!(
            "motor: falha ao fechar armazenamento.redb para troca compacta ({e}); reabrindo original"
        );
        let reaberto = Database::open(arquivo).map_err(erro)?;
        return Ok((reaberto, None));
    }

    if let Err(e) = std::fs::rename(&tmp, arquivo) {
        let _ = std::fs::remove_file(&tmp);
        eprintln!("motor: falha ao renomear arquivo reconstruído ({e}); reabrindo original");
        let reaberto = Database::open(arquivo).map_err(erro)?;
        return Ok((reaberto, None));
    }

    if let Some(dir) = arquivo.parent()
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }

    let db_novo = Database::open(arquivo).map_err(erro)?;
    // Garante tabela de reparo rápido quente na nova instância aberta sem risco
    // de devolver um `Database` envenenado caso o commit falhe por E/S.
    let db_novo = garantir_reparo_rapido_ou_reabrir(db_novo, arquivo)?;
    let novo_tam = std::fs::metadata(arquivo)
        .map(|m| m.len())
        .unwrap_or(tam_disco);
    eprintln!(
        "motor: armazenamento.redb reconstruído compacto no boot em {}ms: {} MiB -> {} MiB",
        t0.elapsed().as_millis(),
        tam_disco >> 20,
        novo_tam >> 20
    );
    Ok((db_novo, Some(novo_tam)))
}

fn compactar_no_boot(
    mut db: Database,
    arquivo: &Path,
    tam_disco: u64,
) -> Res<(Database, Option<bool>, u64)> {
    let mut tam_final = tam_disco;
    let mut erro_cheio = false;
    let resultado = match db.compact(redb::CompactionMode::Balanced) {
        Ok(true) => {
            let novo_tam = std::fs::metadata(arquivo)
                .map(|m| m.len())
                .unwrap_or(tam_disco);
            tam_final = novo_tam;
            eprintln!(
                "motor: armazenamento.redb compactado no boot: {} MiB -> {} MiB",
                tam_disco >> 20,
                novo_tam >> 20
            );
            Some(true)
        }
        Ok(false) => Some(false),
        Err(e) => {
            let ea = erro(&e);
            erro_cheio = ea.cheio;
            eprintln!(
                "motor: compactação de armazenamento.redb ignorada ({}); reabrindo armazenamento limpo",
                ea.msg
            );
            db = reabrir_db_limpo(db, arquivo)?;
            None
        }
    };
    // No redb 5.0.0, `compact()` sempre começa com `drain_pending_free_pages()`
    // em um commit durável sem `quick_repair`, apagando `ALLOCATOR_STATE_TABLE`
    // mesmo quando devolve `Ok(false)` ou falha após esse primeiro commit.
    // Regravamos um commit rápido fora do `Ok(true)` para que um SIGKILL logo
    // após o boot não force reparo completo (reabrindo limpo se o commit falhar).
    if !erro_cheio {
        db = garantir_reparo_rapido_ou_reabrir(db, arquivo)?;
    }
    Ok((db, resultado, tam_final))
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn pastas(nome: &str) -> (PathBuf, Pastas) {
        let raiz = std::env::temp_dir().join(format!("motor-arm-{}-{}", nome, std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        (raiz, p)
    }

    fn cfg(d1: u64, d2: u64) -> Config {
        let mut c = Config::carregar(std::path::Path::new("/nao/existe"));
        c.degrau1_eventos = d1;
        c.degrau2_eventos = d2;
        c
    }

    fn pedaco(s: &str, t: &str) -> EventoNovo {
        EventoNovo::novo(
            "mensagem.pedaco",
            Some(s),
            Some("t1"),
            json!({"de": "agente", "texto": t}),
        )
    }

    #[test]
    fn permissoes_e_um_escritor_so() {
        let (raiz, p) = pastas("perm");
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).unwrap();
        let modo = |f: &std::path::Path| std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo(&p.armazenamento()), 0o600);
        assert_eq!(modo(&p.dados), 0o700);
        assert!(Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).is_err());
        drop(a);
        assert!(Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).is_ok());
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn sequencia_mascara_confirmacao_e_reabertura() {
        let (raiz, p) = pastas("seq");
        let m = Arc::new(Mascara::nova());
        m.registrar("segredo-exato-123456");
        let a = Armazenamento::abrir(&p, m.clone(), cfg(100, 300)).unwrap();
        a.escrever(|t| {
            t.evento(pedaco("s1", "um segredo-exato-123456"))?;
            t.evento(pedaco("s2", "dois"))?;
            t.evento(pedaco("s1", "três"))
        })
        .unwrap();
        let ev = a.eventos_desde(1, 10).unwrap();
        assert_eq!(ev.iter().map(|e| e.0).collect::<Vec<_>>(), [1, 2, 3]);
        let j: Value = serde_json::from_slice(&ev[0].1).unwrap();
        assert_eq!(j["dados"]["texto"], "um [mascarado:credencial]");
        assert_eq!(j["mascarado"], true);
        let (s1, mais) = a.eventos_da_sessao("s1", 0, 10).unwrap();
        assert_eq!(s1.len(), 2);
        assert!(!mais);
        assert_eq!(a.retencao().nao_confirmados, 3);
        a.confirmar(2).unwrap();
        assert_eq!(a.retencao().nao_confirmados, 1);
        let epoca = a.epoca();
        drop(a);
        let a = Armazenamento::abrir(&p, m, cfg(100, 300)).unwrap();
        assert_eq!(a.epoca(), epoca);
        assert_eq!(a.ultimo_seq(), 3);
        assert_eq!(a.confirmado_ate(), 2);
        // Transação que falha não deixa nada nem gasta seq.
        let r: Res<()> = a.escrever(|t| {
            t.evento(pedaco("s1", "x"))?;
            Err(ErroArm {
                cheio: true,
                msg: "simulado".into(),
            })
        });
        assert!(r.is_err());
        assert_eq!(a.ultimo_seq(), 3);
        a.escrever(|t| t.evento(pedaco("s1", "y"))).unwrap();
        assert_eq!(a.ultimo_seq(), 4);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    /// Revisão (rodada 2): o lote aberto, sem `fsync`, que a reabertura
    /// por disco cheio pode ter descartado não vira durável, e um fechamento
    /// seguinte não o declara durável por engano.
    #[test]
    fn reabertura_marca_o_lote_perdido_e_nao_o_publica_como_duravel() {
        let (raiz, p) = pastas("perdidas");
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).unwrap();
        let rx = a.observar_duravel();
        let estado =
            || EventoNovo::novo("sessao.estado", Some("s"), None, json!({"estado": "livre"}));
        // Evento de estado: fecha o lote na hora, durável.
        a.escrever(|t| t.evento(estado())).unwrap();
        let g1 = a.geracao_atual();
        assert_eq!(*rx.borrow(), g1);

        // Lote aberto: dois pedaços sem `fsync`.
        a.escrever(|t| t.evento(pedaco("s", "um"))).unwrap();
        a.escrever(|t| t.evento(pedaco("s", "dois"))).unwrap();
        let g3 = a.geracao_atual();
        assert_eq!(g3, g1 + 2);
        assert_eq!(*rx.borrow(), g1, "lote aberto não é durável");

        // A reabertura (disco cheio) não publica o lote que pode ter se perdido.
        a.reabrir().unwrap();
        assert_eq!(*rx.borrow(), g1, "reabrir publicou geração perdida");
        assert!(
            !a.geracao_perdida_em(0, g1),
            "a geração durável não se perdeu"
        );
        assert!(a.geracao_perdida_em(g1, g1 + 1) && a.geracao_perdida_em(g3 - 1, g3));

        // Reabrir de novo, com o lote vazio, não muda a faixa nem publica.
        a.reabrir().unwrap();
        assert_eq!(*rx.borrow(), g1);
        assert!(a.geracao_perdida_em(g1, g3) && !a.geracao_perdida_em(g3, g3 + 1));

        // O fechamento seguinte passa da faixa e publica a geração nova, que é
        // durável de verdade; a perdida continua perdida. Uma janela que começou
        // antes da reabertura e terminou depois dela também conta como perdida
        // (gravação, reabertura noutra thread, gravação de outra sessão).
        a.escrever(|t| t.evento(estado())).unwrap();
        let g4 = a.geracao_atual();
        assert_eq!(*rx.borrow(), g4);
        assert!(a.geracao_perdida_em(g3 - 1, g3) && !a.geracao_perdida_em(g3, g4));
        assert!(a.geracao_perdida_em(g1, g4));
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn degraus_e_lacuna() {
        let (raiz, p) = pastas("degraus");
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(3, 5)).unwrap();
        for i in 0..3 {
            a.escrever(|t| t.evento(pedaco("s", &format!("p{i}"))))
                .unwrap();
        }
        assert_eq!(a.retencao().degrau, 1);
        for i in 3..5 {
            a.escrever(|t| t.evento(pedaco("s", &format!("p{i}"))))
                .unwrap();
        }
        assert_eq!(a.retencao().degrau, 2);
        // Pedaços não são gravados nem ganham seq.
        for i in 5..9 {
            assert_eq!(
                a.escrever(|t| t.evento(pedaco("s", &format!("p{i}"))))
                    .unwrap(),
                None
            );
        }
        assert_eq!(a.ultimo_seq(), 5);
        // Evento de estado é gravado, com a lacuna antes.
        let fim = EventoNovo::novo(
            "turno.fim",
            Some("s"),
            Some("t1"),
            json!({"turno": "t1", "motivo": "fim"}),
        );
        assert_eq!(a.escrever(|t| t.evento(fim)).unwrap(), Some(7));
        let ev = a.eventos_desde(6, 10).unwrap();
        let l: Value = serde_json::from_slice(&ev[0].1).unwrap();
        assert_eq!(l["nome"], "lacuna");
        assert_eq!(l["dados"]["seq_anterior"], 5);
        assert_eq!(l["dados"]["pedacos"], 4);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    /// Vazão da gravação em lote (entrega 8): 4 fios gravam pedaços com o
    /// registro da sessão, como o ator da sessão, e um fio fecha o lote a
    /// cada `PRAZO_LOTE`. `cargo test --release --lib -- --ignored vazao --nocapture`.
    #[test]
    #[ignore]
    fn vazao_da_gravacao_em_lote() {
        let (raiz, p) = pastas("vazao");
        let a = Arc::new(
            Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(1_000_000, 2_000_000)).unwrap(),
        );
        let fim = Arc::new(AtomicBool::new(false));
        let fechador = {
            let (a, fim) = (a.clone(), fim.clone());
            std::thread::spawn(move || {
                let mut n = 0u32;
                while !fim.load(Ordering::SeqCst) {
                    std::thread::sleep(PRAZO_LOTE);
                    a.fechar_lote().unwrap();
                    n += 1;
                }
                n
            })
        };
        let registro = json!({"sessao": "s", "estado": "rodando", "fila": [], "pasta": "/tmp/projeto", "agente": "falso"});
        let t0 = std::time::Instant::now();
        let fios: Vec<_> = (0..4)
            .map(|f| {
                let (a, registro) = (a.clone(), registro.clone());
                std::thread::spawn(move || {
                    let s = format!("s{f}");
                    for i in 0..2500 {
                        a.escrever(|t| {
                            t.sessao(&s, &registro)?;
                            t.evento(pedaco(
                                &s,
                                &format!("pedaço {i} com um texto de tamanho médio"),
                            ))
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for f in fios {
            f.join().unwrap();
        }
        let dt = t0.elapsed();
        fim.store(true, Ordering::SeqCst);
        let lotes = fechador.join().unwrap();
        a.fechar_lote().unwrap();
        assert_eq!(a.seq_duravel(), 10_000);
        eprintln!(
            "vazão: 10000 gravações em {:.2} s ({:.0}/s), {lotes} lotes fechados pelo prazo",
            dt.as_secs_f64(),
            10_000.0 / dt.as_secs_f64()
        );
        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn comandos_e_janela() {
        let (raiz, p) = pastas("cmd");
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).unwrap();
        let reg = RegistroComando {
            nome: "sessao.enviar".into(),
            conteudo: "x".into(),
            hora_ms: agora_ms(),
            resposta: None,
        };
        a.escrever(|t| t.comando("chave-0123456789abcdef", &reg))
            .unwrap();
        let velho = RegistroComando { hora_ms: 1, ..reg };
        a.escrever(|t| t.comando("chave-velha-0123456789", &velho))
            .unwrap();
        a.arrumar_comandos().unwrap();
        assert!(a.comando("chave-velha-0123456789").unwrap().is_none());
        let r = a.comando("chave-0123456789abcdef").unwrap().unwrap();
        assert_eq!(
            r.resposta.unwrap().erro.unwrap().codigo,
            "comando.interrompido"
        );
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn corrompido_isola_e_abre_com_nova_epoca() {
        let (raiz, p) = pastas("corrompido");
        p.preparar().unwrap();
        std::fs::write(p.armazenamento(), vec![0xDE_u8; 64 * 1024]).unwrap();
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).unwrap();
        assert!(!a.epoca().is_empty());
        let quarentenas: Vec<_> = std::fs::read_dir(&p.dados)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("armazenamento.redb.corrompido-")
            })
            .collect();
        assert_eq!(
            quarentenas.len(),
            1,
            "arquivo corrompido deve ficar isolado em backup"
        );
        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    /// Streaming só com eventos de volume: quem os grava é `fechar_lote`, e
    /// o teto do registro vale ali também.
    #[test]
    fn fechar_lote_poda_quando_o_lote_em_memoria_passa_do_teto() {
        let (raiz, p) = pastas("poda_lote_memoria");
        let mut c = cfg(10_000, 50_000);
        c.teto_registro_bytes = 20_000;
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c).unwrap();
        let corpo = "x".repeat(800);
        let volume = |n: usize| {
            for _ in 0..n {
                a.gravar_volume(None, vec![pedaco("s1", &corpo)]).unwrap();
            }
            a.fechar_lote().unwrap();
        };
        volume(15);
        a.confirmar(a.ultimo_seq()).unwrap();
        assert_eq!(a.primeiro_seq().unwrap(), Some(1));
        volume(10);
        let bytes = a.escrita.lock().unwrap().bytes_total;
        assert!(bytes <= 15_000, "esperava <= 75% do teto, veio {bytes}");
        // Só saíram eventos confirmados; os novos seguem todos lá.
        assert_eq!(a.ultimo_seq(), 25);
        let primeiro = a.primeiro_seq().unwrap().unwrap();
        assert!((2..=16).contains(&primeiro), "primeiro seq {primeiro}");
        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn poda_usa_histerese_sem_fsync_em_cada_evento() {
        let (raiz, p) = pastas("histerese_poda");
        let mut c = cfg(10_000, 50_000);
        c.teto_registro_bytes = 20_000;
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c).unwrap();
        let corpo = "x".repeat(800);

        // Preenche até ~18 KiB (abaixo do teto) e confirma tudo.
        for _ in 0..18 {
            a.escrever(|t| t.evento(pedaco("s1", &corpo))).unwrap();
        }
        a.fechar_lote().unwrap();
        let ult = a.ultimo_seq();
        a.confirmar(ult).unwrap();

        // Grava eventos de volume até cruzar o teto de 20 KiB: a poda baixa de uma vez para <= 75% (15 KiB).
        let duravel_antes = *a.observar_duravel().borrow();
        let mut cruzou = false;
        for _ in 0..10 {
            a.escrever(|t| t.evento(pedaco("s1", &corpo))).unwrap();
            if *a.observar_duravel().borrow() > duravel_antes {
                cruzou = true;
                break;
            }
        }
        assert!(cruzou, "deveria ter disparado poda ao ultrapassar o teto");
        let bytes_pos_poda = a.escrita.lock().unwrap().bytes_total;
        assert!(
            bytes_pos_poda <= 15_000,
            "esperava histerese <= 15 KiB logo após poda, veio {bytes_pos_poda}"
        );
        let duravel_apos_poda = *a.observar_duravel().borrow();

        // Próximas 3 gravações de volume NÃO podem disparar nova poda (nem fsync imediato).
        for _ in 0..3 {
            a.escrever(|t| t.evento(pedaco("s1", &corpo))).unwrap();
        }
        let duravel_depois = *a.observar_duravel().borrow();
        assert_eq!(
            duravel_apos_poda, duravel_depois,
            "histerese deve impedir poda+fsync imediato nas gravações seguintes"
        );

        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn reparo_rapido_ativo_por_padrao_e_alternavel() {
        let (raiz, p) = pastas("reparo_rapido_flag");
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg(100, 300)).unwrap();
        assert!(a.reparo_rapido(), "reparo rápido deve começar ligado");
        assert!(!a.reparou_na_abertura(), "banco novo não exige reparo");
        a.definir_reparo_rapido(false);
        assert!(!a.reparo_rapido());
        a.definir_reparo_rapido(true);
        assert!(a.reparo_rapido());
        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn encerrar_grava_lote_le_sessoes_fecha_db_e_recusa_sem_marcar_cheio() {
        let (raiz, p) = pastas("encerrar");
        let m = Arc::new(Mascara::nova());
        let a = Armazenamento::abrir(&p, m.clone(), cfg(100, 300)).unwrap();
        let reg1 = json!({"sessao": "s1", "estado": "rodando", "pid": null});
        a.escrever(|t| {
            t.sessao("s1", &reg1)?;
            t.evento(EventoNovo::novo(
                "turno.inicio",
                Some("s1"),
                Some("t1"),
                json!({"turno": "t1"}),
            ))
        })
        .unwrap();
        a.confirmar(1).unwrap();
        // Lote em memória ainda não gravado em disco.
        let reg2 = json!({"sessao": "s2", "estado": "rodando", "pid": null});
        a.gravar_volume(Some(("s2", &reg2)), vec![pedaco("s2", "em-memoria-1")])
            .unwrap();
        a.gravar_volume(None, vec![pedaco("s2", "em-memoria-2")])
            .unwrap();

        let saida = a.encerrar();
        assert!(
            saida.erro_lote.is_none(),
            "erro_lote: {:?}",
            saida.erro_lote
        );
        assert!(
            saida.erro_fechar.is_none(),
            "erro_fechar: {:?}",
            saida.erro_fechar
        );
        assert!(a.esta_fechado());
        assert!(!a.esta_cheio());
        let ids: Vec<&str> = saida
            .sessoes
            .iter()
            .filter_map(|s| s["sessao"].as_str())
            .collect();
        assert!(
            ids.contains(&"s1") && ids.contains(&"s2"),
            "sessoes: {ids:?}"
        );

        // Operações após encerrar falham sem marcar disco cheio.
        let e1 = a
            .escrever(|t| t.evento(pedaco("s1", "depois")))
            .unwrap_err();
        assert!(!e1.cheio, "não deve marcar disco cheio: {e1:?}");
        let e2 = a
            .gravar_volume(None, vec![pedaco("s1", "depois2")])
            .unwrap_err();
        assert!(!e2.cheio, "não deve marcar disco cheio: {e2:?}");
        let e3 = a.reabrir().unwrap_err();
        assert!(!e3.cheio);
        assert!(!a.esta_cheio());
        // Idempotente.
        let saida2 = a.encerrar();
        assert!(saida2.sessoes.is_empty());
        drop(a);

        // Reabre limpo, sem reparo, com tudo o que estava no lote em memória.
        let b = Armazenamento::abrir(&p, m, cfg(100, 300)).unwrap();
        assert!(
            !b.reparou_na_abertura(),
            "fechamento limpo não pode disparar reparo"
        );
        assert_eq!(b.ultimo_seq(), 3);
        assert_eq!(b.confirmado_ate(), 1);
        let (evs_s2, _) = b.eventos_da_sessao("s2", 0, 10).unwrap();
        let textos: Vec<&str> = evs_s2
            .iter()
            .filter_map(|e| e["dados"]["texto"].as_str())
            .collect();
        assert_eq!(textos, vec!["em-memoria-1", "em-memoria-2"]);
        drop(b);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn encerrar_nao_executa_poda_na_saida() {
        let (raiz, p) = pastas("encerrar_sem_poda");
        let mut c = cfg(10_000, 50_000);
        c.teto_registro_bytes = 20_000;
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c.clone()).unwrap();
        let corpo = "x".repeat(800);
        for _ in 0..15 {
            a.gravar_volume(None, vec![pedaco("s1", &corpo)]).unwrap();
        }
        a.fechar_lote().unwrap();
        a.confirmar(a.ultimo_seq()).unwrap();
        // Empurra acima do teto só no lote em memória e encerra: não pode gastar tempo podando.
        for _ in 0..10 {
            a.gravar_volume(None, vec![pedaco("s1", &corpo)]).unwrap();
        }
        let saida = a.encerrar();
        assert!(saida.erro_lote.is_none());
        assert!(saida.erro_fechar.is_none());
        drop(a);

        let b = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c).unwrap();
        assert!(!b.reparou_na_abertura());
        assert_eq!(b.ultimo_seq(), 25);
        assert_eq!(
            b.primeiro_seq().unwrap(),
            Some(1),
            "encerrar() não deve podar eventos durante o SIGTERM"
        );
        drop(b);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn compactacao_boot_ok_false_preserva_reparo_rapido() {
        let (raiz, p) = pastas("compact_ok_false");
        std::fs::create_dir_all(&p.dados).unwrap();
        let arquivo = p.armazenamento();
        let mut db = Database::create(&arquivo).unwrap();
        // Grava alguns dados e compacta até estabilizar para garantir que a próxima
        // chamada a `db.compact(Balanced)` devolva `Ok(false)` (nenhuma página movida).
        {
            let mut tx = db.begin_write().unwrap();
            {
                let mut t = tx.open_table(META).unwrap();
                for i in 0..32u32 {
                    let k = format!("k-{i:02}");
                    let v = format!("valor-{i:02}-{}", "x".repeat(2048));
                    t.insert(k.as_str(), v.as_bytes()).unwrap();
                }
            }
            tx.set_quick_repair(true);
            tx.commit().unwrap();
        }
        while matches!(db.compact(redb::CompactionMode::Balanced), Ok(true)) {}
        // Simula o estado de `Armazenamento::abrir` imediatamente antes da compactação
        // no boot: o commit inicial já gravou com `set_quick_repair(true)`.
        {
            let mut tx = db.begin_write().unwrap();
            tx.set_quick_repair(true);
            tx.commit().unwrap();
        }
        let tam = std::fs::metadata(&arquivo).unwrap().len();
        let (db, compactou, _) = compactar_no_boot(db, &arquivo, tam).unwrap();
        assert_eq!(
            compactou,
            Some(false),
            "o teste precisa exercitar o ramo Ok(false) do db.compact()"
        );

        // Snapshot do arquivo ainda aberto (sem close/drop): tem `recovery_required=true`,
        // equivalente exato ao estado em disco após um SIGKILL logo depois do boot.
        let copia = p.dados.join("snapshot-sigkill.redb");
        std::fs::copy(&arquivo, &copia).unwrap();
        drop(db);

        let reparou = Arc::new(AtomicBool::new(false));
        let reparou_cb = reparou.clone();
        let db2 = Database::builder()
            .set_repair_callback(move |_| {
                reparou_cb.store(true, Ordering::SeqCst);
            })
            .open(&copia)
            .unwrap();
        drop(db2);
        assert!(
            !reparou.load(Ordering::SeqCst),
            "SIGKILL após compact() == Ok(false) não pode exigir reparo completo"
        );
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn confirmar_nao_dispara_lote_rapido_de_streaming() {
        let (raiz, p) = pastas("confirmar_lote");
        let m = Arc::new(Mascara::nova());
        let a = Armazenamento::abrir(&p, m.clone(), cfg(100, 300)).unwrap();

        let estado = || {
            EventoNovo::novo(
                "turno.inicio",
                Some("s1"),
                Some("t1"),
                json!({"turno": "t1"}),
            )
        };
        a.escrever(|t| t.evento(estado())).unwrap();
        let g1 = a.geracao_atual();
        assert!(a.lote_desde().is_none());

        // ACK do servidor não abre lote de 250 ms; só marca confirmação suja em memória.
        a.confirmar(1).unwrap();
        assert_eq!(a.confirmado_ate(), 1);
        assert_eq!(a.geracao_atual(), g1);
        assert!(
            a.lote_desde().is_none(),
            "confirmar() não deve disparar lote imediato de streaming"
        );

        // Quando vence PRAZO_LOTE_CONFIRMACAO de ociosidade, lote_desde() acorda fechar_lote.
        {
            let mut c = a.escrita.lock().unwrap();
            c.confirmado_sujo_desde = Some(
                std::time::Instant::now()
                    .checked_sub(PRAZO_LOTE_CONFIRMACAO + std::time::Duration::from_millis(10))
                    .unwrap(),
            );
        }
        assert!(a.lote_desde().is_some());
        a.fechar_lote().unwrap();
        assert!(a.lote_desde().is_none());

        // Em atividade, confirmar() pega carona na próxima transação sem commit próprio.
        a.escrever(|t| t.evento(estado())).unwrap();
        a.confirmar(2).unwrap();
        assert!(a.escrita.lock().unwrap().confirmado_sujo_desde.is_some());
        a.escrever(|t| t.evento(estado())).unwrap();
        assert!(
            a.escrita.lock().unwrap().confirmado_sujo_desde.is_none(),
            "próxima transação deve persistir confirmado_ate e limpar marca suja"
        );

        drop(a);
        let b = Armazenamento::abrir(&p, m, cfg(100, 300)).unwrap();
        assert_eq!(b.confirmado_ate(), 2);
        drop(b);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn poda_saidas_respeita_teto_com_histerese() {
        let (raiz, p) = pastas("poda_saidas");
        let mut c = cfg(10_000, 50_000);
        c.teto_saidas_bytes = 20_000;
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c.clone()).unwrap();
        let corpo = "S".repeat(1_000);

        for i in 0..18u32 {
            a.escrever(|t| t.saida("s1", &format!("c{i:02}"), &corpo, corpo.len()))
                .unwrap();
        }
        assert_eq!(a.escrita.lock().unwrap().saidas_bytes, 18_000);
        assert!(a.saida("s1", "c00").unwrap().is_some());

        // Ultrapassar 20 KiB no 21º item (c20) dispara poda FIFO até <= 75% (15 KiB).
        for i in 18..=20u32 {
            a.escrever(|t| t.saida("s1", &format!("c{i:02}"), &corpo, corpo.len()))
                .unwrap();
        }
        let bytes = a.escrita.lock().unwrap().saidas_bytes;
        assert!(
            bytes <= 15_000,
            "esperava saidas_bytes <= 15 KiB após poda, veio {bytes}"
        );
        assert!(
            a.saida("s1", "c00").unwrap().is_none(),
            "saída mais antiga deve ter sido podada"
        );
        assert!(
            a.saida("s1", "c20").unwrap().is_some(),
            "saída mais recente deve permanecer"
        );

        // Histerese: próxima escrita (c21) eleva para 16 KiB sem nova poda imediata.
        let duravel_pos_poda = *a.observar_duravel().borrow();
        a.escrever(|t| t.saida("s1", "c21", &corpo, corpo.len()))
            .unwrap();
        assert_eq!(a.escrita.lock().unwrap().saidas_bytes, bytes + 1_000);
        assert_eq!(
            *a.observar_duravel().borrow(),
            duravel_pos_poda,
            "histerese deve evitar poda+fsync na escrita seguinte"
        );
        assert!(
            a.saida("s1", "c21").unwrap().is_some(),
            "saída mais recente deve permanecer"
        );

        // Sobrescrever a mesma chave ajusta contador pela diferença, sem duplicar ordem.
        let antes = a.escrita.lock().unwrap().saidas_bytes;
        let maior = "M".repeat(2_000);
        a.escrever(|t| t.saida("s1", "c21", &maior, maior.len()))
            .unwrap();
        assert_eq!(a.escrita.lock().unwrap().saidas_bytes, antes + 1_000);
        assert_eq!(
            a.saida("s1", "c21").unwrap().as_deref(),
            Some(maior.as_str())
        );

        drop(a);
        let b = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c).unwrap();
        assert_eq!(b.escrita.lock().unwrap().saidas_bytes, antes + 1_000);
        drop(b);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn poda_eventos_confirmados_respeita_teto_sem_tocar_nao_confirmados() {
        let (raiz, p) = pastas("poda_confirmados");
        let mut c = cfg(10_000, 50_000);
        c.teto_registro_bytes = 200_000;
        c.teto_confirmados_bytes = 20_000;
        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c).unwrap();
        let corpo = "x".repeat(800);

        for _ in 0..18 {
            a.gravar_volume(None, vec![pedaco("s1", &corpo)]).unwrap();
        }
        a.fechar_lote().unwrap();
        a.confirmar(18).unwrap();

        // Mais 10 não confirmados: total ~28 KiB (< 200 KiB) e confirmados ~18 KiB (< 20 KiB).
        for _ in 0..10 {
            a.gravar_volume(None, vec![pedaco("s1", &corpo)]).unwrap();
        }
        a.fechar_lote().unwrap();
        assert_eq!(a.primeiro_seq().unwrap(), Some(1));

        // Confirmar até 24 empurra confirmados acima de 20 KiB -> fechar_lote poda só confirmados.
        a.confirmar(24).unwrap();
        a.fechar_lote().unwrap();
        let confirmados = {
            let g = a.escrita.lock().unwrap();
            g.bytes_total.saturating_sub(g.bytes_nao_confirmados)
        };
        assert!(
            confirmados <= 15_000,
            "esperava confirmados <= 15 KiB após poda, veio {confirmados}"
        );
        let primeiro = a.primeiro_seq().unwrap().unwrap();
        assert!(
            primeiro > 1 && primeiro <= 25,
            "primeiro_seq esperado em 2..=25, veio {primeiro}"
        );
        // Todos os não confirmados (25..=28) permanecem intactos.
        let nao_conf = a.eventos_desde(25, 10).unwrap();
        assert_eq!(nao_conf.len(), 4);
        assert_eq!(a.ultimo_seq(), 28);

        drop(a);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn reconstruir_compacto_no_boot_encolhe_arquivo_grande_e_preserva_dados_e_reparo_rapido() {
        let (raiz, p) = pastas("reconstruir_compacto");
        let m = Arc::new(Mascara::nova());
        let mut c = cfg(10_000, 50_000);
        c.teto_saidas_bytes = 64 * 1024 * 1024;
        let a = Armazenamento::abrir(&p, m.clone(), c.clone()).unwrap();

        // Popula todas as tabelas + 12 MiB em SAIDAS (fechada vs ativa) para inchar o arquivo.
        let reg_fechada = json!({"sessao": "s-fechada", "estado": "fechada"});
        let reg_ativa = json!({"sessao": "s-ativa", "estado": "rodando"});
        let cmd = RegistroComando {
            nome: "sessao.enviar".into(),
            conteudo: "hash-1".into(),
            hora_ms: agora_ms(),
            resposta: Some(RespostaGuardada {
                ok: true,
                resultado: Some(json!({"ok": true})),
                erro: None,
            }),
        };
        a.escrever(|t| {
            t.sessao("s-fechada", &reg_fechada)?;
            t.sessao("s-ativa", &reg_ativa)?;
            t.pedido("ped-1", &json!({"id": "ped-1", "estado": "aprovado"}))?;
            t.pergunta("prg-1", &json!({"id": "prg-1", "estado": "aberta"}))?;
            t.comando("cmd-1", &cmd)?;
            t.evento(EventoNovo::novo(
                "turno.inicio",
                Some("s-ativa"),
                Some("t1"),
                json!({"turno": "t1"}),
            ))?;
            t.saida("s-ativa", "keep-1", "saida-ativa-viva", 1024)?;
            Ok(())
        })
        .unwrap();
        let bloco = "B".repeat(256 * 1024);
        for i in 0..48u32 {
            a.escrever(|t| t.saida("s-fechada", &format!("bulk-{i:03}"), &bloco, bloco.len()))
                .unwrap();
        }
        a.confirmar(1).unwrap();
        let epoca = a.epoca();
        let saida_enc = a.encerrar();
        assert!(saida_enc.erro_lote.is_none());
        assert!(saida_enc.erro_fechar.is_none());
        drop(a);

        // Simula banco legado (sem saidas_bytes em META e SAIDAS_ORDEM vazia) e reabre com teto baixo.
        let arquivo = p.armazenamento();
        {
            let db_leg = Database::open(&arquivo).unwrap();
            let mut tx = db_leg.begin_write().unwrap();
            {
                let mut meta = tx.open_table(META).unwrap();
                meta.remove("saidas_bytes").unwrap();
                meta.remove("proxima_saida_seq").unwrap();
            }
            {
                let mut ord = tx.open_table(SAIDAS_ORDEM).unwrap();
                let chaves: Vec<u64> = ord.iter().unwrap().map(|r| r.unwrap().0.value()).collect();
                for k in chaves {
                    ord.remove(k).unwrap();
                }
            }
            tx.set_quick_repair(true);
            tx.commit().unwrap();
            db_leg.close().unwrap();
        }
        let tam_inchado = std::fs::metadata(&arquivo).unwrap().len();
        assert!(
            tam_inchado >= 10 * 1024 * 1024,
            "esperava arquivo >= 10 MiB antes da reconstrução, veio {tam_inchado}"
        );

        // Reabre com teto de saídas 64 KiB: backfill remove as saídas da sessão fechada e mantém a ativa.
        let mut c_baixo = c;
        c_baixo.teto_saidas_bytes = 64 * 1024;
        let a2 = Armazenamento::abrir(&p, m.clone(), c_baixo.clone()).unwrap();
        assert_eq!(
            a2.saida("s-ativa", "keep-1").unwrap().as_deref(),
            Some("saida-ativa-viva")
        );
        assert!(
            a2.saida("s-fechada", "bulk-000").unwrap().is_none(),
            "backfill deve descartar saídas de sessão fechada antes das ativas"
        );
        let bytes_vivos = {
            let g = a2.escrita.lock().unwrap();
            g.bytes_total.saturating_add(g.saidas_bytes)
        };
        let _ = a2.encerrar();
        drop(a2);

        // Executa reconstruir_compacto_no_boot e valida encolhimento, 0600, integridade e quick_repair.
        let db_in = Database::open(&arquivo).unwrap();
        let (db_out, novo_tam_opt) =
            reconstruir_compacto_no_boot(db_in, &arquivo, tam_inchado, bytes_vivos).unwrap();
        let novo_tam = novo_tam_opt.expect("reconstrução deveria ter ocorrido");
        assert!(
            novo_tam < tam_inchado / 4,
            "esperava arquivo encolher >4x: {tam_inchado} -> {novo_tam}"
        );
        let modo = std::fs::metadata(&arquivo).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo, 0o600, "permissão 0600 deve ser preservada");

        // Snapshot com o banco ainda aberto simula SIGKILL logo após o boot: não pode exigir reparo completo.
        let copia = p.dados.join("snapshot-reconstruido-sigkill.redb");
        std::fs::copy(&arquivo, &copia).unwrap();
        db_out.close().unwrap();

        let reparou = Arc::new(AtomicBool::new(false));
        let reparou_cb = reparou.clone();
        let db_snap = Database::builder()
            .set_repair_callback(move |_| {
                reparou_cb.store(true, Ordering::SeqCst);
            })
            .open(&copia)
            .unwrap();
        drop(db_snap);
        assert!(
            !reparou.load(Ordering::SeqCst),
            "SIGKILL logo após reconstrução compacta não pode exigir reparo completo"
        );

        // Reabre normalmente via Armazenamento e valida todos os registros preservados.
        let a3 = Armazenamento::abrir(&p, m, c_baixo).unwrap();
        assert!(!a3.reparou_na_abertura());
        assert_eq!(a3.epoca(), epoca);
        assert_eq!(a3.ultimo_seq(), 1);
        assert_eq!(a3.confirmado_ate(), 1);
        assert_eq!(a3.sessao("s-ativa").unwrap(), Some(reg_ativa));
        assert_eq!(a3.sessao("s-fechada").unwrap(), Some(reg_fechada));
        assert!(a3.pedido("ped-1").unwrap().is_some());
        assert!(a3.pergunta("prg-1").unwrap().is_some());
        assert!(a3.comando("cmd-1").unwrap().is_some());
        assert_eq!(
            a3.saida("s-ativa", "keep-1").unwrap().as_deref(),
            Some("saida-ativa-viva")
        );
        let (evs, _) = a3.eventos_da_sessao("s-ativa", 0, 10).unwrap();
        assert_eq!(evs.len(), 1);

        drop(a3);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn decisao_reconstrucao_boot_respeita_backlog_nao_confirmado() {
        const MIB: u64 = 1024 * 1024;
        let cfg = cfg(10_000, 50_000);
        let cont = |bytes_total: u64, bytes_nao_confirmados: u64, saidas_bytes: u64| Contadores {
            epoca: "ep-1".into(),
            proximo_seq: 1,
            confirmado_ate: 0,
            bytes_nao_confirmados,
            bytes_total,
            proxima_saida_seq: 1,
            saidas_bytes,
            lacunas: HashMap::new(),
            geracao: 0,
            lote_gravacoes: 0,
            lote_bytes: 0,
            lote_desde: None,
            confirmado_sujo_desde: None,
            lote_sessoes: HashMap::new(),
            pend_sessoes: Vec::new(),
            pend_eventos: Vec::new(),
            pend_bytes: 0,
        };

        // Arquivo abaixo do piso de 256 MiB nunca reconstrói.
        assert!(!deve_reconstruir_no_boot(
            200 * MIB,
            &cont(10 * MIB, 0, 0),
            &cfg
        ));

        // Nó offline com 600 MiB não confirmados (tam_disco 620 MiB ou 850 MiB com overhead B-tree)
        // não pode reconstruir a cada reinício enquanto offline.
        let offline_600 = cont(600 * MIB, 600 * MIB, 20 * MIB);
        assert!(!deve_reconstruir_no_boot(620 * MIB, &offline_600, &cfg));
        assert!(!deve_reconstruir_no_boot(850 * MIB, &offline_600, &cfg));

        // Nó offline com 950 MiB não confirmados e overhead normal (~1.3x) também não reconstrói.
        let offline_950 = cont(950 * MIB, 950 * MIB, 32 * MIB);
        assert!(!deve_reconstruir_no_boot(1250 * MIB, &offline_950, &cfg));

        // Mesmo nó offline com 600 MiB não confirmados, mas arquivo inchado em 2 GiB, reconstrói.
        assert!(deve_reconstruir_no_boot(2000 * MIB, &offline_600, &cfg));

        // Caso de produção online (4,1 GiB em disco, 96 MiB vivos após poda) reconstrói.
        let online_pos_poda = cont(48 * MIB, 0, 48 * MIB);
        assert!(deve_reconstruir_no_boot(4100 * MIB, &online_pos_poda, &cfg));
        assert!(deve_reconstruir_no_boot(
            600 * MIB,
            &cont(64 * MIB, 0, 64 * MIB),
            &cfg
        ));
    }

    #[derive(Debug)]
    struct BackendEnospc {
        inner: redb::backends::FileBackend,
        falhar: Arc<AtomicBool>,
        injetou: Arc<AtomicBool>,
    }

    impl BackendEnospc {
        fn checar(&self) -> Result<(), redb::BackendError> {
            if self.falhar.load(Ordering::SeqCst) {
                self.injetou.store(true, Ordering::SeqCst);
                return Err(redb::BackendError::Io(std::io::Error::from_raw_os_error(
                    libc::ENOSPC,
                )));
            }
            Ok(())
        }
    }

    impl redb::StorageBackend for BackendEnospc {
        fn len(&self) -> Result<u64, redb::BackendError> {
            self.inner.len()
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
            self.inner.read(offset, out)
        }

        fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
            self.checar()?;
            self.inner.set_len(len)
        }

        fn sync_data(&self) -> Result<(), redb::BackendError> {
            self.checar()?;
            self.inner.sync_data()
        }

        fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
            self.checar()?;
            self.inner.write(offset, data)
        }

        fn close(&self) -> Result<(), redb::BackendError> {
            self.inner.close()
        }

        fn try_lock_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<bool, redb::BackendError> {
            self.inner.try_lock_range(start, end)
        }

        fn try_lock_shared_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<bool, redb::BackendError> {
            self.inner.try_lock_shared_range(start, end)
        }

        fn lock_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<(), redb::BackendError> {
            self.inner.lock_range(start, end)
        }

        fn lock_shared_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<(), redb::BackendError> {
            self.inner.lock_shared_range(start, end)
        }

        fn unlock_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<(), redb::BackendError> {
            self.inner.unlock_range(start, end)
        }

        fn query_lock_range(
            &self,
            start: std::ops::Bound<u64>,
            end: std::ops::Bound<u64>,
        ) -> Result<bool, redb::BackendError> {
            self.inner.query_lock_range(start, end)
        }
    }

    #[test]
    fn recuperacao_boot_reabre_db_apos_enospc_sem_envenenar() {
        let (raiz, p) = pastas("enospc_boot");
        let mut c_cfg = cfg(10_000, 50_000);
        c_cfg.teto_registro_bytes = 200_000;
        c_cfg.teto_confirmados_bytes = 200_000;
        c_cfg.teto_saidas_bytes = 200_000;

        let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), c_cfg.clone()).unwrap();
        let corpo_ev = "x".repeat(800);
        for _ in 0..20 {
            a.gravar_volume(None, vec![pedaco("s1", &corpo_ev)])
                .unwrap();
        }
        a.fechar_lote().unwrap();
        a.confirmar(a.ultimo_seq()).unwrap();

        let corpo_sd = "S".repeat(1_000);
        for i in 0..5u32 {
            a.escrever(|t| t.saida("s1", &format!("c{i:02}"), &corpo_sd, corpo_sd.len()))
                .unwrap();
        }
        let saida_enc = a.encerrar();
        assert!(saida_enc.erro_lote.is_none());
        assert!(saida_enc.erro_fechar.is_none());
        let mut contadores = a.escrita.lock().unwrap().clone();
        drop(a);

        assert!(contadores.bytes_total > 15_000);
        assert_eq!(contadores.saidas_bytes, 5_000);
        assert_eq!(contadores.confirmado_ate, 20);

        // Parte 1: podar_no_boot_se_grande falha com ENOSPC, restaura contadores,
        // deixa o Database antigo envenenado (Previous I/O error) e reabrir_db_limpo recupera.
        let arquivo = p.armazenamento();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&arquivo)
            .unwrap();
        let falhar = Arc::new(AtomicBool::new(false));
        let injetou = Arc::new(AtomicBool::new(false));
        let db = Database::builder()
            .create_with_backend(BackendEnospc {
                inner: redb::backends::FileBackend::new(file),
                falhar: falhar.clone(),
                injetou: injetou.clone(),
            })
            .unwrap();

        falhar.store(true, Ordering::SeqCst);
        let mut cfg_poda = c_cfg;
        cfg_poda.teto_confirmados_bytes = 4_000;
        cfg_poda.teto_saidas_bytes = 1_000;

        let antes_bytes_total = contadores.bytes_total;
        let antes_saidas_bytes = contadores.saidas_bytes;
        let antes_confirmado_ate = contadores.confirmado_ate;
        let antes_proximo_seq = contadores.proximo_seq;

        let err_poda = podar_no_boot_se_grande(&db, &mut contadores, &cfg_poda).unwrap_err();
        assert!(
            injetou.load(Ordering::SeqCst),
            "backend deveria ter injetado ENOSPC durante podar_no_boot_se_grande"
        );
        assert!(
            err_poda.cheio,
            "esperava err_poda.cheio == true, veio: {err_poda:?}"
        );
        assert_eq!(contadores.bytes_total, antes_bytes_total);
        assert_eq!(contadores.saidas_bytes, antes_saidas_bytes);
        assert_eq!(contadores.confirmado_ate, antes_confirmado_ate);
        assert_eq!(contadores.proximo_seq, antes_proximo_seq);

        // Mesmo desligando o gatilho de falha, o Database antigo continua envenenado.
        falhar.store(false, Ordering::SeqCst);
        let err_veneno = (|| -> Res<()> {
            let mut tx = db.begin_write().map_err(erro)?;
            {
                let mut m = tx.open_table(META).map_err(erro)?;
                m.insert("teste_veneno", b"1".as_slice()).map_err(erro)?;
            }
            tx.commit().map_err(erro)?;
            Ok(())
        })()
        .unwrap_err();
        assert!(
            err_veneno.msg.contains("Previous I/O error"),
            "esperava banco antigo envenenado com Previous I/O error, veio: {}",
            err_veneno.msg
        );

        let db_limpo = reabrir_db_limpo(db, &arquivo).unwrap();
        {
            let mut tx = db_limpo.begin_write().unwrap();
            {
                let mut m = tx.open_table(META).unwrap();
                m.insert("pos_reabrir_poda", b"ok".as_slice()).unwrap();
            }
            tx.set_quick_repair(true);
            tx.commit().unwrap();
        }
        {
            let rtx = db_limpo.begin_read().unwrap();
            let m = rtx.open_table(META).unwrap();
            assert_eq!(m.get("pos_reabrir_poda").unwrap().unwrap().value(), b"ok");
        }
        db_limpo.close().unwrap();

        // Parte 2: garantir_reparo_rapido_ou_reabrir recupera via reabrir_db_limpo
        // quando o commit de quick_repair falha por ENOSPC.
        let file2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&arquivo)
            .unwrap();
        let falhar2 = Arc::new(AtomicBool::new(false));
        let injetou2 = Arc::new(AtomicBool::new(false));
        let db_enospc = Database::builder()
            .create_with_backend(BackendEnospc {
                inner: redb::backends::FileBackend::new(file2),
                falhar: falhar2.clone(),
                injetou: injetou2.clone(),
            })
            .unwrap();

        falhar2.store(true, Ordering::SeqCst);
        let db_rec = garantir_reparo_rapido_ou_reabrir(db_enospc, &arquivo).unwrap();
        assert!(
            injetou2.load(Ordering::SeqCst),
            "garantir_reparo_rapido_ou_reabrir deveria ter sofrido ENOSPC no commit"
        );
        {
            let mut tx = db_rec.begin_write().unwrap();
            {
                let mut m = tx.open_table(META).unwrap();
                m.insert("pos_reabrir_reparo", b"ok".as_slice()).unwrap();
            }
            tx.set_quick_repair(true);
            tx.commit().unwrap();
        }
        {
            let rtx = db_rec.begin_read().unwrap();
            let m = rtx.open_table(META).unwrap();
            assert_eq!(m.get("pos_reabrir_reparo").unwrap().unwrap().value(), b"ok");
        }
        db_rec.close().unwrap();
        std::fs::remove_dir_all(raiz).unwrap();
    }
}
