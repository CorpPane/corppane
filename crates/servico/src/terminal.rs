//! Rotas HTTP/SSE do Terminal PTY da VPS sob `/api/v1/areas/{area}/terminal/*`
//! (Onda 3 · `C-13`, `PS-C1..C5`, `S-23`).
//!
//! - Zero `unsafe` (`#![forbid(unsafe_code)]`): utiliza `rustix::pty` (`openpt`, `grantpt`,
//!   `unlockpt`, `ioctl_tiocgptpeer`), `rustix::termios::tcsetwinsize`, `rustix::process::kill_process_group`
//!   e `/usr/bin/setsid -c` para sessão/grupo de processos próprios sem `pre_exec` inseguro.
//! - `cwd` inicial confinado à raiz real da área via `openat2` (`RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, `PS-A1`/`PS-A3`).
//! - Limites rígidos: máx. `8` terminais ativos por pessoa (configurável), teto global `64`,
//!   ociosidade `30 min` com encerramento automático do grupo de processos, buffer de histórico
//!   limitado (`256 KiB` / `1.024` blocos) com retomada por `Last-Event-ID`, entrada limitada
//!   a `16 KiB` (nunca gravada em log), `X-Nucleo-Acao: 1` nas mutações, e encerramento imediato
//!   do fluxo SSE em `sair` (`C-13`) ou perda de acesso/arquivamento da área (`PS-C1`).
//!
//! **I-2j (registro C5, `CADERNO-5` §4, `C5-25..29`):** o PTY continua vivendo **aqui, em
//! memória** (Onda 3); esta fatia só acrescenta o registro em volta dele, pelo repositório do
//! caderno 5 (`nucleo.c5`): linha em `terminal_sessoes` (`nucleo.db`), auditoria `auditoria_c5`
//! (`eventos.db`, só metadados: quem, quando, área, pasta, tamanho, código de saída, motivo) e
//! evento `terminal.estado` no outbox. Nenhuma checagem da Onda 3 mudou (`exigir_admin` A2, área
//! com escrita, `confinar_cwd_area` com a pasta presa à área da M-5, tetos em memória); as do C5
//! (`validar_acesso_terminal`, tetos `pessoa/área/nó` no banco, `validar_cwd_terminal`) só somam.
//! Entrada e saída do terminal **nunca** vão para banco, auditoria ou log.
//!
//! - Abrir: o registro vem **antes** do shell. Se o C5 recusar ou o banco falhar, o shell não
//!   sobe (falha fechada; o caderno manda auditar toda abertura, `C5-29.4`). O id da sessão passa
//!   a ser o `sessao_term_id` do C5 (`trm_…`).
//! - Fluxo SSE: conta cliente (`conectar_cliente_terminal`) ao abrir e desconta ao fechar; é o
//!   que a colheita por ociosidade do C5 usa (`30 min` **sem cliente**, `C5-27.4`). Se o banco
//!   disser que a sessão não está mais ativa (cascata de suspensão/arquivamento, colheita), o PTY
//!   é encerrado aqui e o fluxo recusa.
//! - Redimensionar: grava `cols/rows` no C5 antes de aplicar no PTY.
//! - Fechar: o PTY morre primeiro (o lado seguro); depois grava o encerramento. Falha ao gravar
//!   não ressuscita o shell: registra o código e a colheita do C5 fecha a linha depois.
//! - Entrada, sinal e lista: não gravam no C5 (o caderno não manda; entrada nunca é registrada).
//! - `ao_subir`: `reconciliar_clientes_terminal_no_boot` (as linhas ativas sobrevivem ao
//!   reinício como "sem cliente"; o shell da Onda 3 não sobrevive, então a colheita fecha a linha
//!   em `30 min`, ou o dono ao abrir outro terminal na mesma área, ver [`fechar_orfas_da_pessoa`]).
//! - `manutencao`: `colher_sessoes_terminal_expiradas` com carimbo da última colheita e
//!   sincronização memória↔banco com teto por volta ([`TETO_SINCRONIA_POR_VOLTA`]).
//! - Cascata da I-2c (arquivar área) e da I-2a (suspender pessoa): o C5 fecha as linhas; os PTY
//!   vivos caem por [`encerrar_ptys_area`] / [`encerrar_ptys_pessoa`] (quem liga é a fatia Z) ou,
//!   sem isso, na próxima volta da manutenção.
//!
//! Assinaturas usadas (`crates/arquivos-eventos/src/c5/`):
//! - `repositorio.rs:6675` `abrir_sessao_terminal(&self, &ContextoAcessoTerminal, &PoliticaTerminalNo, &PedidoAbrirTerminalRepo, i64, &RegrasCaminhoAditivas) -> Result<SessaoTerminalPersistida, ErroC5>`
//! - `repositorio.rs:6875` `conectar_cliente_terminal(&self, &ContextoAcessoTerminal, &str, &str, i64) -> Result<SessaoTerminalPersistida, ErroC5>`
//! - `repositorio.rs:6984` `desconectar_cliente_terminal(&self, &ContextoAcessoTerminal, &str, &str, i64) -> Result<SessaoTerminalPersistida, ErroC5>`
//! - `repositorio.rs:7258` `listar_sessoes_terminal_ativas(&self, &ContextoAcessoTerminal, &str, i64) -> Result<Vec<SessaoTerminalPersistida>, ErroC5>`
//! - `repositorio.rs:7301` `consultar_sessao_terminal(&self, &ContextoAcessoTerminal, &str, &str, i64) -> Result<SessaoTerminalPersistida, ErroC5>`
//! - `repositorio.rs:7370` `redimensionar_sessao_terminal(&self, &ContextoAcessoTerminal, &str, &str, u16, u16, i64) -> Result<SessaoTerminalPersistida, ErroC5>`
//! - `repositorio.rs:7482` `encerrar_sessao_terminal(&self, &ContextoAcessoTerminal, &str, &str, Option<i32>, MotivoEncerramentoTerminal, i64) -> Result<RegistroAuditoriaTerminal, ErroC5>`
//! - `repositorio.rs:7795` `colher_sessoes_terminal_expiradas(&self, &PoliticaTerminalNo, i64) -> Result<Vec<RegistroAuditoriaTerminal>, ErroC5>`
//! - `repositorio.rs:7891` `reconciliar_clientes_terminal_no_boot(&self, i64) -> Result<u64, ErroC5>`
//! - `repositorio.rs:2745` `PedidoAbrirTerminalRepo { area_id, no_id, raiz_area, pasta_rel_bruta, cols, rows }`
//! - `terminal_e_ditado.rs:117` `PoliticaTerminalNo`, `:166` `ContextoAcessoTerminal`, `:736` `MotivoEncerramentoTerminal`
//! - `arquivos_e_previas.rs:240` `ContextoAutorizacaoC5`, `:207` `FetchSite::parsear_cabecalho`, `:720` `RegrasCaminhoAditivas` (`Default`)
//! - `crate::i2_comum::erro_c5` (`i2_comum.rs:103`); `ServicoAreas::chave_canonica_membro` (`areas.rs:984`).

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
use std::convert::Infallible;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea,
    RegrasCaminhoAditivas,
};
use nucleo_arquivos_eventos::c5::repositorio::{EstadoTerminalPersistido, PedidoAbrirTerminalRepo};
use nucleo_arquivos_eventos::c5::terminal_e_ditado::{
    ContextoAcessoTerminal, MotivoEncerramentoTerminal, PoliticaTerminalNo,
    TERMINAL_MAX_SESSOES_AREA, TERMINAL_MAX_SESSOES_NO, TERMINAL_VIDA_MAXIMA_S,
};
use nucleo_arquivos_eventos::c5::{ErroC5, PapelConta, TipoAtor as TipoAtorC5};
use nucleo_fundacao::confinado::openat2_confinado;
#[cfg(unix)]
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process, kill_process_group};
#[cfg(all(unix, target_os = "linux"))]
use rustix::pty::ioctl_tiocgptpeer;
#[cfg(all(unix, not(target_os = "linux")))]
use rustix::pty::ptsname;
#[cfg(unix)]
use rustix::pty::{OpenptFlags, grantpt, openpt, unlockpt};
#[cfg(unix)]
use rustix::termios::{Winsize, tcsetwinsize};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::api::ErroApi;
use crate::areas::AreaRegistro;
use crate::arquivos::{NivelSensivel, classificar_sensivel, validar_caminho_relativo};
use crate::autenticacao::Ator;
use crate::comandos;
use crate::config::Papel;
use crate::i2_comum::erro_c5;
use crate::navegador::validar_cabecalho_acao;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Teto global de sessões PTY simultâneas no servidor para proteger descritores e fios.
pub const TETO_SESSOES_GLOBAL: usize = 64;
/// Teto de bytes retidos no buffer circular de replay (`Last-Event-ID`) por sessão PTY.
pub const MAX_HISTORICO_BYTES: usize = 256 * 1024;
/// Teto de blocos retidos no buffer circular de replay por sessão PTY.
pub const MAX_HISTORICO_BLOCOS: usize = 1_024;
/// Limites de geometria do PTY (`cols × rows`).
pub const COLS_MIN: u16 = 20;
pub const COLS_MAX: u16 = 300;
pub const ROWS_MIN: u16 = 5;
pub const ROWS_MAX: u16 = 120;
pub const COLS_PADRAO: u16 = 100;
pub const ROWS_PADRAO: u16 = 30;
/// I-2j: `no_id` das linhas de `terminal_sessoes` deste `servico` (um nó só: o PTY roda aqui).
pub const NO_LOCAL: &str = "local";
/// I-2j: teto de sessões em memória conferidas contra o banco a cada volta de [`manutencao`].
pub const TETO_SINCRONIA_POR_VOLTA: usize = 64;
/// I-2j: intervalo mínimo entre duas colheitas do C5, pelo carimbo da última (não por relógio).
pub const INTERVALO_COLHEITA_MS: i64 = 60_000;

/// Lista fechada de rotas do terminal PTY (pronta para `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/areas/{area}/terminal/sessoes"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes"),
    ("GET", "/api/v1/areas/{area}/terminal/sessoes/{id}/fluxo"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/entrada"),
    (
        "POST",
        "/api/v1/areas/{area}/terminal/sessoes/{id}/redimensionar",
    ),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/sinal"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/fechar"),
];

#[cfg(unix)]
const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// I-2j: chamada uma vez pelo laço `i2_manutencao` na subida. `reconciliar_clientes_terminal_no_boot`
/// do C5: as linhas `ativa` sobrevivem ao reinício como "sem cliente" (`clientes_conectados = 0`,
/// `sem_cliente_desde` preservado ou agora), para não travar o teto com clientes fantasmas. O
/// shell da Onda 3 não sobrevive ao processo: a colheita fecha essas linhas em `30 min`, ou o
/// dono ao abrir outro terminal na área ([`fechar_orfas_da_pessoa`]).
pub(crate) async fn ao_subir(
    srv: &Srv,
    nucleo: &NucleoDominio,
) -> Result<(), nucleo_fundacao::Recusa> {
    // Cria o estado agora: o carimbo `criado_em_s` marca o que é de antes deste processo.
    let _ = estado_de(srv);
    match nucleo
        .c5
        .reconciliar_clientes_terminal_no_boot(util::agora_unix())
        .await
    {
        Ok(n) => {
            if n > 0 {
                util::registrar(&format!(
                    "terminal: {n} sessão(ões) do C5 reconciliada(s) como sem cliente na subida"
                ));
            }
            Ok(())
        }
        Err(e) => Err(recusa_c5(&e)),
    }
}

fn recusa_c5(e: &ErroC5) -> nucleo_fundacao::Recusa {
    nucleo_fundacao::Recusa::nova(e.status, format!("terminal C5: {}", e.codigo))
}

/// I-2j: chamada a cada 30 s pelo laço `i2_manutencao`. Três passos, nenhum segura trava
/// através de `.await` e nenhum drena o outbox (a fatia Z decide o dreno central):
///
/// 1. `colher_sessoes_terminal_expiradas` (vida `12 h`, ou `30 min` sem cliente), no máximo uma
///    vez por [`INTERVALO_COLHEITA_MS`] pelo carimbo da última colheita; os PTY vivos das linhas
///    colhidas caem aqui. A colheita do C5 não tem teto de lote (uma transação só).
/// 2. Até [`TETO_SINCRONIA_POR_VOLTA`] sessões em memória conferidas no banco: PTY vivo cuja
///    linha não está mais `ativa` (cascata da I-2a/I-2c, colheita) é encerrado.
/// 3. Na mesma passada, sessão que acabou sem pedido HTTP (saída do shell, ociosidade do vigia
///    em memória) grava o fim no C5 com o contexto do dono capturado na abertura.
pub(crate) async fn manutencao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let est = estado_de(srv);
    let agora_s = agora_ms.div_euclid(1000);
    let mut colhidas: u64 = 0;
    let mut derrubadas: u64 = 0;
    let mut fins: u64 = 0;

    // 1. Colheita, pelo carimbo da última execução (relógio que volta conta como vencido).
    let ultima = est.ultima_colheita_ms.load(Ordering::Acquire);
    let vencida = ultima == 0
        || agora_ms < ultima
        || agora_ms.saturating_sub(ultima) >= INTERVALO_COLHEITA_MS;
    if vencida {
        // Z8 K5: o carimbo vai antes do `.await` (uma volta só colhe), mas volta ao valor antigo
        // se a colheita falhar: a próxima volta (30 s) tenta de novo, sem esperar o intervalo.
        est.ultima_colheita_ms.store(agora_ms, Ordering::Release);
        match nucleo
            .c5
            .colher_sessoes_terminal_expiradas(&politica_no(srv), agora_s)
            .await
        {
            Ok(regs) => {
                colhidas = u64::try_from(regs.len()).unwrap_or(u64::MAX);
                let alvo: Vec<Arc<SessaoPty>> = {
                    let mut m = travar(&est.sessoes);
                    regs.iter()
                        .filter_map(|r| m.remove(&r.sessao_term_id))
                        .collect()
                };
                for s in &alvo {
                    s.fim_registrado.store(true, Ordering::Release);
                    s.encerrar_forca(true, s.ocioso_s());
                }
                derrubadas = derrubadas.saturating_add(u64::try_from(alvo.len()).unwrap_or(0));
            }
            Err(e) => {
                // Só desfaz o carimbo desta volta (outra escrita no meio fica como está).
                let _ = est.ultima_colheita_ms.compare_exchange(
                    agora_ms,
                    ultima,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                util::registrar(&format!(
                    "terminal: colheita do C5 falhou ({} {})",
                    e.status, e.codigo
                ));
            }
        }
    }

    // 2 e 3. Sincronia memória↔banco, com teto por volta (as mais antigas primeiro).
    let lote: Vec<Arc<SessaoPty>> = {
        let m = travar(&est.sessoes);
        let mut v: Vec<Arc<SessaoPty>> = m
            .values()
            .filter(|s| !s.fim_registrado.load(Ordering::Acquire))
            .cloned()
            .collect();
        v.sort_by(|a, b| a.criado_em.cmp(&b.criado_em));
        v.truncate(TETO_SINCRONIA_POR_VOLTA);
        v
    };
    for s in lote {
        if s.ativo.load(Ordering::Acquire) {
            match nucleo
                .c5
                .consultar_sessao_terminal(&s.ctx_c5, &s.area_id, &s.id, agora_s)
                .await
            {
                Ok(linha) if linha.estado == EstadoTerminalPersistido::Ativa => {}
                Ok(_) => {
                    derrubar_pty_por_banco(&est, &s);
                    derrubadas = derrubadas.saturating_add(1);
                }
                Err(e) if e.status == 404 => {
                    derrubar_pty_por_banco(&est, &s);
                    derrubadas = derrubadas.saturating_add(1);
                }
                Err(e) => util::registrar(&format!(
                    "terminal: conferir sessão {} no C5 falhou ({} {})",
                    s.id, e.status, e.codigo
                )),
            }
        } else {
            let motivo = if s.encerrada_manual.load(Ordering::Acquire) {
                MotivoEncerramentoTerminal::Ociosidade
            } else {
                MotivoEncerramentoTerminal::SaidaShell
            };
            if registrar_fim_sessao(nucleo, &s, motivo).await {
                fins = fins.saturating_add(1);
            }
        }
    }

    // Z8: colheita e fim de sessão vão para o outbox do C5; acorda o dreno central.
    if colhidas > 0 || fins > 0 {
        crate::i2_manutencao::cutucar_dreno(srv);
    }
    vec![
        ("colhidas".to_owned(), colhidas),
        ("ptys_encerrados_pelo_banco".to_owned(), derrubadas),
        ("fins_registrados".to_owned(), fins),
    ]
}

/// Monta o sub-roteador `/api/v1/areas/{area}/terminal/*`, pronto para `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/areas/{area}/terminal/sessoes",
            get(listar_sessoes).post(criar_sessao),
        )
        .route(
            "/api/v1/areas/{area}/terminal/sessoes/{id}/fluxo",
            get(fluxo),
        )
        .route(
            "/api/v1/areas/{area}/terminal/sessoes/{id}/entrada",
            post(enviar_entrada),
        )
        .route(
            "/api/v1/areas/{area}/terminal/sessoes/{id}/redimensionar",
            post(redimensionar),
        )
        .route(
            "/api/v1/areas/{area}/terminal/sessoes/{id}/sinal",
            post(enviar_sinal),
        )
        .route(
            "/api/v1/areas/{area}/terminal/sessoes/{id}/fechar",
            post(fechar_sessao),
        )
}

// ------------------------------------------------------------ modelo e estado em memória

#[derive(Debug, Clone)]
enum EventoTerminal {
    Saida { seq: u64, dados: String },
    Fim { codigo_saida: i32 },
    Ocioso { ocioso_s: u64 },
}

#[derive(Default)]
struct HistoricoSaida {
    blocos: VecDeque<(u64, String)>,
    total_bytes: usize,
}

impl HistoricoSaida {
    fn empurrar(&mut self, seq: u64, dados: String) {
        self.total_bytes = self.total_bytes.saturating_add(dados.len());
        self.blocos.push_back((seq, dados));
        while self.blocos.len() > MAX_HISTORICO_BLOCOS || self.total_bytes > MAX_HISTORICO_BYTES {
            if let Some((_, velho)) = self.blocos.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(velho.len());
            } else {
                break;
            }
        }
    }

    fn desde(&self, ultimo_seq: u64) -> Vec<(u64, String)> {
        self.blocos
            .iter()
            .filter(|(s, _)| *s > ultimo_seq)
            .cloned()
            .collect()
    }
}

struct SessaoPty {
    id: String,
    dono_pessoa: String,
    area_id: String,
    titulo: String,
    criado_em: String,
    pgid: i32,
    cols: AtomicU16,
    rows: AtomicU16,
    ativo: AtomicBool,
    encerrada_manual: AtomicBool,
    ultima_atividade_unix: AtomicI64,
    prox_seq: AtomicU64,
    codigo_saida: Mutex<Option<i32>>,
    master_escrita: Arc<Mutex<Option<File>>>,
    historico: Mutex<HistoricoSaida>,
    tx: broadcast::Sender<EventoTerminal>,
    /// I-2j: contexto C5 do dono, capturado na abertura, para gravar o fim da sessão quando ela
    /// acaba sem pedido HTTP (saída do shell, ociosidade em memória).
    ctx_c5: ContextoAcessoTerminal,
    /// I-2j: o encerramento já está no banco (rota `fechar`, cascata, colheita).
    fim_registrado: AtomicBool,
}

impl SessaoPty {
    fn tocar(&self) {
        self.ultima_atividade_unix
            .store(util::agora_unix(), Ordering::Relaxed);
    }

    fn ocioso_s(&self) -> u64 {
        let ult = self.ultima_atividade_unix.load(Ordering::Relaxed);
        u64::try_from(util::agora_unix().saturating_sub(ult).max(0)).unwrap_or(0)
    }

    fn resumo_json(&self) -> Value {
        json!({
            "id": self.id,
            "titulo": self.titulo,
            "cols": self.cols.load(Ordering::Relaxed),
            "rows": self.rows.load(Ordering::Relaxed),
            "criado_em": self.criado_em,
            "ativo": self.ativo.load(Ordering::Acquire),
            "ocioso_s": self.ocioso_s(),
        })
    }

    #[cfg(unix)]
    fn sinalizar_grupo(&self, sig: Signal) {
        if let Some(pid) = Pid::from_raw(self.pgid)
            && kill_process_group(pid, sig).is_err()
        {
            let _ = kill_process(pid, sig);
        }
    }

    #[cfg(not(unix))]
    fn sinalizar_grupo(&self, _sig: ()) {}

    fn encerrar_forca(&self, por_ociosidade: bool, ocioso_s: u64) {
        let era_ativo = self.ativo.swap(false, Ordering::AcqRel);
        self.encerrada_manual.store(true, Ordering::Release);
        {
            let mut g = travar(&self.master_escrita);
            *g = None;
        }
        #[cfg(unix)]
        {
            self.sinalizar_grupo(Signal::HUP);
            self.sinalizar_grupo(Signal::TERM);
        }
        if por_ociosidade && era_ativo {
            let _ = self.tx.send(EventoTerminal::Ocioso { ocioso_s });
        }
        #[cfg(unix)]
        {
            let pgid = self.pgid;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                if let Some(pid) = Pid::from_raw(pgid)
                    && kill_process_group(pid, Signal::KILL).is_err()
                {
                    let _ = kill_process(pid, Signal::KILL);
                }
            });
        }
    }
}

impl Drop for SessaoPty {
    fn drop(&mut self) {
        {
            let mut g = travar(&self.master_escrita);
            *g = None;
        }
        #[cfg(unix)]
        {
            if self.pgid > 0 {
                self.sinalizar_grupo(Signal::KILL);
            }
        }
    }
}

struct EstadoTerminal {
    sessoes: Mutex<HashMap<String, Arc<SessaoPty>>>,
    vigia_iniciado: AtomicBool,
    /// I-2j: quando este processo criou o estado. Linha `ativa` do banco mais velha que isso e
    /// sem PTY em memória é órfã de um processo anterior (o shell não sobrevive ao reinício).
    criado_em_s: i64,
    /// I-2j: carimbo (ms) da última colheita do C5 feita por [`manutencao`] (`0` = nunca).
    ultima_colheita_ms: AtomicI64,
}

impl Default for EstadoTerminal {
    fn default() -> Self {
        Self {
            sessoes: Mutex::new(HashMap::new()),
            vigia_iniciado: AtomicBool::new(false),
            criado_em_s: util::agora_unix(),
            ultima_colheita_ms: AtomicI64::new(0),
        }
    }
}

impl EstadoTerminal {
    fn garantir_vigia(self: &Arc<Self>, srv: &Arc<Srv>) {
        if self
            .vigia_iniciado
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let estado_fraco: Weak<EstadoTerminal> = Arc::downgrade(self);
        let srv_fraco: Weak<Srv> = Arc::downgrade(srv);
        tokio::spawn(async move {
            let mut intervalo = tokio::time::interval(Duration::from_secs(5));
            loop {
                intervalo.tick().await;
                let (Some(est), Some(srv_ref)) = (estado_fraco.upgrade(), srv_fraco.upgrade())
                else {
                    break;
                };
                if srv_ref.desligando.load(Ordering::SeqCst) {
                    let todas: Vec<Arc<SessaoPty>> =
                        travar(&est.sessoes).drain().map(|(_, s)| s).collect();
                    for s in todas {
                        s.encerrar_forca(false, 0);
                    }
                    break;
                }
                let limite_ocioso = srv_ref.cfg.terminal.ocioso_s;
                let expiradas: Vec<(Arc<SessaoPty>, u64)> = {
                    let m = travar(&est.sessoes);
                    m.values()
                        .filter(|s| s.ativo.load(Ordering::Acquire))
                        .filter_map(|s| {
                            let oc = s.ocioso_s();
                            (oc >= limite_ocioso).then(|| (Arc::clone(s), oc))
                        })
                        .collect()
                };
                for (sess, oc) in expiradas {
                    sess.encerrar_forca(true, oc);
                    srv_ref.banco.auditar(json!({
                        "tipo": "terminal.ocioso",
                        "pessoa": sess.dono_pessoa,
                        "area": sess.area_id,
                        "sessao": sess.id,
                        "ocioso_s": oc,
                    }));
                }
                // Remove sessões já finalizadas há mais de 5 minutos para limitar memória.
                let agora = util::agora_unix();
                travar(&est.sessoes).retain(|_, s| {
                    s.ativo.load(Ordering::Acquire)
                        || agora.saturating_sub(s.ultima_atividade_unix.load(Ordering::Relaxed))
                            < 300
                });
            }
        });
    }
}

fn estados_globais() -> &'static Mutex<HashMap<String, Arc<EstadoTerminal>>> {
    static ESTADOS: OnceLock<Mutex<HashMap<String, Arc<EstadoTerminal>>>> = OnceLock::new();
    ESTADOS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Estado do terminal deste `srv` sem ligar o vigia (o laço da I-2 só tem `&Srv`).
fn estado_de(srv: &Srv) -> Arc<EstadoTerminal> {
    let mut mapa = travar(estados_globais());
    mapa.entry(srv.servidor.clone())
        .or_insert_with(|| Arc::new(EstadoTerminal::default()))
        .clone()
}

fn estado_srv(srv: &Arc<Srv>) -> Arc<EstadoTerminal> {
    let est = estado_de(srv);
    est.garantir_vigia(srv);
    est
}

// ------------------------------------------------------------ autorização e confinamento

struct CtxTerm {
    ator: Ator,
    pessoa_norm: String,
    area: AreaRegistro,
    estado: Arc<EstadoTerminal>,
    /// I-2j: repositório do caderno 5 (`nucleo.c5`).
    nucleo: Arc<NucleoDominio>,
    /// I-2j: contexto de acesso do C5 desta chamada (o dono é `pessoa_atual`).
    c5: ContextoAcessoTerminal,
}

impl CtxTerm {
    #[allow(clippy::result_large_err)]
    fn exigir_sessao_minha(&self, id: &str) -> Result<Arc<SessaoPty>, ErroApi> {
        if !util::id_valido(id) {
            return Err(ErroApi::invalido("Identificador de terminal inválido."));
        }
        let mapa = travar(&self.estado.sessoes);
        let Some(sess) = mapa.get(id) else {
            return Err(ErroApi::novo(
                404,
                "terminal.nao_encontrado",
                "Sessão de terminal não encontrada.",
                false,
            ));
        };
        if sess.dono_pessoa != self.pessoa_norm || sess.area_id != self.area.id {
            return Err(ErroApi::novo(
                403,
                "terminal.acesso_negado",
                "Sessão de terminal pertence a outra pessoa ou área (S-23).",
                false,
            ));
        }
        Ok(Arc::clone(sess))
    }
}

/// I-2j: a política do nó para o C5, tirada da config da Onda 3 (`[terminal]`). Os tetos por
/// área e por nó são os do caderno (`16`/`32`); o teto por pessoa e a ociosidade são os de hoje.
/// `pastas_permitidas` vazia: o `cwd` já vem preso à área por `confinar_cwd_area`.
fn politica_no(srv: &Srv) -> PoliticaTerminalNo {
    PoliticaTerminalNo {
        terminal_habilitado: srv.cfg.terminal.habilitado,
        pastas_permitidas: Vec::new(),
        max_por_pessoa: srv.cfg.terminal.teto_sessoes_pessoa,
        max_por_area: TERMINAL_MAX_SESSOES_AREA,
        max_por_no: TERMINAL_MAX_SESSOES_NO.min(TETO_SESSOES_GLOBAL),
        ociosidade_s: i64::try_from(srv.cfg.terminal.ocioso_s).unwrap_or(i64::MAX),
        vida_maxima_s: TERMINAL_VIDA_MAXIMA_S,
    }
}

/// I-2j: monta o contexto do C5 com o que a autorização da Onda 3 já provou (humano, conta
/// `completo`, área ativa com escrita, terminal ligado). O filtro já exigiu `Origin` da lista nas
/// mutações e recusou cookie legado e credencial na query (mesma leitura de `c5_conteudo.rs`).
/// 2FA (`PS-N3`) fica desligado aqui: a Onda 3 não o exige hoje e o C3 ainda não diz se a
/// instalação o liga (pedido pra fatia Z).
fn contexto_c5(
    ator: &Ator,
    cred: &Credencial,
    cab: &HeaderMap,
    papel_area: &str,
    pessoa_c5: String,
    terminal_habilitado: bool,
) -> Result<ContextoAcessoTerminal, ErroApi> {
    let papel_conta = match ator.papel {
        Papel::Administrador => PapelConta::Administrador,
        Papel::Usuario => PapelConta::Usuario,
    };
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        Some("leitura") => EscopoAparelho::Leitura,
        Some("operacao") => EscopoAparelho::Operacao,
        Some("admin") => EscopoAparelho::Admin,
        Some(_) => {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Escopo de aparelho inválido.",
                false,
            ));
        }
        None if papel_conta.eh_administrador() => EscopoAparelho::Admin,
        None => EscopoAparelho::Operacao,
    };
    let papel = match papel_area {
        "administrador" => PapelArea::Administrador,
        "operador" => PapelArea::Operador,
        // Valor desconhecido vale o mínimo (falha fechada).
        _ => PapelArea::SomenteLeitura,
    };
    Ok(ContextoAcessoTerminal {
        auth: ContextoAutorizacaoC5 {
            autenticado: true,
            cookie_legado_ou_auxiliar: false,
            parametro_proibido_na_query: false,
            autenticado_por_cookie: cred.modo == "cookie",
            origem_nativa_com_cookie: false,
            origem_valida: true,
            fetch_site: FetchSite::parsear_cabecalho(
                cab.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            ),
            tipo_ator: TipoAtorC5::Pessoa,
            papel_conta,
            escopo_acesso: EscopoAcessoConta::Completo,
            escopo_aparelho,
            nivel3_confirmado: false,
            papel_area: Some(papel),
            area_arquivada: false,
            autorizado_no_s22: true,
        },
        pessoa_atual: pessoa_c5,
        dono_sessao: None,
        terminal_habilitado,
        dois_fatores_habilitado_instalacao: false,
        dois_fatores_ativo_conta: false,
    })
}

async fn autorizar_terminal(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cred: &Credencial,
    area_id: &str,
    cab: &HeaderMap,
    mutacao: bool,
) -> Result<CtxTerm, ErroApi> {
    let ator = ident.ator()?;
    if mutacao {
        validar_cabecalho_acao(cab)?;
    }
    if !ator.humano() {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Terminal PTY exige sessão humana.",
            false,
        ));
    }
    if srv.cfg.terminal.exigir_admin && !ator.admin() {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Terminal PTY restrito a administradores nesta instalação.",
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
                "Contas com escopo so_apps não acessam o terminal da VPS.",
                false,
            ));
        }
        None if srv.cfg.token_pessoa_teste_permitido() => {}
        None | Some(_) => {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Conta sem escopo autorizado para o terminal da VPS.",
                false,
            ));
        }
    }
    if !srv.cfg.terminal.habilitado {
        return Err(ErroApi::novo(
            503,
            "terminal.desabilitado",
            "Terminal PTY desabilitado nesta instalação.",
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
    // Exige escrita na área: contas `somente_leitura` não abrem shell na área.
    let (area, papel) = nucleo
        .areas_srv
        .autorizar_ativa(&ator, area_id, true)
        .await?;
    // I-2j: no C5 a pessoa é a chave que `areas_membros` guarda (a mesma que o C5 confere).
    let pessoa_c5 = nucleo.areas_srv.chave_canonica_membro(&ator.pessoa);
    let c5 = contexto_c5(
        &ator,
        cred,
        cab,
        &papel,
        pessoa_c5,
        srv.cfg.terminal.habilitado,
    )?;
    Ok(CtxTerm {
        ator,
        pessoa_norm,
        area,
        estado: estado_srv(srv),
        nucleo: Arc::clone(nucleo),
        c5,
    })
}

fn parsear_json_corpo<T: serde::de::DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    if corpo.is_empty() {
        return serde_json::from_slice(b"{}")
            .map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")));
    }
    serde_json::from_slice(corpo).map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")))
}

fn clamp_geometria(cols: Option<u16>, rows: Option<u16>) -> (u16, u16) {
    (
        cols.unwrap_or(COLS_PADRAO).clamp(COLS_MIN, COLS_MAX),
        rows.unwrap_or(ROWS_PADRAO).clamp(ROWS_MIN, ROWS_MAX),
    )
}

fn resolver_shell(cfg_shell: Option<&Path>) -> PathBuf {
    if let Some(p) = cfg_shell
        && p.is_file()
    {
        return p.to_path_buf();
    }
    let bash = Path::new("/bin/bash");
    if bash.is_file() {
        bash.to_path_buf()
    } else {
        PathBuf::from("/bin/sh")
    }
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn confinar_cwd_area(raiz: &Path, subpasta: Option<&str>) -> Result<PathBuf, ErroApi> {
    if crate::config::caminho_raiz_proibido(raiz) {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz da área recusada pela política de segurança (PS-A1).",
            false,
        ));
    }
    let raiz_fd = openat(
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
        _ => ErroApi::interno(&format!("abrir raiz da área para terminal: {e}")),
    })?;
    let raiz_real = std::fs::canonicalize(raiz).map_err(|_| {
        ErroApi::novo(
            404,
            "area.raiz_indisponivel",
            "Pasta raiz da área indisponível.",
            false,
        )
    })?;
    if crate::config::caminho_raiz_proibido(&raiz_real) {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz canônica da área recusada pela política de segurança (PS-A1).",
            false,
        ));
    }
    let Some(sub) = subpasta.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(raiz_real);
    };
    let rel = validar_caminho_relativo(sub, false)?;
    if classificar_sensivel(&rel) != NivelSensivel::Normal {
        return Err(ErroApi::novo(
            403,
            "arquivo.trancado",
            "Pasta inicial protegida pela política de segurança (PS-A6).",
            false,
        ));
    }
    // openat2 garante no kernel que não há symlink escape, travessia ou cruzamento de mount.
    let _sub_fd = openat2_confinado(
        &raiz_fd,
        &rel,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| match e {
        Errno::LOOP => ErroApi::novo(
            403,
            "arquivo.link_nao_seguido",
            "Links simbólicos não são seguidos no diretório inicial do terminal (PS-A3).",
            false,
        ),
        Errno::XDEV => ErroApi::novo(
            403,
            "arquivo.fora_da_area",
            "Diretório inicial fora dos limites da área (PS-A3).",
            false,
        ),
        Errno::NOENT | Errno::NOTDIR => ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Subpasta inicial não encontrada na área.",
            false,
        ),
        _ => ErroApi::interno(&format!("openat2 cwd terminal: {e}")),
    })?;
    let alvo = std::fs::canonicalize(raiz_real.join(&rel)).map_err(|_| {
        ErroApi::novo(
            404,
            "arquivo.nao_encontrado",
            "Subpasta inicial indisponível.",
            false,
        )
    })?;
    if !alvo.starts_with(&raiz_real) {
        return Err(ErroApi::novo(
            403,
            "arquivo.fora_da_area",
            "Diretório inicial fora dos limites da área (PS-A3).",
            false,
        ));
    }
    Ok(alvo)
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn abrir_pty_e_lancar(
    cwd: &Path,
    shell: &Path,
    cols: u16,
    rows: u16,
) -> Result<(File, File, Child), ErroApi> {
    let master_fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .map_err(|e| ErroApi::interno(&format!("openpt: {e}")))?;
    grantpt(&master_fd).map_err(|e| ErroApi::interno(&format!("grantpt: {e}")))?;
    unlockpt(&master_fd).map_err(|e| ErroApi::interno(&format!("unlockpt: {e}")))?;
    tcsetwinsize(
        &master_fd,
        Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )
    .map_err(|e| ErroApi::interno(&format!("tcsetwinsize inicial: {e}")))?;

    #[cfg(target_os = "linux")]
    let slave_fd = ioctl_tiocgptpeer(
        &master_fd,
        OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
    )
    .map_err(|e| ErroApi::interno(&format!("ioctl_tiocgptpeer: {e}")))?;

    #[cfg(not(target_os = "linux"))]
    let slave_fd = {
        let pts = ptsname(&master_fd, Vec::new())
            .map_err(|e| ErroApi::interno(&format!("ptsname: {e}")))?;
        openat(
            CWD,
            pts.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| ErroApi::interno(&format!("abrir slave pty: {e}")))?
    };

    let master_write = File::from(master_fd);
    let master_read = master_write
        .try_clone()
        .map_err(|e| ErroApi::interno(&format!("duplicar master pty: {e}")))?;

    let slave_in = File::from(slave_fd);
    let slave_out = slave_in
        .try_clone()
        .map_err(|e| ErroApi::interno(&format!("duplicar slave stdout: {e}")))?;
    let slave_err = slave_in
        .try_clone()
        .map_err(|e| ErroApi::interno(&format!("duplicar slave stderr: {e}")))?;

    let setsid_bin = Path::new("/usr/bin/setsid");
    let mut cmd = if setsid_bin.is_file() {
        let mut c = Command::new(setsid_bin);
        c.arg("-c").arg("--").arg(shell);
        c
    } else {
        Command::new(shell)
    };
    cmd.stdin(Stdio::from(slave_in))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err))
        .current_dir(cwd)
        .env_clear()
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", cwd)
        .env("PWD", cwd)
        .env("SHELL", shell)
        .env("COLUMNS", cols.to_string())
        .env("LINES", rows.to_string());

    let child = cmd
        .spawn()
        .map_err(|e| ErroApi::interno(&format!("iniciar shell no PTY: {e}")))?;

    Ok((master_write, master_read, child))
}

/// Decodifica bytes lidos do PTY preservando sequências UTF-8 válidas quebradas na fronteira
/// entre duas leituras consecutivas.
fn drenar_utf8_incremental(pendente: &mut Vec<u8>) -> String {
    let mut out = String::new();
    loop {
        match std::str::from_utf8(pendente) {
            Ok(s) => {
                out.push_str(s);
                pendente.clear();
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0
                    && let Ok(s) = std::str::from_utf8(&pendente[..valid])
                {
                    out.push_str(s);
                }
                match e.error_len() {
                    Some(inval_len) => {
                        out.push('\u{FFFD}');
                        pendente.drain(..valid + inval_len);
                    }
                    None => {
                        // Prefixo incompleto de caractere UTF-8 multi-byte: guarda para a próxima leitura.
                        pendente.drain(..valid);
                        break;
                    }
                }
            }
        }
    }
    out
}

fn iniciar_leitor_pty(sessao: Arc<SessaoPty>, mut master_read: File, mut child: Child) {
    let nome_fio = format!("pty-{}", sessao.id.chars().take(12).collect::<String>());
    let _ = std::thread::Builder::new().name(nome_fio).spawn(move || {
        let mut buf = [0u8; 4096];
        let mut pendente: Vec<u8> = Vec::with_capacity(8);
        loop {
            match master_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    pendente.extend_from_slice(&buf[..n]);
                    let texto = drenar_utf8_incremental(&mut pendente);
                    if !texto.is_empty() {
                        sessao.tocar();
                        let seq = sessao.prox_seq.fetch_add(1, Ordering::AcqRel);
                        travar(&sessao.historico).empurrar(seq, texto.clone());
                        let _ = sessao.tx.send(EventoTerminal::Saida { seq, dados: texto });
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // EIO é o EOF esperado no lado mestre do PTY Linux quando o slave fecha.
                Err(_) => break,
            }
        }
        if !pendente.is_empty() {
            let resto = String::from_utf8_lossy(&pendente).into_owned();
            if !resto.is_empty() {
                let seq = sessao.prox_seq.fetch_add(1, Ordering::AcqRel);
                travar(&sessao.historico).empurrar(seq, resto.clone());
                let _ = sessao.tx.send(EventoTerminal::Saida { seq, dados: resto });
            }
        }
        let codigo_saida = match child.wait() {
            Ok(st) => st.code().unwrap_or(128),
            Err(_) => -1,
        };
        *travar(&sessao.codigo_saida) = Some(codigo_saida);
        sessao.ativo.store(false, Ordering::Release);
        {
            let mut g = travar(&sessao.master_escrita);
            *g = None;
        }
        let _ = sessao.tx.send(EventoTerminal::Fim { codigo_saida });
    });
}

// ------------------------------------------------------------ I-2j: registro no caderno 5

/// Grava no C5 o fim de uma sessão (`encerrar_sessao_terminal`, com auditoria e outbox).
/// `409 terminal.sessao_ja_encerrada` e `404` contam como já registrado (outra via fechou a
/// linha: cascata, colheita). Outro erro só vira registro com o código (nunca entrada/saída) e
/// devolve `false`: a colheita do C5 fecha a linha depois. Não segura trava através do `.await`.
async fn registrar_fim_c5(
    nucleo: &NucleoDominio,
    ctx: &ContextoAcessoTerminal,
    area_id: &str,
    sessao_id: &str,
    codigo_saida: Option<i32>,
    motivo: MotivoEncerramentoTerminal,
) -> bool {
    match nucleo
        .c5
        .encerrar_sessao_terminal(
            ctx,
            area_id,
            sessao_id,
            codigo_saida,
            motivo,
            util::agora_unix(),
        )
        .await
    {
        Ok(_) => true,
        Err(e) if e.status == 409 || e.status == 404 => true,
        Err(e) => {
            util::registrar(&format!(
                "terminal: registrar fim da sessão {sessao_id} no C5 falhou ({} {})",
                e.status, e.codigo
            ));
            false
        }
    }
}

/// Igual a [`registrar_fim_c5`] para uma sessão em memória, uma vez só (`fim_registrado`).
async fn registrar_fim_sessao(
    nucleo: &NucleoDominio,
    sessao: &SessaoPty,
    motivo: MotivoEncerramentoTerminal,
) -> bool {
    if sessao.fim_registrado.load(Ordering::Acquire) {
        return true;
    }
    let codigo = *travar(&sessao.codigo_saida);
    let ok = registrar_fim_c5(
        nucleo,
        &sessao.ctx_c5,
        &sessao.area_id,
        &sessao.id,
        codigo,
        motivo,
    )
    .await;
    if ok {
        sessao.fim_registrado.store(true, Ordering::Release);
    }
    ok
}

/// O banco disse que a sessão não está mais ativa (cascata, colheita): o PTY cai aqui também.
fn derrubar_pty_por_banco(estado: &EstadoTerminal, sessao: &SessaoPty) {
    sessao.fim_registrado.store(true, Ordering::Release);
    sessao.encerrar_forca(false, 0);
    travar(&estado.sessoes).remove(&sessao.id);
}

/// Linhas `ativa` da própria pessoa nesta área que **não** têm PTY em memória e são de antes
/// deste processo (o shell morreu no reinício). Fecha com `saida_shell` usando o contexto da
/// própria pessoa (o C5 só deixa o dono fechar). Melhor esforço: erro só vira registro, e a
/// abertura segue (os tetos do C5 decidem). Linhas deste processo nunca entram (sem corrida com
/// uma abertura em andamento, que grava a linha antes de pôr o PTY no mapa).
async fn fechar_orfas_da_pessoa(ctx: &CtxTerm) -> usize {
    let agora_s = util::agora_unix();
    let linhas = match ctx
        .nucleo
        .c5
        .listar_sessoes_terminal_ativas(&ctx.c5, &ctx.area.id, agora_s)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            util::registrar(&format!(
                "terminal: listar sessões órfãs no C5 falhou ({} {})",
                e.status, e.codigo
            ));
            return 0;
        }
    };
    let orfas: Vec<String> = {
        let mapa = travar(&ctx.estado.sessoes);
        linhas
            .into_iter()
            .filter(|l| {
                l.criado_em < ctx.estado.criado_em_s && !mapa.contains_key(&l.sessao_term_id)
            })
            .map(|l| l.sessao_term_id)
            .collect()
    };
    let mut n = 0;
    for id in orfas {
        if registrar_fim_c5(
            &ctx.nucleo,
            &ctx.c5,
            &ctx.area.id,
            &id,
            None,
            MotivoEncerramentoTerminal::SaidaShell,
        )
        .await
        {
            n += 1;
        }
    }
    n
}

/// I-2j, para a cascata de arquivamento (I-2c chama C5 `revogar_sessoes_terminal_area`, que só
/// fecha as linhas): encerra **agora** os PTY vivos da área neste `servico`. Devolve quantos.
/// Síncrona e sem banco; quem chama já gravou o fim pelo C5. Quem liga é a fatia Z.
#[allow(dead_code)]
pub(crate) fn encerrar_ptys_area(srv: &Srv, area_id: &str) -> usize {
    encerrar_ptys_onde(srv, |s| s.area_id == area_id)
}

/// I-2j, para a cascata de suspensão/encerramento de conta (I-2a chama C5
/// `revogar_sessoes_terminal_pessoa`): encerra agora os PTY vivos da pessoa. `pessoa` vale pela
/// conta (minúsculas) ou pela chave de membro gravada no C5. Quem liga é a fatia Z.
#[allow(dead_code)]
pub(crate) fn encerrar_ptys_pessoa(srv: &Srv, pessoa: &str) -> usize {
    let p = pessoa.trim().to_ascii_lowercase();
    if p.is_empty() {
        return 0;
    }
    encerrar_ptys_onde(srv, |s| {
        s.dono_pessoa == p || s.ctx_c5.pessoa_atual.trim().to_ascii_lowercase() == p
    })
}

#[allow(dead_code)]
fn encerrar_ptys_onde(srv: &Srv, filtro: impl Fn(&SessaoPty) -> bool) -> usize {
    let est = {
        let mapa = travar(estados_globais());
        mapa.get(&srv.servidor).cloned()
    };
    let Some(est) = est else {
        return 0;
    };
    let alvo: Vec<Arc<SessaoPty>> = {
        let mut m = travar(&est.sessoes);
        let mut ids: Vec<String> = Vec::new();
        for (id, s) in m.iter() {
            let sessao: &SessaoPty = s;
            if filtro(sessao) {
                ids.push(id.clone());
            }
        }
        ids.iter().filter_map(|id| m.remove(id)).collect()
    };
    for s in &alvo {
        s.fim_registrado.store(true, Ordering::Release);
        s.encerrar_forca(false, 0);
    }
    alvo.len()
}

// ------------------------------------------------------------ handlers HTTP/SSE

async fn listar_sessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(area_id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    // I-2j: a lista segue sendo a dos PTY vivos em memória (só eles aceitam fluxo e entrada);
    // linha `ativa` órfã de reinício fica no banco "sem cliente" até a colheita.
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, false).await?;
    let mut lista: Vec<Value> = travar(&ctx.estado.sessoes)
        .values()
        .filter(|s| s.dono_pessoa == ctx.pessoa_norm && s.area_id == ctx.area.id)
        .map(|s| s.resumo_json())
        .collect();
    lista.sort_by(|a, b| a["criado_em"].as_str().cmp(&b["criado_em"].as_str()));

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "sessoes": lista,
            "teto": srv.cfg.terminal.teto_sessoes_pessoa,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarSessao {
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    titulo: Option<String>,
    #[serde(default)]
    pasta: Option<String>,
}

async fn criar_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(area_id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, true).await?;
    let rota_idem = format!("/api/v1/areas/{}/terminal/sessoes", ctx.area.id);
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

    let req: CorpoCriarSessao = parsear_json_corpo(&corpo)?;
    let (cols, rows) = clamp_geometria(req.cols, req.rows);

    // Conferência de teto por pessoa (padrão 8) e teto global (64).
    {
        let mapa = travar(&ctx.estado.sessoes);
        let ativas_total = mapa
            .values()
            .filter(|s| s.ativo.load(Ordering::Acquire))
            .count();
        if ativas_total >= TETO_SESSOES_GLOBAL {
            return Err(ErroApi::novo(
                429,
                "terminal.limite_global",
                "Limite global de terminais ativos atingido.",
                true,
            ));
        }
        let ativas_pessoa = mapa
            .values()
            .filter(|s| s.dono_pessoa == ctx.pessoa_norm && s.ativo.load(Ordering::Acquire))
            .count();
        if ativas_pessoa >= srv.cfg.terminal.teto_sessoes_pessoa {
            return Err(ErroApi::novo(
                429,
                "terminal.limite_sessoes",
                &format!(
                    "Limite de {} terminais ativos por pessoa atingido.",
                    srv.cfg.terminal.teto_sessoes_pessoa
                ),
                true,
            ));
        }
    }

    let raiz = PathBuf::from(&ctx.area.caminho);
    #[cfg(unix)]
    let cwd_real = confinar_cwd_area(&raiz, req.pasta.as_deref())?;
    #[cfg(not(unix))]
    return Err(ErroApi::interno("terminal PTY requer unix"));

    let shell = resolver_shell(srv.cfg.terminal.shell.as_deref());
    let titulo = req
        .titulo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(60).collect::<String>())
        .unwrap_or_else(|| format!("Terminal · {}", ctx.area.nome));

    // I-2j: registro no C5 ANTES do shell (falha fechada: sem linha e auditoria, sem shell).
    // Primeiro fecha as linhas órfãs da própria pessoa nesta área (shell morto num reinício),
    // para que não ocupem o teto do banco. O id da sessão passa a ser o `sessao_term_id` do C5.
    let _ = fechar_orfas_da_pessoa(&ctx).await;
    let registro = ctx
        .nucleo
        .c5
        .abrir_sessao_terminal(
            &ctx.c5,
            &politica_no(&srv),
            &PedidoAbrirTerminalRepo {
                area_id: ctx.area.id.clone(),
                no_id: NO_LOCAL.to_owned(),
                raiz_area: ctx.area.caminho.clone(),
                pasta_rel_bruta: req.pasta.clone(),
                cols,
                rows,
            },
            util::agora_unix(),
            &RegrasCaminhoAditivas::default(),
        )
        .await
        .map_err(erro_c5)?;
    let id = registro.sessao_term_id;
    // Z8: a abertura foi para o outbox do C5 na mesma transação: acorda o dreno central.
    crate::i2_manutencao::cutucar_dreno(&srv);

    #[cfg(unix)]
    let (master_write, master_read, child) = match abrir_pty_e_lancar(&cwd_real, &shell, cols, rows)
    {
        Ok(t) => t,
        Err(e) => {
            // O shell não subiu: fecha a linha recém-aberta (melhor esforço).
            let _ = registrar_fim_c5(
                &ctx.nucleo,
                &ctx.c5,
                &ctx.area.id,
                &id,
                None,
                MotivoEncerramentoTerminal::SaidaShell,
            )
            .await;
            return Err(e);
        }
    };

    let pgid = i32::try_from(child.id()).unwrap_or(0);
    let (tx, _) = broadcast::channel(256);
    let agora_iso = util::agora();
    let agora_unix = util::agora_unix();
    let sessao = Arc::new(SessaoPty {
        id: id.clone(),
        dono_pessoa: ctx.pessoa_norm.clone(),
        area_id: ctx.area.id.clone(),
        titulo,
        criado_em: agora_iso,
        pgid,
        cols: AtomicU16::new(cols),
        rows: AtomicU16::new(rows),
        ativo: AtomicBool::new(true),
        encerrada_manual: AtomicBool::new(false),
        ultima_atividade_unix: AtomicI64::new(agora_unix),
        prox_seq: AtomicU64::new(1),
        codigo_saida: Mutex::new(None),
        master_escrita: Arc::new(Mutex::new(Some(master_write))),
        historico: Mutex::new(HistoricoSaida::default()),
        tx,
        ctx_c5: ctx.c5.clone(),
        fim_registrado: AtomicBool::new(false),
    });

    // Registra sob a trava reconfirmando o teto sob concorrência.
    // I-2j: a decisão sai do bloco da trava para gravar o fim no C5 sem segurá-la no `.await`.
    let excedeu = {
        let mut mapa = travar(&ctx.estado.sessoes);
        let ativas_pessoa = mapa
            .values()
            .filter(|s| s.dono_pessoa == ctx.pessoa_norm && s.ativo.load(Ordering::Acquire))
            .count();
        if ativas_pessoa >= srv.cfg.terminal.teto_sessoes_pessoa {
            true
        } else {
            mapa.insert(id.clone(), Arc::clone(&sessao));
            false
        }
    };
    {
        if excedeu {
            sessao.encerrar_forca(false, 0);
            let _ =
                registrar_fim_sessao(&ctx.nucleo, &sessao, MotivoEncerramentoTerminal::SaidaShell)
                    .await;
            return Err(ErroApi::novo(
                429,
                "terminal.limite_sessoes",
                &format!(
                    "Limite de {} terminais ativos por pessoa atingido.",
                    srv.cfg.terminal.teto_sessoes_pessoa
                ),
                true,
            ));
        }
    }

    iniciar_leitor_pty(Arc::clone(&sessao), master_read, child);

    srv.banco.auditar(json!({
        "tipo": "terminal.abrir",
        "pessoa": ctx.ator.pessoa,
        "area": ctx.area.id,
        "sessao": id,
    }));

    let resp_val = json!({
        "ok": true,
        "sessao": sessao.resumo_json(),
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

#[derive(Deserialize)]
struct QueryFluxo {
    #[serde(default)]
    desde: Option<u64>,
}

async fn fluxo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, id)): AxumPath<(String, String)>,
    Query(q): Query<QueryFluxo>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, false).await?;
    let sessao = ctx.exigir_sessao_minha(&id)?;

    let Some(vaga) = srv
        .fluxos
        .pegar(&ctx.ator.pessoa, srv.cfg.limites.fluxos_por_pessoa)
    else {
        return Err(crate::seguranca::muitos(
            "Limite de fluxos simultâneos atingido.",
        ));
    };

    // I-2j: conta este cliente no C5 (a colheita por ociosidade olha `clientes_conectados`).
    // Linha encerrada ou sumida no banco (cascata, colheita): o PTY cai aqui e o fluxo recusa.
    // Outro erro do banco: recusa também (falha fechada; o cliente reconecta).
    if let Err(e) = ctx
        .nucleo
        .c5
        .conectar_cliente_terminal(&ctx.c5, &ctx.area.id, &id, util::agora_unix())
        .await
    {
        if e.status == 409 || e.status == 404 {
            derrubar_pty_por_banco(&ctx.estado, &sessao);
        }
        return Err(erro_c5(e));
    }
    let nucleo_fim = Arc::clone(&ctx.nucleo);
    let ctx_c5_fim = ctx.c5.clone();
    let area_fim = ctx.area.id.clone();
    let id_fim = id.clone();

    let desde = cab
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or(q.desde)
        .unwrap_or(0);

    // Assina broadcast ANTES de copiar histórico para não perder nenhum bloco na fronteira.
    let mut rx_live = sessao.tx.subscribe();
    let historico_inicial = travar(&sessao.historico).desde(desde);
    let ja_encerrado = if !sessao.ativo.load(Ordering::Acquire) {
        *travar(&sessao.codigo_saida)
    } else {
        None
    };

    let mut derrubar_sessao = cred
        .sessao_web
        .as_deref()
        .map(|r| srv.web.assinar_derrubada(r));
    let mut derrubar_area = srv.assinar_derrubada_area(&ctx.ator.pessoa, &ctx.area.id);

    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(64);
    let encaminhar = async move {
        let _vaga = vaga;
        let mut ultimo_enviado = desde;
        for (seq, dados) in historico_inicial {
            if seq <= ultimo_enviado {
                continue;
            }
            let ev = Event::default()
                .id(seq.to_string())
                .event("saida")
                .data(json!({ "seq": seq, "dados": dados }).to_string());
            if tx.send(ev).await.is_err() {
                return;
            }
            ultimo_enviado = seq;
        }
        if let Some(codigo) = ja_encerrado {
            let _ = tx
                .send(
                    Event::default()
                        .event("fim")
                        .data(json!({ "codigo_saida": codigo }).to_string()),
                )
                .await;
            return;
        }

        loop {
            let proximo = match derrubar_sessao.as_mut() {
                Some(ds) => tokio::select! {
                    r = rx_live.recv() => Some(r),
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
                    r = rx_live.recv() => Some(r),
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
            let Some(res) = proximo else {
                break;
            };
            match res {
                Ok(EventoTerminal::Saida { seq, dados }) => {
                    if seq <= ultimo_enviado {
                        continue;
                    }
                    let ev = Event::default()
                        .id(seq.to_string())
                        .event("saida")
                        .data(json!({ "seq": seq, "dados": dados }).to_string());
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                    ultimo_enviado = seq;
                }
                Ok(EventoTerminal::Fim { codigo_saida }) => {
                    let _ = tx
                        .send(
                            Event::default()
                                .event("fim")
                                .data(json!({ "codigo_saida": codigo_saida }).to_string()),
                        )
                        .await;
                    break;
                }
                Ok(EventoTerminal::Ocioso { ocioso_s }) => {
                    let _ = tx
                        .send(
                            Event::default()
                                .event("ocioso")
                                .data(json!({ "ocioso_s": ocioso_s }).to_string()),
                        )
                        .await;
                    break;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Recupera lacuna pelo histórico em memória e segue sem travar.
                    let falta = travar(&sessao.historico).desde(ultimo_enviado);
                    for (seq, dados) in falta {
                        if seq <= ultimo_enviado {
                            continue;
                        }
                        let ev = Event::default()
                            .id(seq.to_string())
                            .event("saida")
                            .data(json!({ "seq": seq, "dados": dados }).to_string());
                        if tx.send(ev).await.is_err() {
                            return;
                        }
                        ultimo_enviado = seq;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    };
    // Z8 K6: o desconto do cliente no C5 é uma guarda com `Drop` que mora dentro da tarefa do
    // encaminhamento. Sai do escopo em qualquer caminho: fim normal, pânico (o futuro é solto no
    // desenrolar) ou tarefa abortada/runtime desligando (o futuro é solto sem terminar).
    let guarda = AoSair::nova(move || {
        disparar_desconto_cliente(nucleo_fim, ctx_c5_fim, area_fim, id_fim);
    });
    tokio::spawn(async move {
        let _guarda = guarda;
        encaminhar.await;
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

/// Z8 K6: roda `f` uma vez quando sai do escopo (inclusive no desenrolar de um pânico e quando o
/// futuro que a guarda está é solto sem terminar).
struct AoSair<F: FnOnce()> {
    f: Option<F>,
}

impl<F: FnOnce()> AoSair<F> {
    fn nova(f: F) -> Self {
        Self { f: Some(f) }
    }
}

impl<F: FnOnce()> Drop for AoSair<F> {
    fn drop(&mut self) {
        if let Some(f) = self.f.take() {
            f();
        }
    }
}

/// I-2j/Z8 K6: o cliente saiu (qualquer caminho): desconta no C5 numa tarefa nova (o `Drop` não
/// espera). Linha já encerrada (`409`) ou sumida (`404`) não é erro; outro erro só vira registro
/// com o código. Sem runtime (processo descendo), só registra: a reconciliação de boot
/// (`reconciliar_clientes_terminal_no_boot`) zera a conta.
fn disparar_desconto_cliente(
    nucleo: Arc<NucleoDominio>,
    ctx_c5: ContextoAcessoTerminal,
    area: String,
    id: String,
) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        util::registrar(&format!(
            "terminal: sem runtime para descontar o cliente da sessão {id}"
        ));
        return;
    };
    rt.spawn(async move {
        if let Err(e) = nucleo
            .c5
            .desconectar_cliente_terminal(&ctx_c5, &area, &id, util::agora_unix())
            .await
            && e.status != 409
            && e.status != 404
        {
            util::registrar(&format!(
                "terminal: descontar cliente da sessão {id} no C5 falhou ({} {})",
                e.status, e.codigo
            ));
        }
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEntrada {
    dados: String,
}

async fn enviar_entrada(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, true).await?;
    let sessao = ctx.exigir_sessao_minha(&id)?;
    let req: CorpoEntrada = parsear_json_corpo(&corpo)?;

    if req.dados.len() > srv.cfg.terminal.max_entrada_bytes {
        return Err(ErroApi::novo(
            413,
            "terminal.entrada_grande",
            &format!(
                "Entrada excede o limite de {} bytes.",
                srv.cfg.terminal.max_entrada_bytes
            ),
            false,
        ));
    }
    if !sessao.ativo.load(Ordering::Acquire) {
        return Err(ErroApi::novo(
            409,
            "terminal.encerrado",
            "Sessão de terminal já encerrada.",
            false,
        ));
    }

    let bytes = req.dados.into_bytes();
    let master_ref = Arc::clone(&sessao.master_escrita);
    let escrita_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut g = travar(&master_ref);
        let Some(arq) = g.as_mut() else {
            return Err("encerrado".to_owned());
        };
        arq.write_all(&bytes).map_err(|e| e.to_string())?;
        arq.flush().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("tarefa escrita terminal: {e}")))?;

    match escrita_res {
        Ok(()) => {
            sessao.tocar();
            // Jamais registra conteúdo digitado (pode conter senhas).
            Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
        }
        Err(ref m) if m == "encerrado" => Err(ErroApi::novo(
            409,
            "terminal.encerrado",
            "Sessão de terminal já encerrada.",
            false,
        )),
        Err(e) => Err(ErroApi::interno(&format!("escrever no PTY: {e}"))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRedimensionar {
    cols: u16,
    rows: u16,
}

async fn redimensionar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, true).await?;
    let sessao = ctx.exigir_sessao_minha(&id)?;
    let req: CorpoRedimensionar = parsear_json_corpo(&corpo)?;
    let (cols, rows) = clamp_geometria(Some(req.cols), Some(req.rows));

    // I-2j: grava `cols/rows` no C5 antes de mexer no PTY. Linha encerrada ou sumida no banco:
    // o PTY cai aqui; outro erro: recusa sem redimensionar (falha fechada).
    if let Err(e) = ctx
        .nucleo
        .c5
        .redimensionar_sessao_terminal(&ctx.c5, &ctx.area.id, &id, cols, rows, util::agora_unix())
        .await
    {
        if e.status == 409 || e.status == 404 {
            derrubar_pty_por_banco(&ctx.estado, &sessao);
        }
        return Err(erro_c5(e));
    }

    #[cfg(unix)]
    {
        let g = travar(&sessao.master_escrita);
        let Some(arq) = g.as_ref() else {
            return Err(ErroApi::novo(
                409,
                "terminal.encerrado",
                "Sessão de terminal já encerrada.",
                false,
            ));
        };
        tcsetwinsize(
            arq,
            Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .map_err(|e| ErroApi::interno(&format!("tcsetwinsize: {e}")))?;
    }

    sessao.cols.store(cols, Ordering::Relaxed);
    sessao.rows.store(rows, Ordering::Relaxed);
    sessao.tocar();

    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "cols": cols, "rows": rows })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSinal {
    sinal: String,
}

#[cfg(unix)]
#[allow(clippy::result_large_err)]
fn parsear_sinal(nome: &str) -> Result<Signal, ErroApi> {
    match nome.trim().to_ascii_uppercase().as_str() {
        "SIGINT" | "INT" => Ok(Signal::INT),
        "SIGTERM" | "TERM" => Ok(Signal::TERM),
        "SIGKILL" | "KILL" => Ok(Signal::KILL),
        "SIGHUP" | "HUP" => Ok(Signal::HUP),
        "SIGQUIT" | "QUIT" => Ok(Signal::QUIT),
        _ => Err(ErroApi::novo(
            400,
            "terminal.sinal_invalido",
            "Sinal não permitido (use SIGINT, SIGTERM, SIGKILL, SIGHUP ou SIGQUIT).",
            false,
        )),
    }
}

async fn enviar_sinal(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, true).await?;
    let sessao = ctx.exigir_sessao_minha(&id)?;
    let req: CorpoSinal = parsear_json_corpo(&corpo)?;
    #[cfg(unix)]
    {
        let sig = parsear_sinal(&req.sinal)?;
        sessao.sinalizar_grupo(sig);
    }
    sessao.tocar();
    srv.banco.auditar(json!({
        "tipo": "terminal.sinal",
        "pessoa": ctx.ator.pessoa,
        "area": ctx.area.id,
        "sessao": id,
        "sinal": req.sinal.trim().to_ascii_uppercase(),
    }));
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoFechar {
    #[serde(default)]
    sinal: Option<String>,
}

async fn fechar_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((area_id, id)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let ctx = autorizar_terminal(&srv, &ident, &cred, &area_id, &cab, true).await?;
    let sessao = ctx.exigir_sessao_minha(&id)?;
    let req: CorpoFechar = parsear_json_corpo(&corpo)?;

    #[cfg(unix)]
    if let Some(ref s) = req.sinal {
        let sig = parsear_sinal(s)?;
        if sig == Signal::INT {
            sessao.sinalizar_grupo(Signal::INT);
            sessao.tocar();
            return Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response());
        }
    }

    sessao.encerrar_forca(false, 0);
    travar(&ctx.estado.sessoes).remove(&id);
    // I-2j: o shell já caiu (o lado seguro vem primeiro); agora grava o fim no C5. Falha ao
    // gravar não muda a resposta: o processo está morto e a colheita do C5 fecha a linha.
    let _ = registrar_fim_sessao(
        &ctx.nucleo,
        &sessao,
        MotivoEncerramentoTerminal::FechadoPeloUsuario,
    )
    .await;
    crate::i2_manutencao::cutucar_dreno(&srv);

    srv.banco.auditar(json!({
        "tipo": "terminal.fechar",
        "pessoa": ctx.ator.pessoa,
        "area": ctx.area.id,
        "sessao": id,
    }));
    Ok((StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response())
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn geometria_com_clamp() {
        assert_eq!(clamp_geometria(None, None), (COLS_PADRAO, ROWS_PADRAO));
        assert_eq!(clamp_geometria(Some(5), Some(2)), (COLS_MIN, ROWS_MIN));
        assert_eq!(clamp_geometria(Some(999), Some(999)), (COLS_MAX, ROWS_MAX));
    }

    #[test]
    fn utf8_incremental_preserva_multibyte() {
        let mut pend = vec![0xC3]; // primeira metade de 'ç' (C3 A7)
        assert_eq!(drenar_utf8_incremental(&mut pend), "");
        assert_eq!(pend, vec![0xC3]);
        pend.push(0xA7);
        assert_eq!(drenar_utf8_incremental(&mut pend), "ç");
        assert!(pend.is_empty());
    }

    /// Z8 K6: a guarda roda no pânico da tarefa e quando a tarefa é abortada.
    #[tokio::test]
    async fn guarda_ao_sair_roda_no_panico_e_no_abort() {
        use std::sync::atomic::AtomicUsize;
        let contou = Arc::new(AtomicUsize::new(0));

        let c = Arc::clone(&contou);
        let g = AoSair::nova(move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        let h = tokio::spawn(async move {
            let _g = g;
            tokio::task::yield_now().await;
            #[allow(clippy::panic)]
            {
                panic!("pânico de teste no encaminhamento");
            }
        });
        let r = h.await;
        assert!(r.err().is_some_and(|e| e.is_panic()));
        assert_eq!(contou.load(Ordering::SeqCst), 1);

        let c = Arc::clone(&contou);
        let g = AoSair::nova(move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        let h = tokio::spawn(async move {
            let _g = g;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        h.abort();
        let r = h.await;
        assert!(r.err().is_some_and(|e| e.is_cancelled()));
        assert_eq!(contou.load(Ordering::SeqCst), 2);

        // Fim normal: uma vez só.
        let c = Arc::clone(&contou);
        {
            let _g = AoSair::nova(move || {
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(contou.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn historico_respeita_teto_e_filtra_desde() {
        let mut h = HistoricoSaida::default();
        h.empurrar(1, "um".to_owned());
        h.empurrar(2, "dois".to_owned());
        h.empurrar(3, "tres".to_owned());
        let d = h.desde(1);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].0, 2);
        assert_eq!(d[1].0, 3);
    }
}
