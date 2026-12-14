//! Terminal SSH interativo (`C13-19`): `pty-req` + `shell` num canal do pool, buffer circular
//! em RAM (`<= 512 KiB` ou `5.000` linhas) com sequência para reconexão (`Last-Event-ID`),
//! entrada `<= 64 KiB`, `window-change` e fechamento `EOF` → `HUP` → `TERM` → `KILL`.
//!
//! Nada do que passa pelo terminal é gravado: o buffer vive só na memória deste objeto.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use russh::{ChannelMsg, ChannelWriteHalf, Sig, client};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::dominio::modelo::validar_dimensoes_terminal;
use crate::pool::Emprestimo;
use crate::transporte::ErroSsh;

/// Teto do buffer circular em bytes.
pub const TETO_BUFFER_BYTES: usize = 512 * 1024;
/// Teto do buffer circular em linhas.
pub const TETO_BUFFER_LINHAS: usize = 5_000;
/// Teto de uma entrada.
pub const MAX_ENTRADA_BYTES: usize = 64 * 1024;

/// Um pedaço de saída com a sequência dele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedacoSaida {
    pub seq: u64,
    pub dados: Vec<u8>,
}

/// Leitura do buffer a partir de uma sequência.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeituraBuffer {
    pub pedacos: Vec<PedacoSaida>,
    /// `Some(seq_inicio)` quando parte do que foi pedido já saiu da janela (`event: truncado`).
    pub truncado_desde: Option<u64>,
}

/// Buffer circular por bytes e linhas.
#[derive(Debug, Default)]
pub struct BufferCircular {
    pedacos: VecDeque<PedacoSaida>,
    bytes: usize,
    linhas: usize,
    proxima_seq: u64,
}

impl BufferCircular {
    pub fn empurrar(&mut self, dados: &[u8]) -> u64 {
        self.proxima_seq += 1;
        let seq = self.proxima_seq;
        let dados = if dados.len() > TETO_BUFFER_BYTES {
            &dados[dados.len() - TETO_BUFFER_BYTES..]
        } else {
            dados
        };
        self.bytes += dados.len();
        self.linhas += dados.iter().filter(|&&b| b == b'\n').count();
        self.pedacos.push_back(PedacoSaida {
            seq,
            dados: dados.to_vec(),
        });
        while (self.bytes > TETO_BUFFER_BYTES || self.linhas > TETO_BUFFER_LINHAS)
            && self.pedacos.len() > 1
        {
            if let Some(p) = self.pedacos.pop_front() {
                self.bytes -= p.dados.len();
                self.linhas -= p.dados.iter().filter(|&&b| b == b'\n').count();
            }
        }
        seq
    }

    /// Pedaços com `seq > desde`.
    pub fn ler_desde(&self, desde: u64) -> LeituraBuffer {
        let primeira = self.pedacos.front().map_or(self.proxima_seq + 1, |p| p.seq);
        let truncado_desde = (desde + 1 < primeira && desde < self.proxima_seq).then_some(primeira);
        LeituraBuffer {
            pedacos: self
                .pedacos
                .iter()
                .filter(|p| p.seq > desde)
                .cloned()
                .collect(),
            truncado_desde,
        }
    }

    pub fn ultima_seq(&self) -> u64 {
        self.proxima_seq
    }
}

/// Como o terminal terminou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encerramento {
    pub codigo_saida: Option<u32>,
    pub motivo: String,
}

/// Terminal aberto.
pub struct TerminalSsh {
    pub terminal_id: String,
    escrita: Arc<ChannelWriteHalf<client::Msg>>,
    buffer: Arc<Mutex<BufferCircular>>,
    novidade: watch::Receiver<u64>,
    fim: watch::Receiver<Option<Encerramento>>,
    leitor: JoinHandle<()>,
    _emprestimo: Arc<Emprestimo>,
}

impl std::fmt::Debug for TerminalSsh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalSsh")
            .field("terminal_id", &self.terminal_id)
            .finish_non_exhaustive()
    }
}

impl Drop for TerminalSsh {
    fn drop(&mut self) {
        self.leitor.abort();
    }
}

/// Aspas simples POSIX para um caminho já validado (sem controles): `'` vira `'\''`.
pub fn citar_posix(texto: &str) -> String {
    format!("'{}'", texto.replace('\'', "'\\''"))
}

fn validar_pasta_inicial(pasta: &str) -> Result<(), Recusa> {
    if !pasta.starts_with('/')
        || pasta.len() > 4096
        || pasta.split('/').any(|s| s == "..")
        || pasta.chars().any(char::is_control)
    {
        return Err(Recusa::entrada_invalida("servidor.pasta_inicial_invalida"));
    }
    Ok(())
}

impl TerminalSsh {
    /// Abre `pty` + `shell`. `pasta_inicial` chega já resolvida por `realpath` e conferida contra
    /// `pastas_permitidas` pelo chamador; aqui só entra citada, nunca interpolada crua.
    pub async fn abrir(
        emprestimo: Emprestimo,
        terminal_id: &str,
        cols: u16,
        rows: u16,
        pasta_inicial: Option<&str>,
        vida_maxima: Duration,
    ) -> Result<Self, ErroSsh> {
        validar_dimensoes_terminal(cols, rows)?;
        if let Some(p) = pasta_inicial {
            validar_pasta_inicial(p)?;
        }
        let emprestimo = Arc::new(emprestimo);
        let canal = emprestimo.sessao().canal_sessao().await?;
        canal
            .request_pty(
                true,
                "xterm-256color",
                u32::from(cols),
                u32::from(rows),
                0,
                0,
                &[],
            )
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.pty_recusado")))?;
        canal
            .request_shell(true)
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.shell_recusado")))?;
        let (mut leitura, escrita) = canal.split();
        let escrita = Arc::new(escrita);
        if let Some(p) = pasta_inicial {
            let linha = format!("cd -- {} && clear\n", citar_posix(p));
            escrita
                .data_bytes(linha.into_bytes())
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.canal_fechado")))?;
        }
        let buffer = Arc::new(Mutex::new(BufferCircular::default()));
        let (novidade_tx, novidade) = watch::channel(0u64);
        let (fim_tx, fim) = watch::channel(None);
        let buf = Arc::clone(&buffer);
        let emp = Arc::clone(&emprestimo);
        let esc = Arc::clone(&escrita);
        let leitor = tokio::spawn(async move {
            let mut codigo = None;
            let limite = tokio::time::sleep(vida_maxima);
            tokio::pin!(limite);
            let motivo = loop {
                // `biased`: derrubada e fim do canal juntos contam como derrubada.
                tokio::select! {
                    biased;
                    () = &mut limite => break "vida_maxima",
                    () = emp.encerrada() => break "conexao_derrubada",
                    msg = leitura.wait() => match msg {
                        Some(ChannelMsg::Data { data }) => {
                            let seq = buf.lock().map(|mut b| b.empurrar(&data)).unwrap_or(0);
                            let _ = novidade_tx.send(seq);
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => codigo = Some(exit_status),
                        Some(ChannelMsg::Close) | None => break "saiu",
                        Some(_) => {}
                    },
                }
            };
            // O `russh` não fecha canal no `Drop`: na vida máxima (e na derrubada) o shell remoto
            // seguiria vivo até `fechar()` ou a queda da conexão.
            if motivo != "saiu" {
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    let _ = esc.eof().await;
                    let _ = esc.close().await;
                })
                .await;
            }
            let _ = fim_tx.send(Some(Encerramento {
                codigo_saida: codigo,
                motivo: motivo.to_owned(),
            }));
        });
        Ok(Self {
            terminal_id: terminal_id.to_owned(),
            escrita,
            buffer,
            novidade,
            fim,
            leitor,
            _emprestimo: emprestimo,
        })
    }

    /// Envia teclas (`<= 64 KiB`).
    pub async fn entrada(&self, dados: &[u8]) -> Result<(), ErroSsh> {
        if dados.is_empty() || dados.len() > MAX_ENTRADA_BYTES {
            return Err(ErroSsh::from(Recusa::entrada_invalida(
                "servidor.entrada_invalida",
            )));
        }
        if self.encerramento().is_some() {
            return Err(ErroSsh::from(Recusa::conflito(
                "servidor.terminal_encerrado",
            )));
        }
        self.escrita
            .data_bytes(dados.to_vec())
            .await
            .map_err(|_| ErroSsh::from(Recusa::conflito("servidor.terminal_encerrado")))
    }

    /// `window-change` (`20..=500 × 5..=200`).
    pub async fn redimensionar(&self, cols: u16, rows: u16) -> Result<(), ErroSsh> {
        validar_dimensoes_terminal(cols, rows)?;
        self.escrita
            .window_change(u32::from(cols), u32::from(rows), 0, 0)
            .await
            .map_err(|_| ErroSsh::from(Recusa::conflito("servidor.terminal_encerrado")))
    }

    /// Lê o buffer depois de `desde` (reconexão SSE).
    pub fn ler_desde(&self, desde: u64) -> LeituraBuffer {
        self.buffer
            .lock()
            .map(|b| b.ler_desde(desde))
            .unwrap_or(LeituraBuffer {
                pedacos: Vec::new(),
                truncado_desde: None,
            })
    }

    /// Espera saída nova depois de `seq` (ou o fim) até `prazo`.
    pub async fn esperar_novidade(&self, seq: u64, prazo: Duration) -> u64 {
        let mut rx = self.novidade.clone();
        let mut fim = self.fim.clone();
        let _ = tokio::time::timeout(prazo, async {
            loop {
                if *rx.borrow_and_update() > seq || fim.borrow().is_some() {
                    return;
                }
                tokio::select! {
                    r = rx.changed() => if r.is_err() { return; },
                    r = fim.changed() => if r.is_err() { return; },
                }
            }
        })
        .await;
        *self.novidade.borrow()
    }

    pub fn encerramento(&self) -> Option<Encerramento> {
        self.fim.borrow().clone()
    }

    async fn esperar_fim(&self, prazo: Duration) -> bool {
        let mut fim = self.fim.clone();
        tokio::time::timeout(prazo, async {
            while fim.borrow_and_update().is_none() {
                if fim.changed().await.is_err() {
                    return;
                }
            }
        })
        .await
        .is_ok()
    }

    /// Fecha: `EOF` + `HUP`, `TERM` depois de `2 s`, `KILL` depois de mais `3 s`, e fecha o canal.
    pub async fn fechar(&self) -> Encerramento {
        let _ = self.escrita.eof().await;
        let _ = self.escrita.signal(Sig::HUP).await;
        if !self.esperar_fim(Duration::from_secs(2)).await {
            let _ = self.escrita.signal(Sig::TERM).await;
            if !self.esperar_fim(Duration::from_secs(3)).await {
                let _ = self.escrita.signal(Sig::KILL).await;
            }
        }
        let _ = self.escrita.close().await;
        let _ = self.esperar_fim(Duration::from_millis(500)).await;
        self.encerramento().unwrap_or(Encerramento {
            codigo_saida: None,
            motivo: "fechado".to_owned(),
        })
    }
}
