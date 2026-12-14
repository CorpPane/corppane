//! SFTP confinado sobre `russh-sftp` (`C13-20`).
//!
//! Antes de toda operação: sintaxe do caminho (absoluto, sem `..`, sem NUL, `<= 4096` bytes),
//! `SSH_FXP_REALPATH` (no alvo, ou no diretório pai para arquivo novo) e `SSH_FXP_LSTAT` na
//! folha, e o caminho canônico passa pela régua do domínio (`pastas_permitidas` por componente
//! e lista fechada de caminhos sensíveis).
//!
//! - `ler`/`baixar`: abre, confere `SSH_FXP_FSTAT` no handle (`S_ISREG`, contra troca por FIFO
//!   ou dispositivo entre o `lstat` e o `open`) e conta os bytes no fluxo (`413` se crescer);
//! - `escrever`/`enviar`: temporário irmão `.orq-tmp-<32 hex>` aberto com
//!   `WRITE|CREAT|EXCL` (modo `0600`, não segue symlink plantado), blocos de `64 KiB`,
//!   `fsync@openssh.com` quando anunciado, e promoção por `SSH_FXP_RENAME` (sem sobrescrever:
//!   falha atômica se o alvo passou a existir) ou `posix-rename@openssh.com` (sobrescrever;
//!   `501` sem a extensão). Em qualquer erro o temporário é removido. Ao sobrescrever, o
//!   temporário recebe o modo do alvo (`& 0o777`, sem `setuid`/`setgid`/`sticky`) antes do
//!   `rename`, por `SSH_FXP_FSETSTAT` no handle ainda aberto (nunca `SETSTAT` por caminho, que
//!   seguiria um link plantado no nome do temporário): script não perde `+x` e arquivo servido
//!   por outro usuário segue legível;
//! - `listar`: lê o diretório por `SSH_FXP_READDIR` num canal próprio (que ocupa uma vaga do
//!   teto de `8` canais da conexão, [`Emprestimo::vaga_de_canal`]) e para em
//!   [`MAX_LISTAR_ENTRADAS`] (`413 servidor.diretorio_grande_demais`), sem puxar milhões de
//!   entradas para a memória;
//! - `abrir_para_faixa`/`copiar`: também num canal próprio (uma vaga do teto), com
//!   `SSH_FXP_READ` cru por deslocamento e tamanho exatos: pede ao remoto só os bytes da faixa
//!   (o `File` do russh-sftp lê adiantado vários pacotes de 256 KiB);
//! - o cliente segura o [`Emprestimo`] a vida toda (o canal conta no teto de `8` e a varredura de
//!   ociosidade não fecha a conexão no meio de um `baixar` lento).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use russh_sftp::client::error::Error as ErroSftp;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::{Data, FileAttributes, OpenFlags, SftpHandle, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;

use crate::dominio::modelo::{MAX_SFTP_ENVIAR_BYTES, MAX_SFTP_ESCREVER_BYTES};
use crate::dominio::redator::{
    ResultadoRedacao, TETO_SAIDA_AGENTE_CHARS, TETO_SAIDA_BRUTA_BYTES, detectar_sinais_m73,
    redigir_e_truncar,
};
use crate::dominio::sftp_e_tuneis::{
    EstrategiaRenameSftp, estrategia_rename_sftp, gerar_nome_temporario_sftp,
    normalizar_caminho_posix, validar_caminho_sftp,
};
use crate::pool::Emprestimo;
use crate::transporte::ErroSsh;

/// Teto de `ler` (`2 MiB`).
pub const MAX_LER_BYTES: u64 = 2 * 1024 * 1024;
/// Teto de `baixar` (`100 MiB`).
pub const MAX_BAIXAR_BYTES: u64 = 100 * 1024 * 1024;
/// Tamanho do bloco de streaming (`64 KiB`).
pub const BLOCO_BYTES: usize = 64 * 1024;
/// Teto de uma faixa (`Range`) servida por pedido (`8 MiB`): pedido maior recebe faixa mais curta.
pub const MAX_FAIXA_BYTES: u64 = 8 * 1024 * 1024;
/// Teto do arquivo lido **por faixa** (`2 GiB`): com faixa nada fica na memória, então o teto do
/// download inteiro ([`MAX_BAIXAR_BYTES`]) não se aplica.
pub const MAX_ARQUIVO_FAIXA_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Bytes do começo do arquivo lidos junto com a abertura, para conferir a assinatura do tipo.
pub const PREFIXO_TIPO_BYTES: usize = 1024;
/// Entradas por página em `listar`.
pub const MAX_ITENS_PAGINA: usize = 500;
/// Teto de entradas lidas de um diretório em `listar` (acima disso, `413`).
pub const MAX_LISTAR_ENTRADAS: usize = 50_000;

/// Tipo de entrada em `listar`/`stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEntrada {
    Arquivo,
    Diretorio,
    Link,
    Outro,
}

/// Item de `listar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSftp {
    pub nome: String,
    pub tipo: TipoEntrada,
    pub tamanho: u64,
    pub permissoes: u32,
    pub modificado_em: Option<i64>,
}

/// Página de `listar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListagemSftp {
    pub caminho: String,
    pub itens: Vec<ItemSftp>,
    pub proximo_cursor: Option<usize>,
}

/// Resultado de `ler` (texto já redigido antes do corte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeituraSftp {
    pub caminho: String,
    pub tamanho: u64,
    pub conteudo: ResultadoRedacao,
}

/// Corta a faixa pedida no teto por pedido: devolve o último byte que este pedido serve
/// (`fim` inclusivo, nunca além de `inicio + MAX_FAIXA_BYTES - 1`).
pub fn limitar_fim_da_faixa(inicio: u64, fim: u64) -> u64 {
    fim.min(inicio.saturating_add(MAX_FAIXA_BYTES - 1))
}

/// Leituras em voo numa faixa. Cada uma pede **exatamente** o pedaço seguinte da faixa (até
/// [`BLOCO_BYTES`]), nunca além do fim dela: o remoto entrega a faixa e nada mais.
const LEITURAS_EM_VOO_FAIXA: usize = 4;

/// Arquivo remoto aberto para leitura por faixa: já passou por `realpath`, `lstat`, régua de
/// pastas e `fstat` no handle. Guarda o handle; quem abre lê **uma** faixa e fecha.
///
/// Usa um canal SFTP próprio, com leituras cruas por deslocamento e tamanho: o `File` do
/// russh-sftp lê adiantado (sonda um pacote inteiro e depois enfileira 16 leituras de até
/// 256 KiB), o que puxava megabytes do remoto para servir uma faixa de centenas de KiB.
pub struct ArquivoFaixa {
    pub caminho: String,
    pub tamanho: u64,
    /// Data de modificação do `fstat` (segundos), quando o servidor informa.
    pub modificado_em: Option<u64>,
    /// Começo do arquivo (até [`PREFIXO_TIPO_BYTES`]), para conferir a assinatura do tipo.
    pub prefixo: Vec<u8>,
    cru: Arc<RawSftpSession>,
    handle: SftpHandle,
    /// Vaga no teto de canais da conexão, devolvida quando a faixa termina.
    _vaga: OwnedSemaphorePermit,
}

impl std::fmt::Debug for ArquivoFaixa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArquivoFaixa")
            .field("caminho", &self.caminho)
            .field("tamanho", &self.tamanho)
            .finish_non_exhaustive()
    }
}

type LeituraEmVoo = (u64, u32, tokio::task::JoinHandle<Result<Data, ErroSftp>>);

impl ArquivoFaixa {
    /// Copia para `destino` os bytes `inicio..inicio + tamanho`, **nunca mais que `teto`** e nunca
    /// além do tamanho visto no `fstat`. Lê por deslocamento (o começo do arquivo não é
    /// transferido), pede ao remoto só os bytes da faixa e fecha o handle no fim.
    pub async fn copiar<W: AsyncWrite + Unpin>(
        self,
        inicio: u64,
        tamanho: u64,
        teto: u64,
        destino: &mut W,
    ) -> Result<u64, ErroSsh> {
        let resta_no_arquivo = self.tamanho.saturating_sub(inicio);
        let alvo = tamanho.min(teto).min(resta_no_arquivo);
        let resultado = self.copiar_faixa(inicio, alvo, destino).await;
        self.fechar().await;
        if resultado.is_ok() {
            let _ = destino.flush().await;
        }
        resultado
    }

    async fn copiar_faixa<W: AsyncWrite + Unpin>(
        &self,
        inicio: u64,
        alvo: u64,
        destino: &mut W,
    ) -> Result<u64, ErroSsh> {
        let fim = inicio.saturating_add(alvo);
        let mut em_voo: VecDeque<LeituraEmVoo> = VecDeque::new();
        let mut pedido_ate = inicio;
        let mut entregue: u64 = 0;
        let resultado = loop {
            while em_voo.len() < LEITURAS_EM_VOO_FAIXA && pedido_ate < fim {
                let pedir =
                    u32::try_from((fim - pedido_ate).min(BLOCO_BYTES as u64)).unwrap_or(u32::MAX);
                let cru = Arc::clone(&self.cru);
                let handle = self.handle.clone();
                let deslocamento = pedido_ate;
                let tarefa =
                    tokio::spawn(async move { cru.read(handle, deslocamento, pedir).await });
                em_voo.push_back((deslocamento, pedir, tarefa));
                pedido_ate = pedido_ate.saturating_add(u64::from(pedir));
            }
            let Some((deslocamento, pedido, tarefa)) = em_voo.pop_front() else {
                break Ok(entregue);
            };
            let dados = match tarefa.await {
                Ok(Ok(d)) => d.data,
                // O arquivo encolheu no servidor remoto: a faixa termina com erro, nunca com zeros.
                Ok(Err(ErroSftp::Status(s))) if s.status_code == StatusCode::Eof => {
                    break Err(ErroSsh::from(Recusa::nova(
                        502,
                        "servidor.download_interrompido",
                    )));
                }
                _ => break Err(ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou"))),
            };
            let pedido_usize = usize::try_from(pedido).unwrap_or(usize::MAX);
            let n = dados.len().min(pedido_usize);
            if n == 0 {
                break Err(ErroSsh::from(Recusa::nova(
                    502,
                    "servidor.download_interrompido",
                )));
            }
            if destino.write_all(&dados[..n]).await.is_err() {
                break Err(ErroSsh::from(Recusa::nova(
                    502,
                    "servidor.download_interrompido",
                )));
            }
            entregue = entregue.saturating_add(n as u64);
            if n < pedido_usize {
                // Leitura curta: descarta o que já estava em voo e pede de novo a partir do buraco.
                for (_, _, t) in em_voo.drain(..) {
                    t.abort();
                }
                pedido_ate = deslocamento.saturating_add(n as u64);
            }
        };
        for (_, _, t) in em_voo {
            t.abort();
        }
        resultado
    }

    /// Confere o tipo e o tamanho pelo handle aberto (anti-TOCTOU) e lê o começo do arquivo.
    async fn conferir_e_ler_prefixo(&mut self) -> Result<(), ErroSsh> {
        let fstat = self
            .cru
            .fstat(self.handle.clone())
            .await
            .map_err(|e| erro_sftp(&e))?
            .attrs;
        if !fstat.is_regular() {
            return Err(ErroSsh::from(Recusa::proibido(
                "servidor.sftp_tipo_invalido",
            )));
        }
        self.tamanho = fstat.len();
        self.modificado_em = fstat.mtime.map(u64::from);
        if self.tamanho > MAX_ARQUIVO_FAIXA_BYTES {
            return Err(ErroSsh::from(Recusa::nova(
                413,
                "servidor.sftp_muito_grande",
            )));
        }
        let querer = usize::try_from(self.tamanho.min(PREFIXO_TIPO_BYTES as u64))
            .unwrap_or(PREFIXO_TIPO_BYTES);
        let mut prefixo = Vec::with_capacity(querer);
        while prefixo.len() < querer {
            let pedir = u32::try_from(querer - prefixo.len()).unwrap_or(u32::MAX);
            match self
                .cru
                .read(self.handle.clone(), prefixo.len() as u64, pedir)
                .await
            {
                Ok(d) if d.data.is_empty() => break,
                Ok(d) => {
                    let n = d.data.len().min(querer - prefixo.len());
                    prefixo.extend_from_slice(&d.data[..n]);
                }
                Err(ErroSftp::Status(s)) if s.status_code == StatusCode::Eof => break,
                Err(_) => return Err(ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou"))),
            }
        }
        self.prefixo = prefixo;
        Ok(())
    }

    /// Fecha o handle sem ler (resposta `304`, `416` ou recusa depois de aberto) e o canal.
    pub async fn fechar(self) {
        let _ = self.cru.close(self.handle.clone()).await;
        let _ = self.cru.close_session();
    }
}

/// Cliente SFTP preso às `pastas_permitidas` de um servidor/funcionário.
pub struct ClienteSftp {
    sessao: SftpSession,
    emprestimo: Emprestimo,
    pastas_permitidas: Vec<String>,
    /// Teto de entradas lidas em `listar` (`1..=`[`MAX_LISTAR_ENTRADAS`]).
    pub teto_listar: usize,
    /// `true` só com Nível 3 explícito para editar `authorized_keys`/`sshd_config` (`C13-26.2`).
    pub autorizacao_nivel3_ssh_config: bool,
}

impl std::fmt::Debug for ClienteSftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClienteSftp")
            .field("pastas_permitidas", &self.pastas_permitidas)
            .finish_non_exhaustive()
    }
}

fn erro_sftp(e: &ErroSftp) -> ErroSsh {
    let recusa = match e {
        ErroSftp::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => Recusa::nao_encontrado("servidor.sftp_nao_encontrado"),
            StatusCode::PermissionDenied => Recusa::proibido("servidor.sftp_permissao_negada"),
            StatusCode::OpUnsupported => Recusa::nova(501, "servidor.sftp_extensao_ausente"),
            _ => Recusa::nova(502, "servidor.sftp_falhou"),
        },
        ErroSftp::Timeout => Recusa::nova(504, "servidor.sftp_timeout"),
        _ => Recusa::nova(502, "servidor.sftp_falhou"),
    };
    ErroSsh::from(recusa)
}

fn tipo_de(attrs: &FileAttributes) -> TipoEntrada {
    if attrs.is_symlink() {
        TipoEntrada::Link
    } else if attrs.is_dir() {
        TipoEntrada::Diretorio
    } else if attrs.is_regular() {
        TipoEntrada::Arquivo
    } else {
        TipoEntrada::Outro
    }
}

/// Sintaxe do caminho pedido: absoluto, `1..=4096` bytes, sem NUL, sem segmento `..`.
pub fn validar_sintaxe_caminho(caminho: &str) -> Result<(), Recusa> {
    if !caminho.starts_with('/')
        || caminho.len() > 4096
        || caminho.contains('\0')
        || caminho.split('/').any(|seg| seg == "..")
    {
        return Err(Recusa::entrada_invalida("servidor.caminho_invalido"));
    }
    Ok(())
}

fn pai_e_nome(caminho: &str) -> Result<(String, String), Recusa> {
    let norm = normalizar_caminho_posix(caminho);
    let Some(pos) = norm.rfind('/') else {
        return Err(Recusa::entrada_invalida("servidor.caminho_invalido"));
    };
    let nome = &norm[pos + 1..];
    if nome.is_empty() || nome == "." {
        return Err(Recusa::entrada_invalida("servidor.caminho_invalido"));
    }
    let pai = if pos == 0 { "/" } else { &norm[..pos] };
    Ok((pai.to_owned(), nome.to_owned()))
}

fn juntar(pai: &str, nome: &str) -> String {
    if pai == "/" {
        format!("/{nome}")
    } else {
        format!("{pai}/{nome}")
    }
}

impl ClienteSftp {
    /// Abre o subsistema `sftp` num canal do empréstimo, que fica preso ao cliente até ele cair.
    pub async fn abrir(
        emprestimo: Emprestimo,
        pastas_permitidas: Vec<String>,
    ) -> Result<Self, ErroSsh> {
        let canal = emprestimo.sessao().canal_sessao().await?;
        canal
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_indisponivel")))?;
        let sessao = SftpSession::new(canal.into_stream())
            .await
            .map_err(|e| erro_sftp(&e))?;
        sessao.set_timeout(30);
        Ok(Self {
            sessao,
            emprestimo,
            pastas_permitidas,
            teto_listar: MAX_LISTAR_ENTRADAS,
            autorizacao_nivel3_ssh_config: false,
        })
    }

    /// Empréstimo do pool que segura a conexão deste cliente.
    pub fn emprestimo(&self) -> &Emprestimo {
        &self.emprestimo
    }

    /// Resolve quando o pool derruba a conexão (pausa, `chave_alterada`, revogação).
    pub async fn encerrada(&self) {
        self.emprestimo.encerrada().await;
    }

    /// Lê as entradas de um diretório já conferido, parando no teto (`413`).
    async fn ler_diretorio(&self, canonico: &str) -> Result<Vec<ItemSftp>, ErroSsh> {
        let teto = self.teto_listar.clamp(1, MAX_LISTAR_ENTRADAS);
        // Canal auxiliar: ocupa uma vaga do teto de canais da conexão enquanto existe.
        let _vaga = self.emprestimo.vaga_de_canal().await?;
        let canal = self.emprestimo.sessao().canal_sessao().await?;
        canal
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_indisponivel")))?;
        let cru = RawSftpSession::new(canal.into_stream());
        cru.set_timeout(30);
        let resultado = async {
            cru.init().await.map_err(|e| erro_sftp(&e))?;
            let handle = cru
                .opendir(canonico)
                .await
                .map_err(|e| erro_sftp(&e))?
                .handle;
            let mut itens = Vec::new();
            let lido = loop {
                match cru.readdir(handle.clone()).await {
                    Ok(nome) => {
                        for f in nome.files {
                            if f.filename == "." || f.filename == ".." {
                                continue;
                            }
                            itens.push(ItemSftp {
                                tipo: tipo_de(&f.attrs),
                                tamanho: f.attrs.size.unwrap_or(0),
                                permissoes: f.attrs.permissions.unwrap_or(0) & 0o7777,
                                modificado_em: f.attrs.mtime.map(i64::from),
                                nome: f.filename,
                            });
                        }
                        if itens.len() > teto {
                            break Err(ErroSsh::from(Recusa::nova(
                                413,
                                "servidor.diretorio_grande_demais",
                            )));
                        }
                    }
                    Err(ErroSftp::Status(s)) if s.status_code == StatusCode::Eof => break Ok(()),
                    Err(e) => break Err(erro_sftp(&e)),
                }
            };
            let _ = cru.close(handle).await;
            lido.map(|()| itens)
        }
        .await;
        let _ = cru.close_session();
        resultado
    }

    fn conferir(&self, canonico: &str, escrita: bool) -> Result<String, ErroSsh> {
        validar_caminho_sftp(
            canonico,
            escrita,
            &self.pastas_permitidas,
            self.autorizacao_nivel3_ssh_config,
        )
        .map_err(ErroSsh::from)
    }

    async fn realpath(&self, caminho: &str) -> Result<String, ErroSsh> {
        self.sessao
            .canonicalize(caminho)
            .await
            .map(|s| s.to_string())
            .map_err(|e| erro_sftp(&e))
    }

    /// Resolve um caminho existente para leitura: confere o pedido, o `lstat` da folha e, se for
    /// link, o destino resolvido (`403 servidor.sftp_symlink_escape` se escapar ou for sensível).
    async fn resolver_existente(&self, caminho: &str) -> Result<(String, FileAttributes), ErroSsh> {
        validar_sintaxe_caminho(caminho)?;
        let pedido = self.conferir(caminho, false)?;
        let attrs = self
            .sessao
            .symlink_metadata(pedido.as_str())
            .await
            .map_err(|e| erro_sftp(&e))?;
        let canonico = self.realpath(&pedido).await?;
        if attrs.is_symlink() {
            self.conferir(&canonico, false)
                .map_err(|_| ErroSsh::from(Recusa::proibido("servidor.sftp_symlink_escape")))?;
        } else {
            self.conferir(&canonico, false)?;
        }
        Ok((canonico, attrs))
    }

    /// `listar` paginado (`<= 500` por página).
    pub async fn listar(
        &self,
        caminho: &str,
        cursor: usize,
        limite: usize,
    ) -> Result<ListagemSftp, ErroSsh> {
        let (canonico, attrs) = self.resolver_existente(caminho).await?;
        if !attrs.is_dir() && !attrs.is_symlink() {
            return Err(ErroSsh::from(Recusa::entrada_invalida(
                "servidor.nao_e_diretorio",
            )));
        }
        let limite = limite.clamp(1, MAX_ITENS_PAGINA);
        let mut todos = self.ler_diretorio(&canonico).await?;
        todos.sort_by(|a, b| a.nome.cmp(&b.nome));
        let fim = cursor.saturating_add(limite).min(todos.len());
        let itens = todos
            .get(cursor.min(todos.len())..fim)
            .map(<[ItemSftp]>::to_vec)
            .unwrap_or_default();
        Ok(ListagemSftp {
            caminho: canonico,
            itens,
            proximo_cursor: (fim < todos.len()).then_some(fim),
        })
    }

    /// `stat` de um caminho (sem seguir o link na folha).
    pub async fn stat(&self, caminho: &str) -> Result<ItemSftp, ErroSsh> {
        let (canonico, a) = self.resolver_existente(caminho).await?;
        Ok(ItemSftp {
            nome: canonico,
            tipo: tipo_de(&a),
            tamanho: a.len(),
            permissoes: a.permissions.unwrap_or(0) & 0o7777,
            modificado_em: a.mtime.map(i64::from),
        })
    }

    async fn abrir_regular(
        &self,
        caminho: &str,
        teto: u64,
    ) -> Result<(String, russh_sftp::client::fs::File, u64), ErroSsh> {
        let (canonico, attrs) = self.resolver_existente(caminho).await?;
        if !(attrs.is_regular() || attrs.is_symlink()) {
            return Err(ErroSsh::from(Recusa::proibido(
                "servidor.sftp_tipo_invalido",
            )));
        }
        let arquivo = self
            .sessao
            .open_with_flags(canonico.as_str(), OpenFlags::READ)
            .await
            .map_err(|e| erro_sftp(&e))?;
        // Anti-TOCTOU: o tipo vale pelo handle aberto, não pelo `lstat` anterior.
        let fstat = arquivo.metadata().await.map_err(|e| erro_sftp(&e))?;
        if !fstat.is_regular() {
            let _ = arquivo.close().await;
            return Err(ErroSsh::from(Recusa::proibido(
                "servidor.sftp_tipo_invalido",
            )));
        }
        if fstat.len() > teto {
            let _ = arquivo.close().await;
            return Err(ErroSsh::from(Recusa::nova(
                413,
                "servidor.sftp_muito_grande",
            )));
        }
        Ok((canonico, arquivo, fstat.len()))
    }

    /// Abre um arquivo regular para leitura **por faixa** (teto de [`MAX_ARQUIVO_FAIXA_BYTES`]),
    /// com as mesmas conferências de `baixar` (caminho canônico na régua, `fstat` no handle), e
    /// já lê o começo ([`PREFIXO_TIPO_BYTES`]) pelo mesmo handle.
    pub async fn abrir_para_faixa(&self, caminho: &str) -> Result<ArquivoFaixa, ErroSsh> {
        let (canonico, attrs) = self.resolver_existente(caminho).await?;
        if !(attrs.is_regular() || attrs.is_symlink()) {
            return Err(ErroSsh::from(Recusa::proibido(
                "servidor.sftp_tipo_invalido",
            )));
        }
        // Canal próprio, com leitura crua: ocupa uma vaga do teto de canais até a faixa acabar.
        let vaga = self.emprestimo.vaga_de_canal().await?;
        let canal = self.emprestimo.sessao().canal_sessao().await?;
        canal
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_indisponivel")))?;
        let cru = Arc::new(RawSftpSession::new(canal.into_stream()));
        cru.set_timeout(30);
        if let Err(e) = cru.init().await {
            let _ = cru.close_session();
            return Err(erro_sftp(&e));
        }
        let handle = match cru
            .open(
                canonico.as_str(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
        {
            Ok(h) => h.handle,
            Err(e) => {
                let _ = cru.close_session();
                return Err(erro_sftp(&e));
            }
        };
        let mut arquivo = ArquivoFaixa {
            caminho: canonico,
            tamanho: 0,
            modificado_em: None,
            prefixo: Vec::new(),
            cru,
            handle,
            _vaga: vaga,
        };
        match arquivo.conferir_e_ler_prefixo().await {
            Ok(()) => Ok(arquivo),
            Err(e) => {
                arquivo.fechar().await;
                Err(e)
            }
        }
    }

    /// `ler` (`<= 2 MiB`, texto UTF-8; binário → `415`), redigido antes do corte.
    pub async fn ler(
        &self,
        caminho: &str,
        segredos: &[(&str, &str)],
    ) -> Result<LeituraSftp, ErroSsh> {
        let (canonico, mut arquivo, _) = self.abrir_regular(caminho, MAX_LER_BYTES).await?;
        let mut dados = Vec::new();
        let mut buf = vec![0u8; BLOCO_BYTES];
        loop {
            let n = arquivo
                .read(&mut buf)
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou")))?;
            if n == 0 {
                break;
            }
            if (dados.len() + n) as u64 > MAX_LER_BYTES {
                let _ = arquivo.close().await;
                return Err(ErroSsh::from(Recusa::nova(
                    413,
                    "servidor.sftp_muito_grande",
                )));
            }
            dados.extend_from_slice(&buf[..n]);
        }
        let _ = arquivo.close().await;
        if dados.contains(&0) {
            return Err(ErroSsh::from(Recusa::nova(415, "servidor.sftp_binario")));
        }
        let Ok(texto) = String::from_utf8(dados) else {
            return Err(ErroSsh::from(Recusa::nova(415, "servidor.sftp_binario")));
        };
        let tamanho = texto.len() as u64;
        // Redação fora do worker do tokio (decisão do `S2-WIRE` sobre o limite da R6).
        let segredos_donos: Vec<(String, String)> = segredos
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        let conteudo = crate::execucao::redigir_fora_do_runtime(move || {
            let segredos: Vec<(&str, &str)> = segredos_donos
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            redigir_e_truncar(
                &texto,
                &segredos,
                TETO_SAIDA_BRUTA_BYTES,
                TETO_SAIDA_AGENTE_CHARS,
            )
        })
        .await?;
        Ok(LeituraSftp {
            caminho: canonico,
            tamanho,
            conteudo,
        })
    }

    /// `baixar` em streaming (`<= 100 MiB`, blocos de `64 KiB`).
    pub async fn baixar<W: AsyncWrite + Unpin>(
        &self,
        caminho: &str,
        destino: &mut W,
    ) -> Result<u64, ErroSsh> {
        let (_, mut arquivo, _) = self.abrir_regular(caminho, MAX_BAIXAR_BYTES).await?;
        let mut buf = vec![0u8; BLOCO_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = arquivo
                .read(&mut buf)
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_BAIXAR_BYTES {
                let _ = arquivo.close().await;
                return Err(ErroSsh::from(Recusa::nova(
                    413,
                    "servidor.sftp_muito_grande",
                )));
            }
            destino
                .write_all(&buf[..n])
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.download_interrompido")))?;
        }
        let _ = arquivo.close().await;
        let _ = destino.flush().await;
        Ok(total)
    }

    /// `escrever` (`<= 2 MiB` UTF-8).
    pub async fn escrever(
        &self,
        caminho: &str,
        conteudo: &str,
        sobrescrever: bool,
    ) -> Result<u64, ErroSsh> {
        if conteudo.len() > MAX_SFTP_ESCREVER_BYTES {
            return Err(ErroSsh::from(Recusa::nova(
                413,
                "servidor.sftp_muito_grande",
            )));
        }
        let mut fonte = conteudo.as_bytes();
        self.enviar_com_teto(
            caminho,
            &mut fonte,
            sobrescrever,
            MAX_SFTP_ESCREVER_BYTES as u64,
        )
        .await
    }

    /// `enviar` em streaming (`<= 50 MiB`).
    pub async fn enviar<R: AsyncRead + Unpin>(
        &self,
        caminho: &str,
        fonte: &mut R,
        sobrescrever: bool,
    ) -> Result<u64, ErroSsh> {
        self.enviar_com_teto(caminho, fonte, sobrescrever, MAX_SFTP_ENVIAR_BYTES as u64)
            .await
    }

    async fn enviar_com_teto<R: AsyncRead + Unpin>(
        &self,
        caminho: &str,
        fonte: &mut R,
        sobrescrever: bool,
        teto: u64,
    ) -> Result<u64, ErroSsh> {
        validar_sintaxe_caminho(caminho)?;
        if !detectar_sinais_m73(caminho).is_empty() {
            return Err(ErroSsh::from(Recusa::entrada_invalida(
                "servidor.caminho_invalido",
            )));
        }
        let (pai, nome) = pai_e_nome(caminho)?;
        // O pai precisa existir; o canônico dele + o nome é o alvo de verdade.
        let pai_canonico = self.realpath(&pai).await?;
        let alvo = self.conferir(&juntar(&pai_canonico, &nome), true)?;
        let mut modo_alvo = None;
        match self.sessao.symlink_metadata(alvo.as_str()).await {
            Ok(a) if a.is_symlink() => {
                return Err(ErroSsh::from(Recusa::proibido(
                    "servidor.sftp_symlink_proibido",
                )));
            }
            Ok(a) if !a.is_regular() => {
                return Err(ErroSsh::from(Recusa::proibido(
                    "servidor.sftp_tipo_invalido",
                )));
            }
            Ok(_) if !sobrescrever => {
                return Err(ErroSsh::from(Recusa::conflito(
                    "servidor.arquivo_ja_existe",
                )));
            }
            Ok(a) => modo_alvo = a.permissions.map(|m| m & 0o777),
            Err(_) => {}
        }
        // O `russh-sftp` só revela a ausência de `posix-rename@openssh.com` na hora
        // (`Ok(false)`): aí sai `501` e o temporário é removido, sem tocar o alvo.
        let estrategia = estrategia_rename_sftp(sobrescrever, true)?;
        let temporario = gerar_nome_temporario_sftp(&alvo)?;
        let gravado = self
            .gravar_temporario(&temporario, fonte, teto, modo_alvo)
            .await;
        let total = match gravado {
            Ok(t) => t,
            Err(e) => {
                let _ = self.sessao.remove_file(temporario.as_str()).await;
                return Err(e);
            }
        };
        let promovido = match estrategia {
            EstrategiaRenameSftp::SshFxpRename => self
                .sessao
                .rename(temporario.as_str(), alvo.as_str())
                .await
                .map_err(|e| match e {
                    // OpenSSH: `SSH_FXP_RENAME` falha com `SSH_FX_FAILURE` se o alvo já existe.
                    ErroSftp::Status(ref s) if s.status_code == StatusCode::Failure => {
                        ErroSsh::from(Recusa::conflito("servidor.arquivo_ja_existe"))
                    }
                    ref outro => erro_sftp(outro),
                }),
            EstrategiaRenameSftp::PosixRenameOpenssh => {
                match self
                    .sessao
                    .posix_rename(temporario.as_str(), alvo.as_str())
                    .await
                {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(ErroSsh::from(Recusa::nova(
                        501,
                        "servidor.sftp_extensao_ausente",
                    ))),
                    Err(e) => Err(erro_sftp(&e)),
                }
            }
        };
        if let Err(e) = promovido {
            let _ = self.sessao.remove_file(temporario.as_str()).await;
            return Err(e);
        }
        Ok(total)
    }

    async fn gravar_temporario<R: AsyncRead + Unpin>(
        &self,
        temporario: &str,
        fonte: &mut R,
        teto: u64,
        modo_final: Option<u32>,
    ) -> Result<u64, ErroSsh> {
        let attrs = FileAttributes {
            permissions: Some(0o600),
            ..Default::default()
        };
        let mut arquivo = self
            .sessao
            .open_with_flags_and_attributes(
                temporario,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                attrs,
            )
            .await
            .map_err(|_| ErroSsh::from(Recusa::conflito("servidor.sftp_temporario_existente")))?;
        let mut buf = vec![0u8; BLOCO_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = fonte
                .read(&mut buf)
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(400, "servidor.upload_interrompido")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > teto {
                let _ = arquivo.shutdown().await;
                return Err(ErroSsh::from(Recusa::nova(
                    413,
                    "servidor.sftp_muito_grande",
                )));
            }
            arquivo
                .write_all(&buf[..n])
                .await
                .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou")))?;
        }
        arquivo
            .flush()
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou")))?;
        // Sobrescrever não troca o modo do arquivo (o temporário nasce `0600`): `FSETSTAT` no
        // handle aberto, que não segue link.
        if let Some(modo) = modo_final
            && modo != 0o600
        {
            let attrs = FileAttributes {
                permissions: Some(modo & 0o777),
                ..Default::default()
            };
            arquivo
                .set_metadata(attrs)
                .await
                .map_err(|e| erro_sftp(&e))?;
        }
        // `fsync@openssh.com` quando anunciado (sem a extensão o `russh-sftp` não envia nada).
        arquivo.sync_all().await.map_err(|e| erro_sftp(&e))?;
        arquivo
            .shutdown()
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_falhou")))?;
        Ok(total)
    }

    /// Fecha a sessão SFTP.
    pub async fn fechar(self, prazo: Duration) {
        let _ = tokio::time::timeout(prazo, self.sessao.close()).await;
    }
}
