//! Servidor UDS do `ajudante` (`C3-28`, `C3-29.1`).
//!
//! Por conexão, nesta ordem:
//! 1. `SO_PEERCRED` logo depois do `accept`, ainda no laço que aceita; `uid` diferente do
//!    `uid_servico_autorizado` fecha **sem ler nada** e registra aviso no journald (`C3-28.3`);
//! 2. teto de conexões simultâneas ([`MAX_CONEXOES_SIMULTANEAS`]); acima dele, fecha sem ler;
//! 3. lê um quadro terminado em `\n`, `<= 64 KiB`, num prazo total ([`PRAZO_LEITURA`], que vale
//!    para a soma das leituras: quem manda um byte por vez não segura a conexão);
//! 4. consulta de estado, ou parse estrito + `validar_requisicao_ajudante` (matriz `6 × 15` e
//!    parâmetros) + [`crate::registro::localizar`];
//! 5. uma resposta tipada ([`RespostaAjudante`]) e fecha.
//!
//! O soquete nasce `0600` (máscara `0177` só em volta do `bind`), passa a `0660` e precisa ter o
//! grupo do `servico`, que vem do `Group=` da unidade; a pasta (`RuntimeDirectory=`, `0710`) tem
//! de ser do dono do processo e sem escrita de grupo nem de outros. Soquete velho só é apagado
//! se for soquete.

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nucleo_ajudante_fio::fio::{
    CodigoAjudante, FIM_DE_QUADRO, QuadroAjudante, RespostaAjudante, classificar_quadro_ajudante,
    quadro_de_resposta,
};
use nucleo_ajudante_fio::protocolo::{
    ContextoValidacaoAjudante, MAX_QUADRO_AJUDANTE_BYTES, OrigemAutorizacaoAjudante,
    RequisicaoAjudante, VERSAO_PROTOCOLO_AJUDANTE, validar_peer_ajudante,
    validar_requisicao_ajudante,
};
use rustix::fs::Mode;

use crate::VERSAO;
use crate::config::uid_efetivo;
use crate::diario::{Prioridade, registrar};
use crate::registro::{self, Ambiente};

/// Conexões atendidas ao mesmo tempo.
pub const MAX_CONEXOES_SIMULTANEAS: usize = 4;
/// Prazo total para chegar o quadro inteiro.
pub const PRAZO_LEITURA: Duration = Duration::from_secs(2);
/// Prazo para escrever a resposta.
pub const PRAZO_ESCRITA: Duration = Duration::from_secs(2);

/// Por que o servidor não subiu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroSubida {
    PastaInsegura,
    /// Já existe algo no caminho do soquete que não é soquete.
    CaminhoOcupado,
    Bind,
    Permissao,
    GrupoErrado,
}

impl ErroSubida {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::PastaInsegura => "subida.pasta_do_soquete_insegura",
            Self::CaminhoOcupado => "subida.caminho_do_soquete_ocupado",
            Self::Bind => "subida.bind",
            Self::Permissao => "subida.permissao_do_soquete",
            Self::GrupoErrado => "subida.grupo_do_soquete",
        }
    }
}

pub struct Servidor {
    ouvinte: UnixListener,
    amb: Arc<Ambiente>,
    ativos: Arc<AtomicUsize>,
}

impl Servidor {
    /// Cria o soquete com dono, modo e grupo conferidos.
    pub fn preparar(amb: Ambiente) -> Result<Self, ErroSubida> {
        let cfg = &amb.cfg;
        let caminho = cfg.soquete.as_path();
        let euid = uid_efetivo();
        let pasta = caminho.parent().ok_or(ErroSubida::PastaInsegura)?;
        let mp = std::fs::symlink_metadata(pasta).map_err(|_| ErroSubida::PastaInsegura)?;
        if !mp.file_type().is_dir() || mp.uid() != euid || mp.permissions().mode() & 0o022 != 0 {
            return Err(ErroSubida::PastaInsegura);
        }
        match std::fs::symlink_metadata(caminho) {
            Ok(m) if m.file_type().is_socket() => {
                std::fs::remove_file(caminho).map_err(|_| ErroSubida::CaminhoOcupado)?;
            }
            Ok(_) => return Err(ErroSubida::CaminhoOcupado),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(ErroSubida::CaminhoOcupado),
        }
        let anterior = rustix::process::umask(Mode::from_bits_truncate(0o177));
        let ligado = UnixListener::bind(caminho);
        rustix::process::umask(anterior);
        let ouvinte = ligado.map_err(|_| ErroSubida::Bind)?;
        std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o660))
            .map_err(|_| ErroSubida::Permissao)?;
        let ms = std::fs::symlink_metadata(caminho).map_err(|_| ErroSubida::Permissao)?;
        if !ms.file_type().is_socket() || ms.uid() != euid {
            return Err(ErroSubida::Permissao);
        }
        if ms.gid() != cfg.gid_servico {
            return Err(ErroSubida::GrupoErrado);
        }
        Ok(Self {
            ouvinte,
            amb: Arc::new(amb),
            ativos: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Atende para sempre. Erro no `accept` (falta de descritor, sinal) não derruba o laço.
    pub fn servir(&self) {
        let uid_servico = self.amb.cfg.uid_servico_autorizado;
        registrar(
            Prioridade::Info,
            "subiu",
            &[
                ("versao", VERSAO),
                ("uid_servico", &uid_servico.to_string()),
            ],
        );
        loop {
            let stream = match self.ouvinte.accept() {
                Ok((s, _)) => s,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if !peer_autorizado(&stream, uid_servico) {
                continue;
            }
            let Some(vaga) = Vaga::tomar(&self.ativos) else {
                registrar(Prioridade::Aviso, "ocupado", &[]);
                continue;
            };
            let amb = Arc::clone(&self.amb);
            let r = std::thread::Builder::new()
                .name("ajudante-conexao".to_owned())
                .spawn(move || {
                    let _vaga = vaga;
                    atender(stream, &amb);
                });
            if r.is_err() {
                registrar(Prioridade::Aviso, "sem_thread", &[]);
            }
        }
    }
}

/// Vaga no teto de conexões; devolvida no `Drop`.
struct Vaga(Arc<AtomicUsize>);

impl Vaga {
    fn tomar(ativos: &Arc<AtomicUsize>) -> Option<Self> {
        let antes = ativos.fetch_add(1, Ordering::SeqCst);
        if antes >= MAX_CONEXOES_SIMULTANEAS {
            ativos.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(ativos)))
    }
}

impl Drop for Vaga {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `SO_PEERCRED` + `validar_peer_ajudante`. Recusa registra e não lê nada (o `drop` fecha).
fn peer_autorizado(stream: &UnixStream, uid_servico: u32) -> bool {
    let cred = match rustix::net::sockopt::socket_peercred(stream) {
        Ok(c) => c,
        Err(_) => {
            registrar(Prioridade::Aviso, "peer_ilegivel", &[]);
            return false;
        }
    };
    let uid = cred.uid.as_raw();
    if validar_peer_ajudante(uid, uid_servico).is_err() {
        let pid = rustix::process::Pid::as_raw(Some(cred.pid)).to_string();
        registrar(
            Prioridade::Aviso,
            "peer_recusado",
            &[("uid", &uid.to_string()), ("pid", &pid)],
        );
        return false;
    }
    true
}

/// Erro ao ler o quadro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroQuadro {
    GrandeDemais,
    /// Fechou antes do `\n`.
    Incompleto,
    Prazo,
    /// Bytes depois do `\n` (um quadro por conexão).
    ComSobra,
    Io,
}

impl ErroQuadro {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::GrandeDemais => "ajudante.quadro_grande_demais",
            Self::Incompleto => "ajudante.quadro_incompleto",
            Self::Prazo => "ajudante.prazo_leitura",
            Self::ComSobra => "ajudante.quadro_com_sobra",
            Self::Io => "ajudante.leitura",
        }
    }
}

/// Lê até o `\n`, com teto de `64 KiB` e prazo total.
pub fn ler_quadro(stream: &mut UnixStream, prazo: Duration) -> Result<Vec<u8>, ErroQuadro> {
    let limite = Instant::now() + prazo;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut pedaco = [0u8; 8192];
    loop {
        let restante = limite.saturating_duration_since(Instant::now());
        if restante.is_zero() {
            return Err(ErroQuadro::Prazo);
        }
        stream
            .set_read_timeout(Some(restante))
            .map_err(|_| ErroQuadro::Io)?;
        let n = match stream.read(&mut pedaco) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(ErroQuadro::Prazo);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ErroQuadro::Io),
        };
        if n == 0 {
            return Err(ErroQuadro::Incompleto);
        }
        let novo = pedaco.get(..n).ok_or(ErroQuadro::Io)?;
        if let Some(pos) = novo.iter().position(|b| *b == FIM_DE_QUADRO) {
            buf.extend_from_slice(novo.get(..pos).ok_or(ErroQuadro::Io)?);
            if buf.len() > MAX_QUADRO_AJUDANTE_BYTES {
                return Err(ErroQuadro::GrandeDemais);
            }
            if pos + 1 != n {
                return Err(ErroQuadro::ComSobra);
            }
            return Ok(buf);
        }
        buf.extend_from_slice(novo);
        if buf.len() > MAX_QUADRO_AJUDANTE_BYTES {
            return Err(ErroQuadro::GrandeDemais);
        }
    }
}

fn atender(mut stream: UnixStream, amb: &Ambiente) {
    let resposta = match ler_quadro(&mut stream, PRAZO_LEITURA) {
        Ok(q) => processar_quadro(&q, amb),
        Err(ErroQuadro::Io) => return,
        Err(e) => {
            registrar(
                Prioridade::Aviso,
                "quadro_recusado",
                &[("codigo", e.codigo())],
            );
            recusada(None, e.codigo())
        }
    };
    let bytes = match quadro_de_resposta(&resposta) {
        Ok(b) => b,
        Err(_) => match quadro_de_resposta(&reserva(&resposta)) {
            Ok(b) => b,
            Err(_) => return,
        },
    };
    let _ = stream.set_write_timeout(Some(PRAZO_ESCRITA));
    let _ = stream.write_all(&bytes);
    let _ = stream.shutdown(Shutdown::Both);
}

/// Resposta que substitui uma que não passou em `conferir` (não deveria acontecer).
fn reserva(r: &RespostaAjudante) -> RespostaAjudante {
    match r.id_operacao() {
        Some(id) => RespostaAjudante::Falhou {
            v: VERSAO_PROTOCOLO_AJUDANTE,
            id_operacao: id.to_owned(),
            duracao_ms: 0,
            codigo: CodigoAjudante::de_recusa("ajudante.resposta_fora_da_forma"),
        },
        None => recusada(None, "ajudante.interna"),
    }
}

fn recusada(id: Option<&str>, codigo: &str) -> RespostaAjudante {
    RespostaAjudante::Recusada {
        v: VERSAO_PROTOCOLO_AJUDANTE,
        id_operacao: id.map(str::to_owned),
        codigo: CodigoAjudante::de_recusa(codigo),
    }
}

fn agora_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Estado soberano do ajudante (idempotência por `id_operacao`, cooldown do WARP, teto de
/// `bloqueio_auto`, alteração aberta) persistido em arquivo do root `0600`. `false` na C0: o
/// teste `registro_c0_so_tem_leitura` reprova qualquer `Efeito::Escrita` enquanto for `false`.
pub const ESTADO_SOBERANO_PERSISTIDO: bool = false;

/// Contexto da dupla validação (`C3-31`). Estado soberano vazio: nenhuma operação que dependa
/// dele (cooldown do WARP, teto de `bloqueio_auto`, alteração aberta) executa na C0.
// C1: idempotência dentro do ajudante (id_operacao já visto → mesma resposta, sem refazer) e o
// estado soberano em arquivo do root 0600 entram aqui, antes da primeira `Efeito::Escrita`; com
// eles, `ESTADO_SOBERANO_PERSISTIDO` passa a `true` na mesma revisão.
fn contexto(amb: &Ambiente) -> ContextoValidacaoAjudante {
    ContextoValidacaoAjudante {
        uid_servico_autorizado: amb.cfg.uid_servico_autorizado,
        allowlist_pacotes: amb.cfg.allowlist_pacotes.clone(),
        apps_autorizados_pasta: apps_autorizados(amb),
        versao_nucleo_atual: VERSAO.to_owned(),
        versoes_mantidas_rollback: vec![],
        agora_s: agora_s(),
        ultimo_warp_reinicio_em: None,
        ultimo_warp_recadastro_em: None,
        alteracao_rede_aberta_n3: false,
        bloqueios_auto_na_hora: 0,
        total_bloqueios_ativos: 0,
    }
}

/// Apps da configuração mais as unidades de plugin de nível 3 com `pedido.json`, estas só com as
/// duas travas abertas (C1 e `[apps_n3] ligado`).
fn apps_autorizados(amb: &Ambiente) -> Vec<String> {
    let mut v = amb.cfg.apps_autorizados_pasta.clone();
    if ESTADO_SOBERANO_PERSISTIDO {
        v.extend(crate::apps_n3::unidades_autorizadas(&amb.cfg.apps_n3));
    }
    v
}

fn origem_str(o: OrigemAutorizacaoAjudante) -> &'static str {
    match o {
        OrigemAutorizacaoAjudante::Nivel3Direto => "nivel3_direto",
        OrigemAutorizacaoAjudante::Convite => "convite",
        OrigemAutorizacaoAjudante::VigiaSaudeWarp => "vigia_saude_warp",
        OrigemAutorizacaoAjudante::AdminSessao => "admin_sessao",
        OrigemAutorizacaoAjudante::VigiaRede => "vigia_rede",
        OrigemAutorizacaoAjudante::ColetaRede => "coleta_rede",
    }
}

/// Decide a resposta de um quadro já lido (sem o `\n`). Exposto para teste.
pub fn processar_quadro(quadro: &[u8], amb: &Ambiente) -> RespostaAjudante {
    match classificar_quadro_ajudante(quadro) {
        Err(e) => {
            registrar(Prioridade::Aviso, "recusada", &[("codigo", &e.codigo)]);
            recusada(None, &e.codigo)
        }
        Ok(QuadroAjudante::Consulta(_)) => RespostaAjudante::Estado {
            v: VERSAO_PROTOCOLO_AJUDANTE,
            versao: VERSAO.to_owned(),
            operacoes: registro::disponiveis(),
        },
        Ok(QuadroAjudante::Requisicao(req)) => processar_requisicao(&req, amb),
    }
}

fn processar_requisicao(req: &RequisicaoAjudante, amb: &Ambiente) -> RespostaAjudante {
    let id = req.id_operacao.as_str();
    let origem = origem_str(req.origem_autorizacao);
    let verbo = req.acao.verbo_canonico();
    let decisao = match validar_requisicao_ajudante(req, &contexto(amb)) {
        Ok(d) => d,
        Err(e) => {
            registrar(
                Prioridade::Aviso,
                "recusada",
                &[
                    ("id", id),
                    ("origem", origem),
                    ("verbo", verbo),
                    ("codigo", &e.codigo),
                ],
            );
            return recusada(Some(id), &e.codigo);
        }
    };
    let Some(op) = registro::localizar_com(&req.acao, amb) else {
        registrar(
            Prioridade::Info,
            "nao_implementada",
            &[("id", id), ("origem", origem), ("verbo", verbo)],
        );
        return RespostaAjudante::NaoImplementada {
            v: VERSAO_PROTOCOLO_AJUDANTE,
            id_operacao: id.to_owned(),
            verbo: verbo.to_owned(),
        };
    };
    let t0 = Instant::now();
    let r = (op.executar)(&req.acao, amb);
    let duracao_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let dur = duracao_ms.to_string();
    match r {
        Ok(dados) => {
            // `coleta_rede` não vai linha a linha (`C3-31.3`); o resumo por hora fica para depois.
            if decisao.grava_ajudante_operacoes {
                registrar(
                    Prioridade::Info,
                    "concluida",
                    &[
                        ("id", id),
                        ("origem", origem),
                        ("verbo", verbo),
                        ("duracao_ms", &dur),
                    ],
                );
            }
            RespostaAjudante::Concluida {
                v: VERSAO_PROTOCOLO_AJUDANTE,
                id_operacao: id.to_owned(),
                duracao_ms,
                dados,
            }
        }
        Err(f) => {
            registrar(
                Prioridade::Aviso,
                "falhou",
                &[
                    ("id", id),
                    ("origem", origem),
                    ("verbo", verbo),
                    ("codigo", f.codigo()),
                    ("duracao_ms", &dur),
                ],
            );
            RespostaAjudante::Falhou {
                v: VERSAO_PROTOCOLO_AJUDANTE,
                id_operacao: id.to_owned(),
                duracao_ms,
                codigo: CodigoAjudante::de_recusa(f.codigo()),
            }
        }
    }
}
