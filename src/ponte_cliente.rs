//! Lado do agente da ponte (`motor ponte-mcp`; M-49, contrato 7.3): passa as
//! mensagens MCP, uma por linha, entre a entrada e saída padrão e o ponto
//! local do motor.
//!
//! O agente sobrevive ao reinício do motor (ADR-001), e este processo é filho
//! dele. Se saísse no fim do soquete, o agente tentaria subir outro uma vez só,
//! com o motor ainda fora, e ficaria sem as ferramentas até acabar. Por isso a
//! ponte fica: religa no mesmo caminho, com espera crescente e prazo, e refaz o
//! `initialize` antes de passar pedido, porque o motor novo não conhece a
//! conversa MCP de antes.
//!
//! Com a ligação caída, o pedido do agente segue um de três caminhos:
//! - `tools/call` que já tinha saído volta como erro: pode ter sido feita, e
//!   mandar de novo faria duas vezes;
//! - `tools/call` nova espera um pouco a ligação voltar; sem ela, volta como
//!   erro que diz que não foi feita, e não sai mais;
//! - os outros (`initialize`, `tools/list`...) só consultam: saem de novo
//!   quando a ligação volta.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::ControlFlow;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};

use crate::padroes;
use crate::sistema::ponte::{EscritaCliente, LigacaoCliente};

/// `id` do `initialize` refeito pela ponte. A resposta dele não vai ao agente.
const ID_RELIGA: &str = "motor-ponte-religa";

/// Ligação que durou menos que isto não zera a espera entre as tentativas.
const LIGACAO_ESTAVEL: Duration = Duration::from_secs(10);

/// O mesmo código da ponte do lado do motor para "não falei com o servidor".
const CODIGO_FORA: i64 = -32002;

const CAIU_NO_MEIO: &str = "As ferramentas caíram no meio desta chamada porque o motor reiniciou, \
e voltam sozinhas. A chamada pode ter sido feita: confira antes de repetir.";

const NAO_FEITA: &str = "As ferramentas estão fora porque o motor está reiniciando, e voltam \
sozinhas em alguns minutos. Esta chamada não foi feita: espere um minuto e chame de novo.";

/// Prazos da ponte com a ligação caída.
#[derive(Debug, Clone, Copy)]
pub struct Prazos {
    /// Quanto insistir em religar, contado da queda, antes de sair.
    pub religar: Duration,
    /// Primeira espera entre tentativas; dobra a cada falha até `espera_teto`.
    pub espera_inicial: Duration,
    pub espera_teto: Duration,
    /// Quanto uma `tools/call` espera a ligação voltar antes do erro.
    pub segura_chamada: Duration,
    /// Quanto esperar a resposta do `initialize` refeito.
    pub resposta_inicio: Duration,
}

impl Default for Prazos {
    fn default() -> Self {
        Prazos {
            religar: padroes::PRAZO_RELIGAR_PONTE,
            espera_inicial: padroes::ESPERA_INICIAL_RELIGAR_PONTE,
            espera_teto: padroes::ESPERA_TETO_RELIGAR_PONTE,
            segura_chamada: padroes::PRAZO_CHAMADA_SEM_PONTE,
            resposta_inicio: padroes::PRAZO_REFAZER_INICIO_PONTE,
        }
    }
}

/// O que a ponte lê de cada mensagem; o resto passa sem ser olhado.
#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    error: Option<IgnoredAny>,
}

/// Pedido do agente que ainda não teve resposta.
struct Pedido {
    id: Value,
    metodo: String,
    linha: Vec<u8>,
    chegou: Instant,
}

impl Pedido {
    /// `tools/call` pode mudar alguma coisa do outro lado: não se repete.
    fn e_chamada(&self) -> bool {
        self.metodo == "tools/call"
    }
}

enum Evento {
    Agente(Vec<u8>),
    FimAgente,
    /// Linha do motor, com o número da ligação de onde veio.
    Motor(u64, Vec<u8>),
    FimMotor(u64),
}

enum Fase {
    /// Passa tudo.
    Ligada { desde: Instant },
    /// Ligou, refez o `initialize` e espera a resposta dele.
    Refazendo { ate: Instant },
    /// Sem ligação; a próxima tentativa tem hora.
    Caida { tentar_em: Instant },
}

struct Cliente<S, L> {
    saida: S,
    ligar: L,
    tx: Sender<Evento>,
    prazos: Prazos,
    fase: Fase,
    escrita: Option<Box<dyn EscritaCliente>>,
    /// Número da ligação em uso: evento de ligação anterior não conta.
    ligacao: u64,
    /// Já passou pedido alguma vez (a primeira ligação não é uma volta).
    ja_ligou: bool,
    espera: Duration,
    queda: Instant,
    ultimo_erro: String,
    /// `initialize` que o motor já aceitou, com `ID_RELIGA`, pronto para sair.
    inicio: Option<Vec<u8>>,
    /// `notifications/initialized` do agente, que segue o `initialize`.
    iniciado: Option<Vec<u8>>,
    /// Pedidos que saíram na ligação em uso.
    em_voo: Vec<Pedido>,
    /// Pedidos que esperam a ligação, na ordem em que saem.
    na_espera: VecDeque<Pedido>,
    fim_agente: bool,
}

/// Passa as mensagens até o agente fechar a entrada ou o prazo de religar
/// acabar. `ligar` abre uma ligação nova com o ponto local do motor.
pub fn rodar(
    entrada: impl Read + Send + 'static,
    saida: impl Write,
    ligar: impl FnMut() -> io::Result<LigacaoCliente>,
    prazos: Prazos,
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    let tx_agente = tx.clone();
    std::thread::Builder::new().spawn(move || {
        ler_linhas(entrada, true, |l| tx_agente.send(Evento::Agente(l)).is_ok());
        let _ = tx_agente.send(Evento::FimAgente);
    })?;
    let mut c = Cliente::novo(saida, ligar, tx, prazos, Instant::now());
    loop {
        c.no_prazo(Instant::now())?;
        let evento = match c.proximo_prazo() {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(t) => rx.recv_timeout(t.saturating_duration_since(Instant::now())),
        };
        let agora = Instant::now();
        let segue = match evento {
            Ok(Evento::Agente(l)) => {
                c.do_agente(l, agora);
                ControlFlow::Continue(())
            }
            Ok(Evento::FimAgente) => c.agente_saiu(),
            Ok(Evento::Motor(n, l)) if n == c.ligacao => {
                c.do_motor(&l, agora)?;
                ControlFlow::Continue(())
            }
            Ok(Evento::FimMotor(n)) if n == c.ligacao => c.caiu(agora)?,
            Ok(Evento::Motor(..) | Evento::FimMotor(_)) | Err(RecvTimeoutError::Timeout) => {
                ControlFlow::Continue(())
            }
            Err(RecvTimeoutError::Disconnected) => ControlFlow::Break(()),
        };
        if segue.is_break() {
            return Ok(());
        }
    }
}

/// Lê linhas até o fim ou até `linha` devolver `false`. A última, sem o fim de
/// linha, só vale com `completar`: do motor, é uma resposta cortada na queda.
fn ler_linhas(leitura: impl Read, completar: bool, mut linha: impl FnMut(Vec<u8>) -> bool) {
    let mut r = BufReader::with_capacity(64 * 1024, leitura);
    loop {
        let mut l = Vec::new();
        match r.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => return,
            Ok(_) if l.last() == Some(&b'\n') => {}
            Ok(_) if completar => l.push(b'\n'),
            Ok(_) => return,
        }
        if !linha(l) {
            return;
        }
    }
}

impl<S, L> Cliente<S, L>
where
    S: Write,
    L: FnMut() -> io::Result<LigacaoCliente>,
{
    fn novo(saida: S, ligar: L, tx: Sender<Evento>, prazos: Prazos, agora: Instant) -> Self {
        Cliente {
            saida,
            ligar,
            tx,
            prazos,
            fase: Fase::Caida { tentar_em: agora },
            escrita: None,
            ligacao: 0,
            ja_ligou: false,
            espera: prazos.espera_inicial,
            queda: agora,
            ultimo_erro: String::new(),
            inicio: None,
            iniciado: None,
            em_voo: Vec::new(),
            na_espera: VecDeque::new(),
            fim_agente: false,
        }
    }

    fn ligada(&self) -> bool {
        matches!(self.fase, Fase::Ligada { .. })
    }

    /// Quando acordar sem evento nenhum. Ligada, só evento acorda.
    fn proximo_prazo(&self) -> Option<Instant> {
        let da_fase = match self.fase {
            Fase::Ligada { .. } => return None,
            Fase::Refazendo { ate } => ate,
            Fase::Caida { tentar_em } => tentar_em,
        };
        self.na_espera
            .iter()
            .filter(|p| p.e_chamada())
            .map(|p| p.chegou + self.prazos.segura_chamada)
            .chain([da_fase, self.queda + self.prazos.religar])
            .min()
    }

    /// O que venceu com a ligação caída: chamada que esperou demais, tentativa
    /// na hora, `initialize` sem resposta e o prazo de desistir.
    fn no_prazo(&mut self, agora: Instant) -> io::Result<()> {
        if self.ligada() {
            return Ok(());
        }
        let desistir = agora >= self.queda + self.prazos.religar;
        for p in std::mem::take(&mut self.na_espera) {
            let venceu = p.e_chamada() && agora >= p.chegou + self.prazos.segura_chamada;
            if desistir || venceu {
                self.responder_erro(&p.id, NAO_FEITA)?;
            } else {
                self.na_espera.push_back(p);
            }
        }
        if desistir {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "o motor não voltou em {} s ({})",
                    self.prazos.religar.as_secs(),
                    self.ultimo_erro
                ),
            ));
        }
        match self.fase {
            Fase::Caida { tentar_em } if agora >= tentar_em => self.tentar(agora),
            Fase::Refazendo { ate } if agora >= ate => {
                self.ultimo_erro = "o motor não respondeu ao initialize".into();
                self.desligar();
                self.recuar(agora);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Uma tentativa de ligar. A falha marca a próxima; só o que não muda com o
    /// tempo encerra.
    fn tentar(&mut self, agora: Instant) -> io::Result<()> {
        let nova = match (self.ligar)() {
            Ok(l) => l,
            Err(e) if self.sem_conserto(&e) => return Err(e),
            Err(e) => {
                self.ultimo_erro = e.to_string();
                self.recuar(agora);
                return Ok(());
            }
        };
        self.ligacao += 1;
        let (n, tx, leitura) = (self.ligacao, self.tx.clone(), nova.leitura);
        std::thread::Builder::new().spawn(move || {
            ler_linhas(leitura, false, |l| tx.send(Evento::Motor(n, l)).is_ok());
            let _ = tx.send(Evento::FimMotor(n));
        })?;
        self.escrita = Some(nova.escrita);
        match self.inicio.clone() {
            None => self.ligou(agora),
            Some(inicio) => {
                self.fase = Fase::Refazendo {
                    ate: agora + self.prazos.resposta_inicio,
                };
                self.escrever(&inicio);
            }
        }
        Ok(())
    }

    /// O ponto local inseguro nunca é usado. Na primeira ligação ele encerra a
    /// ponte na hora; depois, com o motor recriando a pasta, ela tenta de novo.
    fn sem_conserto(&self, e: &io::Error) -> bool {
        match e.kind() {
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput => true,
            io::ErrorKind::PermissionDenied => !self.ja_ligou,
            _ => false,
        }
    }

    fn recuar(&mut self, agora: Instant) {
        self.fase = Fase::Caida {
            tentar_em: agora + self.espera,
        };
        self.espera = (self.espera * 2).min(self.prazos.espera_teto);
    }

    /// Larga a ligação em uso: o que a leitura dela ainda entregar não conta.
    fn desligar(&mut self) {
        if let Some(e) = self.escrita.take() {
            e.fechar();
        }
        self.ligacao += 1;
    }

    /// Ligação pronta: o que esperava sai, na ordem em que chegou.
    fn ligou(&mut self, agora: Instant) {
        if self.ja_ligou {
            eprintln!(
                "motor: ponte: ligação refeita {} s depois da queda",
                agora.saturating_duration_since(self.queda).as_secs()
            );
        }
        self.ja_ligou = true;
        self.fase = Fase::Ligada { desde: agora };
        if let Some(l) = self.iniciado.clone() {
            self.escrever(&l);
        }
        for p in std::mem::take(&mut self.na_espera) {
            self.mandar(p);
        }
    }

    /// A ligação em uso acabou. `Break`: o agente já tinha fechado a entrada.
    fn caiu(&mut self, agora: Instant) -> io::Result<ControlFlow<()>> {
        self.escrita = None;
        if self.fim_agente {
            return Ok(ControlFlow::Break(()));
        }
        if let Fase::Ligada { desde } = self.fase {
            eprintln!("motor: ponte: o motor fechou a ligação; religando");
            self.queda = agora;
            if agora.saturating_duration_since(desde) >= LIGACAO_ESTAVEL {
                self.espera = self.prazos.espera_inicial;
            }
        }
        let (chamadas, consultas): (Vec<_>, Vec<_>) = std::mem::take(&mut self.em_voo)
            .into_iter()
            .partition(Pedido::e_chamada);
        for p in chamadas {
            self.responder_erro(&p.id, CAIU_NO_MEIO)?;
        }
        for p in consultas.into_iter().rev() {
            self.na_espera.push_front(p);
        }
        self.recuar(agora);
        Ok(ControlFlow::Continue(()))
    }

    /// O agente fechou a entrada. Com a ligação de pé, o motor ainda responde o
    /// que recebeu e fecha; sem ela, não há por quem esperar.
    fn agente_saiu(&mut self) -> ControlFlow<()> {
        self.fim_agente = true;
        match &self.escrita {
            Some(e) if self.ligada() => {
                e.fechar_escrita();
                ControlFlow::Continue(())
            }
            _ => ControlFlow::Break(()),
        }
    }

    fn do_agente(&mut self, linha: Vec<u8>, agora: Instant) {
        let env = serde_json::from_slice::<Envelope>(&linha).ok();
        let (id, metodo) = env.map_or((None, None), |e| (e.id, e.method));
        if let (Some(id), Some(metodo)) = (id, metodo.as_deref()) {
            self.mandar(Pedido {
                id,
                metodo: metodo.to_owned(),
                linha,
                chegou: agora,
            });
            return;
        }
        // Notificação, resposta do agente ou linha que não é mensagem: ninguém
        // espera por ela. Com a ligação caída, só o `initialized` fica.
        match metodo.as_deref() {
            Some("notifications/initialized") => self.iniciado = Some(linha.clone()),
            Some("notifications/cancelled") => self.cancelar(&linha),
            _ => {}
        }
        if self.ligada() {
            self.escrever(&linha);
        }
    }

    /// O agente desistiu de um pedido: o que não saiu não sai mais, e a queda
    /// não responde por ele.
    fn cancelar(&mut self, linha: &[u8]) {
        let Ok(v) = serde_json::from_slice::<Value>(linha) else {
            return;
        };
        let id = &v["params"]["requestId"];
        self.na_espera.retain(|p| p.id != *id);
        self.em_voo.retain(|p| p.id != *id);
    }

    fn do_motor(&mut self, linha: &[u8], agora: Instant) -> io::Result<()> {
        let env = serde_json::from_slice::<Envelope>(linha).ok();
        if let Some(e) = &env
            && e.id.as_ref().and_then(Value::as_str) == Some(ID_RELIGA)
        {
            if e.error.is_none() {
                self.ligou(agora);
            } else {
                // A porta abriu e a credencial ou o servidor ainda não: de novo.
                self.ultimo_erro = "o motor recusou o initialize".into();
                self.desligar();
                self.recuar(agora);
            }
            return Ok(());
        }
        if let Some(e) = env
            && e.method.is_none()
            && let Some(i) = self
                .em_voo
                .iter()
                .position(|p| Some(&p.id) == e.id.as_ref())
        {
            let p = self.em_voo.remove(i);
            if p.metodo == "initialize" && e.error.is_none() {
                self.inicio = com_id_de_religar(&p.linha);
            }
        }
        self.saida.write_all(linha)?;
        self.saida.flush()
    }

    /// Manda o pedido pela ligação, ou o guarda se ela não está de pé.
    fn mandar(&mut self, p: Pedido) {
        if self.ligada() && self.escrever(&p.linha) {
            self.em_voo.push(p);
        } else {
            self.na_espera.push_back(p);
        }
    }

    /// Escreve na ligação. Na falha ela não serve mais: a leitura entrega o que
    /// ainda tiver e avisa o fim, e é `caiu` quem trata a queda.
    fn escrever(&mut self, linha: &[u8]) -> bool {
        let Some(e) = self.escrita.as_mut() else {
            return false;
        };
        if e.write_all(linha).and_then(|()| e.flush()).is_ok() {
            return true;
        }
        e.fechar();
        self.escrita = None;
        false
    }

    fn responder_erro(&mut self, id: &Value, texto: &str) -> io::Result<()> {
        let v = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": CODIGO_FORA, "message": texto},
        });
        self.saida.write_all(format!("{v}\n").as_bytes())?;
        self.saida.flush()
    }
}

/// O `initialize` do agente com o `id` da ponte, em uma linha.
fn com_id_de_religar(linha: &[u8]) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(linha).ok()?;
    v["id"] = json!(ID_RELIGA);
    Some(format!("{v}\n").into_bytes())
}

#[cfg(all(test, target_os = "linux"))]
mod testes {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread::{JoinHandle, sleep};

    use super::*;
    use crate::sistema::ponte::{Atual, PonteLocal};

    /// Teto de qualquer espera dos testes: só passa dele quem está preso.
    const TETO: Duration = Duration::from_secs(10);
    /// Janela em que "não chegou nada" vale como resposta.
    const SILENCIO: Duration = Duration::from_millis(200);

    fn prazos() -> Prazos {
        Prazos {
            religar: TETO,
            espera_inicial: Duration::from_millis(10),
            espera_teto: Duration::from_millis(40),
            segura_chamada: TETO,
            resposta_inicio: TETO,
        }
    }

    /// Uma ponta que fala JSON por linha.
    struct Fio {
        leitura: BufReader<UnixStream>,
        escrita: UnixStream,
    }

    impl Fio {
        fn novo(leitura: UnixStream, escrita: UnixStream) -> Self {
            leitura.set_read_timeout(Some(TETO)).unwrap();
            Fio {
                leitura: BufReader::new(leitura),
                escrita,
            }
        }

        fn manda(&mut self, v: Value) {
            self.escrita.write_all(format!("{v}\n").as_bytes()).unwrap();
        }

        fn recebe(&mut self) -> Value {
            let mut l = String::new();
            let n = self
                .leitura
                .read_line(&mut l)
                .expect("nada chegou no prazo");
            assert!(n > 0, "a outra ponta fechou");
            serde_json::from_str(&l).unwrap_or_else(|e| panic!("linha inválida ({e}): {l}"))
        }

        /// Nada chega durante `SILENCIO`.
        fn calado(&mut self) {
            self.leitura
                .get_ref()
                .set_read_timeout(Some(SILENCIO))
                .unwrap();
            let mut l = String::new();
            let r = self.leitura.read_line(&mut l);
            assert!(r.is_err(), "chegou o que não devia: {l:?}");
            self.leitura.get_ref().set_read_timeout(Some(TETO)).unwrap();
        }

        /// A outra ponta fechou, e não mandou mais nada antes disso.
        fn viu_o_fim(&mut self) {
            let mut l = String::new();
            let n = self.leitura.read_line(&mut l).expect("o fim não chegou");
            assert_eq!(n, 0, "chegou o que não devia: {l:?}");
        }

        /// Responde o pedido recebido com um resultado que diz quem é.
        fn responde(&mut self, pedido: &Value, texto: &str) {
            self.manda(json!({"jsonrpc": "2.0", "id": pedido["id"], "result": {"de": texto}}));
        }
    }

    /// O motor do teste: o ponto local de verdade, com o teste atendendo.
    struct MotorFalso {
        ouvinte: UnixListener,
        caminho: PathBuf,
    }

    impl MotorFalso {
        /// Como o motor faz: apaga o soquete que a execução anterior deixou.
        fn sobe(caminho: &Path) -> Self {
            let _ = std::fs::remove_file(caminho);
            let ouvinte = UnixListener::bind(caminho).unwrap();
            ouvinte.set_nonblocking(true).unwrap();
            MotorFalso {
                ouvinte,
                caminho: caminho.to_owned(),
            }
        }

        fn atende(&self) -> Fio {
            let fim = Instant::now() + TETO;
            loop {
                match self.ouvinte.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        return Fio::novo(s.try_clone().unwrap(), s);
                    }
                    Err(e) => assert!(Instant::now() < fim, "a ponte não ligou: {e}"),
                }
                sleep(Duration::from_millis(5));
            }
        }

        /// O motor sai: a ligação fecha e o arquivo do soquete fica, sem
        /// ninguém ouvindo ("Connection refused"), como na troca de versão.
        fn cai(self, fio: Fio) -> PathBuf {
            drop(self.ouvinte);
            drop(fio);
            self.caminho
        }
    }

    /// A ponte rodando, com a ponta do agente na mão do teste.
    struct Banca {
        agente: Fio,
        ponte: JoinHandle<io::Result<()>>,
        pasta: PathBuf,
        tentativas: Arc<AtomicU32>,
    }

    impl Drop for Banca {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.pasta);
        }
    }

    fn pasta_nova() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "ponte-cli-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        crate::caminhos::criar_pasta_privada(&p).unwrap();
        p
    }

    impl Banca {
        fn nova(prazos: Prazos) -> (Self, PathBuf) {
            let pasta = pasta_nova();
            let soquete = pasta.join("x.sock");
            let s = soquete.clone();
            let b = Self::com_ligar(pasta, prazos, move || Atual::ligar_cliente(&s));
            (b, soquete)
        }

        fn com_ligar(
            pasta: PathBuf,
            prazos: Prazos,
            mut ligar: impl FnMut() -> io::Result<LigacaoCliente> + Send + 'static,
        ) -> Self {
            let (entrada, escrita) = UnixStream::pair().unwrap();
            let (leitura, saida) = UnixStream::pair().unwrap();
            let tentativas = Arc::new(AtomicU32::new(0));
            let n = tentativas.clone();
            let contada = move || {
                n.fetch_add(1, Ordering::SeqCst);
                ligar()
            };
            let ponte = std::thread::spawn(move || rodar(entrada, saida, contada, prazos));
            Banca {
                agente: Fio::novo(leitura, escrita),
                ponte,
                pasta,
                tentativas,
            }
        }

        /// Sobe o motor e faz o começo da conversa MCP.
        fn iniciada(prazos: Prazos) -> (Self, MotorFalso, Fio) {
            let (mut b, soquete) = Self::nova(prazos);
            let motor = MotorFalso::sobe(&soquete);
            let mut fio = motor.atende();
            b.agente.manda(inicio());
            let p = fio.recebe();
            assert_eq!(p, inicio());
            fio.responde(&p, "motor 1");
            assert_eq!(b.agente.recebe()["result"]["de"], "motor 1");
            b.agente.manda(iniciado());
            assert_eq!(fio.recebe(), iniciado());
            (b, motor, fio)
        }

        fn fecha_a_entrada(&self) {
            self.agente
                .escrita
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
        }

        /// O agente fecha a entrada; o motor vê o fim e fecha, como o de
        /// verdade; a ponte sai.
        fn encerra(self, mut fio: Fio) -> io::Result<()> {
            self.fecha_a_entrada();
            fio.viu_o_fim();
            drop(fio);
            self.sai()
        }

        /// O agente fecha a entrada com o motor fora: a ponte sai sozinha.
        fn encerra_sem_motor(self) -> io::Result<()> {
            self.fecha_a_entrada();
            self.sai()
        }

        /// A ponte tem de sair no teto.
        fn sai(mut self) -> io::Result<()> {
            let fim = Instant::now() + TETO;
            while !self.ponte.is_finished() {
                assert!(Instant::now() < fim, "a ponte ficou de pé");
                sleep(Duration::from_millis(5));
            }
            let ponte = std::mem::replace(&mut self.ponte, std::thread::spawn(|| Ok(())));
            ponte.join().unwrap()
        }
    }

    fn inicio() -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "teste"}}})
    }

    fn iniciado() -> Value {
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    }

    fn chamada(id: u64) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "eco", "arguments": {"n": id}}})
    }

    fn lista(id: u64) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
    }

    /// O motor volta: atende a ligação nova e responde o `initialize` refeito.
    fn volta(soquete: &Path, texto: &str) -> (MotorFalso, Fio) {
        let motor = MotorFalso::sobe(soquete);
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p["method"], "initialize", "{p}");
        assert_eq!(p["id"], ID_RELIGA, "{p}");
        assert_eq!(p["params"], inicio()["params"], "{p}");
        fio.responde(&p, texto);
        assert_eq!(fio.recebe(), iniciado());
        (motor, fio)
    }

    fn mensagem_de_erro(v: &Value) -> &str {
        assert_eq!(v["error"]["code"], CODIGO_FORA, "{v}");
        v["error"]["message"].as_str().unwrap_or_default()
    }

    #[test]
    fn passa_as_mensagens_e_sai_quando_o_agente_fecha() {
        let (mut b, _motor, mut fio) = Banca::iniciada(prazos());
        b.agente.manda(chamada(2));
        let p = fio.recebe();
        assert_eq!(p, chamada(2));
        // A entrada fecha com a chamada em voo: a resposta ainda chega.
        b.fecha_a_entrada();
        fio.viu_o_fim();
        fio.responde(&p, "motor 1");
        drop(fio);
        assert_eq!(b.agente.recebe()["id"], 2);
        assert!(b.sai().is_ok());
    }

    #[test]
    fn motor_volta_e_a_ponte_refaz_o_inicio_antes_do_pedido() {
        let (mut b, motor, fio) = Banca::iniciada(prazos());
        let soquete = motor.cai(fio);
        sleep(Duration::from_millis(60));
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        b.agente.manda(chamada(2));
        let p = fio.recebe();
        assert_eq!(p, chamada(2));
        fio.responde(&p, "motor 2");
        // O agente só vê a resposta dele, nada do `initialize` refeito.
        let r = b.agente.recebe();
        assert_eq!(
            (&r["id"], &r["result"]["de"]),
            (&json!(2), &json!("motor 2"))
        );
        fio.calado();
        b.agente.calado();
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn chamada_no_meio_da_queda_volta_como_erro_e_nao_sai_de_novo() {
        let (mut b, motor, mut fio) = Banca::iniciada(prazos());
        b.agente.manda(chamada(2));
        assert_eq!(fio.recebe(), chamada(2));
        let soquete = motor.cai(fio);
        let r = b.agente.recebe();
        assert_eq!(r["id"], 2);
        assert_eq!(mensagem_de_erro(&r), CAIU_NO_MEIO);
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        fio.calado();
        b.agente.calado();
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn chamada_com_o_motor_fora_sai_uma_vez_quando_ele_volta() {
        let (mut b, motor, fio) = Banca::iniciada(prazos());
        let soquete = motor.cai(fio);
        sleep(Duration::from_millis(60));
        b.agente.manda(chamada(2));
        b.agente.manda(chamada(3));
        b.agente.calado();
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        for id in [2, 3] {
            let p = fio.recebe();
            assert_eq!(p, chamada(id));
            fio.responde(&p, "motor 2");
            assert_eq!(b.agente.recebe()["id"], id);
        }
        fio.calado();
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn chamada_que_esperou_demais_volta_como_erro_e_nao_sai_na_volta() {
        let (mut b, motor, fio) = Banca::iniciada(Prazos {
            segura_chamada: Duration::from_millis(150),
            ..prazos()
        });
        let soquete = motor.cai(fio);
        sleep(Duration::from_millis(60));
        let t0 = Instant::now();
        b.agente.manda(chamada(2));
        let r = b.agente.recebe();
        assert_eq!(r["id"], 2);
        assert_eq!(mensagem_de_erro(&r), NAO_FEITA);
        assert!(t0.elapsed() >= Duration::from_millis(150), "nem esperou");
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        fio.calado();
        // A ponte segue boa: a chamada repetida pelo agente passa.
        b.agente.manda(chamada(3));
        let p = fio.recebe();
        assert_eq!(p, chamada(3));
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn consulta_no_meio_da_queda_sai_de_novo_com_o_mesmo_id() {
        let (mut b, motor, mut fio) = Banca::iniciada(prazos());
        b.agente.manda(lista(2));
        assert_eq!(fio.recebe(), lista(2));
        let soquete = motor.cai(fio);
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        let p = fio.recebe();
        assert_eq!(p, lista(2));
        fio.responde(&p, "motor 2");
        let r = b.agente.recebe();
        assert_eq!(
            (&r["id"], &r["result"]["de"]),
            (&json!(2), &json!("motor 2"))
        );
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn inicio_sem_resposta_na_queda_sai_de_novo_como_o_agente_mandou() {
        let (mut b, soquete) = Banca::nova(prazos());
        let motor = MotorFalso::sobe(&soquete);
        let mut fio = motor.atende();
        b.agente.manda(inicio());
        assert_eq!(fio.recebe(), inicio());
        motor.cai(fio);
        let motor = MotorFalso::sobe(&soquete);
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p, inicio(), "o `initialize` do agente, e não um refeito");
        fio.responde(&p, "motor 2");
        assert_eq!(b.agente.recebe()["result"]["de"], "motor 2");
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn ponte_que_nasce_com_o_motor_fora_espera_por_ele() {
        let (mut b, soquete) = Banca::nova(prazos());
        b.agente.manda(inicio());
        b.agente.calado();
        let motor = MotorFalso::sobe(&soquete);
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p, inicio());
        fio.responde(&p, "motor 1");
        assert_eq!(b.agente.recebe()["result"]["de"], "motor 1");
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn porta_aberta_sem_credencial_tenta_de_novo() {
        let (mut b, motor, fio) = Banca::iniciada(prazos());
        let soquete = motor.cai(fio);
        let motor = MotorFalso::sobe(&soquete);
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p["id"], ID_RELIGA);
        // Nada sai antes de o motor aceitar o `initialize`.
        b.agente.manda(chamada(2));
        fio.calado();
        fio.manda(json!({"jsonrpc": "2.0", "id": p["id"],
            "error": {"code": -32001, "message": "credencial indisponível"}}));
        // Larga a ligação recusada e volta por outra, sem contar nada ao agente.
        fio.viu_o_fim();
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p["id"], ID_RELIGA);
        fio.responde(&p, "motor 2");
        assert_eq!(fio.recebe(), iniciado());
        let p = fio.recebe();
        assert_eq!(p, chamada(2));
        fio.responde(&p, "motor 2");
        assert_eq!(b.agente.recebe()["result"]["de"], "motor 2");
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn inicio_refeito_sem_resposta_tenta_de_novo() {
        let (b, motor, fio) = Banca::iniciada(Prazos {
            resposta_inicio: Duration::from_millis(500),
            ..prazos()
        });
        let soquete = motor.cai(fio);
        let motor = MotorFalso::sobe(&soquete);
        let mut mudo = motor.atende();
        assert_eq!(mudo.recebe()["id"], ID_RELIGA);
        let mut fio = motor.atende();
        let p = fio.recebe();
        assert_eq!(p["id"], ID_RELIGA);
        fio.responde(&p, "motor 2");
        assert_eq!(fio.recebe(), iniciado());
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn duas_quedas_seguidas() {
        let (mut b, motor, fio) = Banca::iniciada(prazos());
        let soquete = motor.cai(fio);
        let (motor, fio) = volta(&soquete, "motor 2");
        motor.cai(fio);
        let (_motor, mut fio) = volta(&soquete, "motor 3");
        b.agente.manda(chamada(2));
        let p = fio.recebe();
        assert_eq!(p, chamada(2));
        fio.responde(&p, "motor 3");
        assert_eq!(b.agente.recebe()["result"]["de"], "motor 3");
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn resposta_cortada_na_queda_nao_chega_ao_agente() {
        let (mut b, motor, mut fio) = Banca::iniciada(prazos());
        b.agente.manda(chamada(2));
        assert_eq!(fio.recebe(), chamada(2));
        fio.escrita
            .write_all(br#"{"jsonrpc":"2.0","id":2,"result":{"con"#)
            .unwrap();
        motor.cai(fio);
        // `recebe` recusa linha que não é JSON: só o erro da ponte passa.
        let r = b.agente.recebe();
        assert_eq!(r["id"], 2);
        assert_eq!(mensagem_de_erro(&r), CAIU_NO_MEIO);
        assert!(b.encerra_sem_motor().is_ok());
    }

    #[test]
    fn pedido_cancelado_com_o_motor_fora_nao_sai_na_volta() {
        let (mut b, motor, fio) = Banca::iniciada(prazos());
        let soquete = motor.cai(fio);
        sleep(Duration::from_millis(60));
        b.agente.manda(chamada(2));
        b.agente.manda(
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": 2, "reason": "o agente desistiu"}}),
        );
        b.agente.manda(chamada(3));
        b.agente.calado();
        let (_motor, mut fio) = volta(&soquete, "motor 2");
        assert_eq!(fio.recebe(), chamada(3));
        assert!(b.encerra(fio).is_ok());
    }

    #[test]
    fn agente_que_fecha_com_o_motor_fora_leva_a_ponte_junto() {
        let (b, motor, fio) = Banca::iniciada(prazos());
        motor.cai(fio);
        sleep(Duration::from_millis(60));
        let t0 = Instant::now();
        assert!(b.encerra_sem_motor().is_ok());
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    }

    #[test]
    fn prazo_de_religar_acaba_e_a_ponte_sai() {
        let (mut b, motor, fio) = Banca::iniciada(Prazos {
            religar: Duration::from_secs(1),
            ..prazos()
        });
        motor.cai(fio);
        sleep(Duration::from_millis(60));
        b.agente.manda(lista(2));
        let r = b.agente.recebe();
        assert_eq!(r["id"], 2);
        assert_eq!(mensagem_de_erro(&r), NAO_FEITA);
        let tentativas = b.tentativas.clone();
        let e = b.sai().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        // Em 1 s cabem as esperas de 10 e 20 ms e umas 24 de 40. Sem a pausa
        // seriam milhares, e cada ponte do servidor comeria uma CPU.
        let n = tentativas.load(Ordering::SeqCst);
        assert!((3..=30).contains(&n), "{n} tentativas");
    }

    #[test]
    fn ponto_local_inseguro_encerra_so_antes_da_primeira_ligacao() {
        let recusa = || io::Error::new(io::ErrorKind::PermissionDenied, "pasta aberta");
        let b = Banca::com_ligar(pasta_nova(), prazos(), move || Err(recusa()));
        let e = b.sai().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);

        // Depois de ligada, a recusa é tratada como motor fora.
        let pasta = pasta_nova();
        let soquete = pasta.join("x.sock");
        let motor = MotorFalso::sobe(&soquete);
        let (mut vez, s) = (0, soquete.clone());
        let mut b = Banca::com_ligar(pasta, prazos(), move || {
            vez += 1;
            if vez == 2 {
                return Err(recusa());
            }
            Atual::ligar_cliente(&s)
        });
        let fio = motor.atende();
        motor.cai(fio);
        let motor = MotorFalso::sobe(&soquete);
        let mut fio = motor.atende();
        assert!(b.tentativas.load(Ordering::SeqCst) >= 3);
        b.agente.manda(lista(2));
        assert_eq!(fio.recebe(), lista(2));
        assert!(b.encerra(fio).is_ok());
    }
}
