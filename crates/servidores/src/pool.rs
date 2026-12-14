//! Pool de conexões SSH multiplexadas (`C13-08`) com derrubada transitiva `<= 2 s` (`C13-10.1`).
//!
//! - Chave: `(servidor_id, usuario_remoto, chave_cofre_id, chave_rotacionado_em,
//!   host_key_sha256, cadeia_transporte_assinatura, usuario_so_ponte)`: trocar destino, salto,
//!   pin ou rotacionar a chave no Cofre nunca reaproveita conexão antiga.
//! - Tetos: `8` canais de sessão por conexão, `4` conexões por servidor, `64` globais (espera até
//!   `5 s` por vaga, depois `429 servidor.limite_conexoes`).
//! - Toda conexão nova refaz DNS + guarda SSRF e confere o estado de toda a cadeia (o
//!   [`Conector`] faz isso em cada chamada).
//! - Ociosidade: conexão sem canal emprestado fecha depois de `180 s` (configurável `30..=900 s`).
//! - Disjuntor: `1..=4` falhas seguidas → `degradado`, `>= 5` → `offline`, com espera crescente
//!   entre tentativas; `chave_alterada`, `auth_rejeitada` e `algoritmo_inseguro` param na hora
//!   e ficam bloqueados até [`Pool::liberar_bloqueio`] (zero retentativa em laço).
//! - [`Pool::derrubar`] fecha toda conexão cujo destino ou salto seja o servidor (ou qualquer um
//!   da lista), avisa quem tem empréstimo (terminais, túneis) e termina em `<= 2 s`.
//! - Saúde da rota inteira: bloqueio duro e espera de reconexão de **qualquer** servidor da rota
//!   (destino ou salto) seguram a tentativa antes de abrir rede ou o Cofre.
//! - Conexão em voo: cada servidor tem uma geração que [`Pool::derrubar_varios`] incrementa; a
//!   conexão que termina depois de uma derrubada de qualquer servidor da rota é encerrada e
//!   devolve `409 servidor.conexao_derrubada` (nunca entra no pool).
//! - A vaga de "conectando" é uma guarda: `emprestar` cancelado (cliente que cai, `timeout`,
//!   `select!`) devolve a vaga no `Drop`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nucleo_fundacao::recusa::Recusa;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;

use crate::cripto::ChaveObservada;
use crate::dominio::modelo::EstadoServidor;
use crate::transporte::{Conector, ErroSsh, Rota, SessaoSsh};

/// Tetos e prazos do pool (todos com teto duro no construtor).
#[derive(Debug, Clone)]
pub struct LimitesPool {
    pub canais_por_conexao: usize,
    pub conexoes_por_servidor: usize,
    pub conexoes_globais: usize,
    pub espera_vaga: Duration,
    pub ociosidade: Duration,
    pub varredura: Duration,
    pub prazo_derrubada: Duration,
    /// Espera mínima entre tentativas depois de `n` falhas seguidas (`1 s, 2 s, 5 s, 15 s, 30 s`).
    pub espera_reconexao: [Duration; 5],
}

impl Default for LimitesPool {
    fn default() -> Self {
        Self {
            canais_por_conexao: 8,
            conexoes_por_servidor: 4,
            conexoes_globais: 64,
            espera_vaga: Duration::from_secs(5),
            ociosidade: Duration::from_secs(180),
            varredura: Duration::from_secs(5),
            prazo_derrubada: Duration::from_secs(2),
            espera_reconexao: [
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(15),
                Duration::from_secs(30),
            ],
        }
    }
}

impl LimitesPool {
    fn aparado(mut self) -> Self {
        self.canais_por_conexao = self.canais_por_conexao.clamp(1, 8);
        self.conexoes_por_servidor = self.conexoes_por_servidor.clamp(1, 4);
        self.conexoes_globais = self.conexoes_globais.clamp(1, 64);
        self.espera_vaga = self.espera_vaga.min(Duration::from_secs(5));
        self.ociosidade = self.ociosidade.min(Duration::from_secs(900));
        self.prazo_derrubada = self.prazo_derrubada.min(Duration::from_secs(2));
        self
    }
}

/// Evento publicado pelo pool (o `servico` traduz para `servidor.*` no SSE e grava no banco).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventoPool {
    Estado {
        servidor_id: String,
        estado: EstadoServidor,
        falhas_consecutivas: u32,
    },
    ChaveAlterada {
        servidor_id: String,
        anterior_algoritmo: String,
        anterior_sha256: String,
        nova: ChaveObservada,
    },
    Derrubado {
        servidor_id: String,
        conexoes: usize,
    },
}

/// Chave canônica do pool.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChavePool {
    pub servidor_id: String,
    pub usuario_remoto: String,
    pub chave_cofre_id: String,
    pub chave_rotacionado_em: i64,
    pub host_key_sha256: String,
    pub cadeia: String,
    pub usuario_so_ponte: Option<String>,
}

struct Conexao {
    id: u64,
    chave: ChavePool,
    servidores: Vec<String>,
    sessao: Arc<SessaoSsh>,
    canais: Arc<Semaphore>,
    canais_total: usize,
    ultimo_uso: Arc<std::sync::Mutex<Instant>>,
    encerrar: watch::Sender<bool>,
    _vaga_global: OwnedSemaphorePermit,
}

#[derive(Default)]
struct Saude {
    falhas: u32,
    ultima_falha: Option<Instant>,
    bloqueio: Option<Recusa>,
}

#[derive(Default)]
struct Estado {
    conexoes: Vec<Conexao>,
    saude: HashMap<String, Saude>,
    /// Incrementada a cada derrubada do servidor (pega conexão em voo).
    geracoes: HashMap<String, u64>,
}

/// Conexões sendo abertas por servidor. Fica fora do `Mutex` assíncrono para a guarda poder
/// devolver a vaga no `Drop` (síncrono) quando o `emprestar` é cancelado.
type Conectando = Arc<std::sync::Mutex<HashMap<String, usize>>>;

/// Vaga reservada para abrir uma conexão; devolvida em qualquer saída, inclusive cancelamento.
struct ReservaConexao {
    conectando: Conectando,
    servidor_id: String,
}

impl ReservaConexao {
    fn nova(conectando: &Conectando, servidor_id: &str) -> Self {
        if let Ok(mut m) = conectando.lock() {
            *m.entry(servidor_id.to_owned()).or_insert(0) += 1;
        }
        Self {
            conectando: Arc::clone(conectando),
            servidor_id: servidor_id.to_owned(),
        }
    }
}

impl Drop for ReservaConexao {
    fn drop(&mut self) {
        if let Ok(mut m) = self.conectando.lock()
            && let Some(n) = m.get_mut(&self.servidor_id)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.servidor_id);
            }
        }
    }
}

/// Empréstimo de um canal de sessão numa conexão do pool. Enquanto existe, a conexão não é
/// considerada ociosa; [`Emprestimo::encerrada`] acorda quando o pool derruba a conexão.
pub struct Emprestimo {
    sessao: Arc<SessaoSsh>,
    encerrar: watch::Receiver<bool>,
    pub conexao_id: u64,
    ultimo_uso: Arc<std::sync::Mutex<Instant>>,
    /// Semáforo de canais da conexão (canal auxiliar também conta no teto, `C13-08`).
    canais: Arc<Semaphore>,
    _canal: OwnedSemaphorePermit,
}

impl Drop for Emprestimo {
    fn drop(&mut self) {
        // A ociosidade conta a partir da devolução do canal, não do empréstimo.
        if let Ok(mut g) = self.ultimo_uso.lock() {
            *g = Instant::now();
        }
    }
}

impl std::fmt::Debug for Emprestimo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emprestimo")
            .field("conexao_id", &self.conexao_id)
            .finish_non_exhaustive()
    }
}

impl Emprestimo {
    pub fn sessao(&self) -> &SessaoSsh {
        &self.sessao
    }

    /// Resolve quando o pool derruba a conexão (pausa, `chave_alterada`, rotação, exclusão).
    pub async fn encerrada(&self) {
        let mut rx = self.encerrar.clone();
        loop {
            if *rx.borrow_and_update() || self.sessao.fechada() {
                return;
            }
            tokio::select! {
                r = rx.changed() => if r.is_err() { return; },
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    pub fn foi_encerrada(&self) -> bool {
        *self.encerrar.borrow() || self.sessao.fechada()
    }

    /// Vaga para um canal auxiliar na mesma conexão (ex.: a listagem do SFTP), dentro do teto de
    /// canais por conexão: espera até `2 s`, depois `429 servidor.limite_canais`; com a conexão
    /// já derrubada (semáforo fechado), `409 servidor.conexao_derrubada`. Segure a vaga enquanto
    /// o canal existir.
    pub async fn vaga_de_canal(&self) -> Result<OwnedSemaphorePermit, ErroSsh> {
        match tokio::time::timeout(
            Duration::from_secs(2),
            Arc::clone(&self.canais).acquire_owned(),
        )
        .await
        {
            Ok(Ok(vaga)) => Ok(vaga),
            Ok(Err(_)) => Err(ErroSsh::from(Recusa::conflito(
                "servidor.conexao_derrubada",
            ))),
            Err(_) => Err(ErroSsh::from(Recusa::nova(429, "servidor.limite_canais"))),
        }
    }
}

/// Pool assíncrono de conexões SSH.
pub struct Pool {
    conector: Arc<Conector>,
    limites: LimitesPool,
    estado: Arc<Mutex<Estado>>,
    conectando: Conectando,
    vagas_globais: Arc<Semaphore>,
    eventos: broadcast::Sender<EventoPool>,
    proximo_id: AtomicU64,
    varredor: JoinHandle<()>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("limites", &self.limites)
            .finish_non_exhaustive()
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.varredor.abort();
    }
}

impl Pool {
    /// Cria o pool e a varredura de ociosidade (precisa de um runtime `tokio`).
    pub fn novo(conector: Arc<Conector>, limites: LimitesPool) -> Arc<Self> {
        let limites = limites.aparado();
        let estado = Arc::new(Mutex::new(Estado::default()));
        let (eventos, _) = broadcast::channel(256);
        let varredor = tokio::spawn(varrer_ociosas(
            Arc::clone(&estado),
            limites.ociosidade,
            limites.varredura,
            limites.prazo_derrubada,
        ));
        Arc::new(Self {
            conector,
            vagas_globais: Arc::new(Semaphore::new(limites.conexoes_globais)),
            limites,
            estado,
            conectando: Arc::default(),
            eventos,
            proximo_id: AtomicU64::new(1),
            varredor,
        })
    }

    pub fn conector(&self) -> &Conector {
        &self.conector
    }

    pub fn assinar(&self) -> broadcast::Receiver<EventoPool> {
        self.eventos.subscribe()
    }

    /// Conexões abertas agora (todas ou só as de um servidor como destino).
    pub async fn conexoes_abertas(&self, servidor_id: Option<&str>) -> usize {
        let estado = self.estado.lock().await;
        estado
            .conexoes
            .iter()
            .filter(|c| !c.sessao.fechada())
            .filter(|c| servidor_id.is_none_or(|id| c.chave.servidor_id == id))
            .count()
    }

    /// Conexões sendo abertas agora para o servidor (vagas de "conectando" reservadas).
    pub fn conectando(&self, servidor_id: &str) -> usize {
        self.conectando
            .lock()
            .map(|m| m.get(servidor_id).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Estado de saúde visto pelo pool (`None` se nunca tentou).
    pub async fn saude(&self, servidor_id: &str) -> Option<(EstadoServidor, u32)> {
        let estado = self.estado.lock().await;
        estado
            .saude
            .get(servidor_id)
            .map(|s| (estado_por_falhas(s.falhas), s.falhas))
    }

    /// Tira o bloqueio duro (depois de `confirmar-chave` com Nível 3 ou de corrigir a chave).
    pub async fn liberar_bloqueio(&self, servidor_id: &str) {
        let mut estado = self.estado.lock().await;
        if let Some(s) = estado.saude.get_mut(servidor_id) {
            s.bloqueio = None;
            s.falhas = 0;
            s.ultima_falha = None;
        }
    }

    fn chave_de(rota: &Rota, cadeia: String, usuario_so_ponte: Option<&str>) -> ChavePool {
        let d = &rota.destino;
        ChavePool {
            servidor_id: d.servidor_id.clone(),
            usuario_remoto: d.usuario_remoto.clone(),
            chave_cofre_id: d.chave_cofre_id.clone(),
            chave_rotacionado_em: d.chave_rotacionado_em,
            host_key_sha256: d
                .host_key
                .as_ref()
                .map(|h| h.sha256.clone())
                .unwrap_or_default(),
            cadeia,
            usuario_so_ponte: usuario_so_ponte.map(str::to_owned),
        }
    }

    /// Empresta um canal de sessão: reaproveita conexão viva com a mesma chave e vaga, ou abre
    /// uma nova dentro dos tetos.
    pub async fn emprestar(&self, rota: &Rota) -> Result<Emprestimo, ErroSsh> {
        self.emprestar_como(rota, None).await
    }

    /// Igual a [`Pool::emprestar`], segregando por `usuario_so` em `no_ponte` (`A7`).
    pub async fn emprestar_como(
        &self,
        rota: &Rota,
        usuario_so_ponte: Option<&str>,
    ) -> Result<Emprestimo, ErroSsh> {
        let cadeia = rota.validar(&self.conector.config, true)?;
        let chave = Self::chave_de(rota, cadeia, usuario_so_ponte);
        let servidor_id = rota.destino.servidor_id.clone();
        let servidores = rota.servidores();
        let prazo = Instant::now() + self.limites.espera_vaga;
        let (reserva, geracoes) = loop {
            match self
                .tentar_reaproveitar_ou_reservar(&chave, &servidor_id, &servidores)
                .await?
            {
                Passo::Pronto(e) => return Ok(e),
                Passo::Conectar(reserva, geracoes) => break (reserva, geracoes),
                Passo::Esperar => {
                    if Instant::now() >= prazo {
                        return Err(ErroSsh::de(
                            Recusa::nova(429, "servidor.limite_conexoes"),
                            &servidor_id,
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        // A guarda `reserva` vive até a conexão entrar no pool (ou falhar, ou ser cancelada).
        let resultado = self.conectar_reservado(rota, chave, prazo, geracoes).await;
        drop(reserva);
        resultado
    }

    async fn tentar_reaproveitar_ou_reservar(
        &self,
        chave: &ChavePool,
        servidor_id: &str,
        servidores: &[String],
    ) -> Result<Passo, ErroSsh> {
        let mut estado = self.estado.lock().await;
        // Bloqueio e espera de reconexão valem para destino **e** saltos (`C13-08.4`).
        for id in servidores {
            let Some(s) = estado.saude.get(id) else {
                continue;
            };
            if let Some(b) = &s.bloqueio {
                return Err(ErroSsh::de(b.clone(), id));
            }
            if s.falhas > 0
                && let Some(t) = s.ultima_falha
            {
                let idx = usize::try_from(s.falhas.saturating_sub(1))
                    .unwrap_or(4)
                    .min(4);
                if t.elapsed() < self.limites.espera_reconexao[idx] {
                    return Err(ErroSsh::de(
                        Recusa::nova(503, "servidor.aguardando_reconexao"),
                        id,
                    ));
                }
            }
        }
        estado.conexoes.retain(|c| !c.sessao.fechada());
        for c in estado.conexoes.iter_mut() {
            if c.chave == *chave
                && !*c.encerrar.borrow()
                && let Ok(permit) = Arc::clone(&c.canais).try_acquire_owned()
            {
                return Ok(Passo::Pronto(Emprestimo {
                    sessao: Arc::clone(&c.sessao),
                    encerrar: c.encerrar.subscribe(),
                    conexao_id: c.id,
                    ultimo_uso: Arc::clone(&c.ultimo_uso),
                    canais: Arc::clone(&c.canais),
                    _canal: permit,
                }));
            }
        }
        let do_servidor = estado
            .conexoes
            .iter()
            .filter(|c| c.chave.servidor_id == servidor_id)
            .count()
            + self.conectando(servidor_id);
        if do_servidor >= self.limites.conexoes_por_servidor {
            return Ok(Passo::Esperar);
        }
        let geracoes = servidores
            .iter()
            .map(|id| estado.geracoes.get(id).copied().unwrap_or(0))
            .collect();
        Ok(Passo::Conectar(
            ReservaConexao::nova(&self.conectando, servidor_id),
            geracoes,
        ))
    }

    async fn conectar_reservado(
        &self,
        rota: &Rota,
        chave: ChavePool,
        prazo: Instant,
        geracoes: Vec<u64>,
    ) -> Result<Emprestimo, ErroSsh> {
        let servidor_id = rota.destino.servidor_id.clone();
        let servidores = rota.servidores();
        let restante = prazo.saturating_duration_since(Instant::now());
        let vaga = tokio::time::timeout(restante, Arc::clone(&self.vagas_globais).acquire_owned())
            .await
            .map_err(|_| ErroSsh::de(Recusa::nova(429, "servidor.limite_conexoes"), &servidor_id))?
            .map_err(|_| {
                ErroSsh::de(
                    Recusa::indisponivel("servidor.pool_encerrado"),
                    &servidor_id,
                )
            })?;
        let sessao = match self.conector.conectar(rota).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.registrar_falha(&e, rota).await;
                return Err(e);
            }
        };
        let canais = Arc::new(Semaphore::new(self.limites.canais_por_conexao));
        let permit = Arc::clone(&canais)
            .try_acquire_owned()
            .map_err(|_| ErroSsh::de(Recusa::nova(429, "servidor.limite_canais"), &servidor_id))?;
        let (encerrar, rx) = watch::channel(false);
        let id = self.proximo_id.fetch_add(1, Ordering::Relaxed);
        let ultimo_uso = Arc::new(std::sync::Mutex::new(Instant::now()));
        let mut estado = self.estado.lock().await;
        // Derrubada (pausa, revogação, rotação, `chave_alterada`) de qualquer servidor da rota
        // durante a conexão: a sessão nova não entra no pool nem volta ao chamador (`C13-10.1`).
        let derrubada = servidores
            .iter()
            .zip(&geracoes)
            .any(|(id, g)| estado.geracoes.get(id).copied().unwrap_or(0) != *g);
        if derrubada {
            drop(estado);
            drop(permit);
            sessao.encerrar(self.limites.prazo_derrubada).await;
            return Err(ErroSsh::de(
                Recusa::conflito("servidor.conexao_derrubada"),
                &servidor_id,
            ));
        }
        // A rota inteira respondeu: destino e saltos voltam a `online`.
        let mut recuperados = Vec::new();
        for id in &servidores {
            let saude = estado.saude.entry(id.clone()).or_default();
            if saude.falhas != 0 {
                recuperados.push(id.clone());
            }
            saude.falhas = 0;
            saude.ultima_falha = None;
        }
        estado.conexoes.push(Conexao {
            id,
            chave,
            servidores: rota.servidores(),
            sessao: Arc::clone(&sessao),
            canais: Arc::clone(&canais),
            canais_total: self.limites.canais_por_conexao,
            ultimo_uso: Arc::clone(&ultimo_uso),
            encerrar,
            _vaga_global: vaga,
        });
        drop(estado);
        for id in recuperados {
            let _ = self.eventos.send(EventoPool::Estado {
                servidor_id: id,
                estado: EstadoServidor::Online,
                falhas_consecutivas: 0,
            });
        }
        Ok(Emprestimo {
            sessao,
            encerrar: rx,
            conexao_id: id,
            ultimo_uso,
            canais,
            _canal: permit,
        })
    }

    async fn registrar_falha(&self, erro: &ErroSsh, rota: &Rota) {
        let alvo = erro
            .servidor_id
            .clone()
            .unwrap_or_else(|| rota.destino.servidor_id.clone());
        if let Some(div) = &erro.divergencia {
            {
                let mut estado = self.estado.lock().await;
                let s = estado.saude.entry(div.servidor_id.clone()).or_default();
                s.bloqueio = Some(Recusa::conflito("servidor.chave_alterada"));
            }
            let _ = self.eventos.send(EventoPool::ChaveAlterada {
                servidor_id: div.servidor_id.clone(),
                anterior_algoritmo: div.anterior.algoritmo.clone(),
                anterior_sha256: div.anterior.sha256.clone(),
                nova: div.observada.clone(),
            });
            // Derruba o servidor da chave alterada e tudo o que passa por ele (`C13-13.2`).
            self.derrubar(&div.servidor_id).await;
            return;
        }
        // Destino inválido para a política (SSRF, 501, estado) não conta como falha de rede.
        if matches!(erro.status(), 400 | 403 | 409 | 501) {
            return;
        }
        let (estado_novo, falhas) = {
            let mut estado = self.estado.lock().await;
            let s = estado.saude.entry(alvo.clone()).or_default();
            if erro.eh_parada_dura() {
                s.bloqueio = Some(erro.recusa.clone());
            }
            s.falhas = s.falhas.saturating_add(1);
            s.ultima_falha = Some(Instant::now());
            (estado_por_falhas(s.falhas), s.falhas)
        };
        let _ = self.eventos.send(EventoPool::Estado {
            servidor_id: alvo,
            estado: estado_novo,
            falhas_consecutivas: falhas,
        });
    }

    /// Derrubada transitiva de um servidor (`C13-10.1`): fecha toda conexão em que ele é
    /// destino ou salto e acorda quem tem empréstimo; termina em `<= 2 s`.
    pub async fn derrubar(&self, servidor_id: &str) -> usize {
        self.derrubar_varios(&[servidor_id.to_owned()]).await
    }

    /// Derruba todos os servidores da lista (dependentes por `bastion_id`, por `no_ponte_id` ou
    /// por `chave_cofre_id` rotacionada, resolvidos pelo chamador no banco).
    pub async fn derrubar_varios(&self, servidores: &[String]) -> usize {
        let removidas: Vec<Conexao> = {
            let mut estado = self.estado.lock().await;
            for s in servidores {
                *estado.geracoes.entry(s.clone()).or_insert(0) += 1;
            }
            let (fora, ficam): (Vec<Conexao>, Vec<Conexao>) = std::mem::take(&mut estado.conexoes)
                .into_iter()
                .partition(|c| c.servidores.iter().any(|s| servidores.contains(s)));
            estado.conexoes = ficam;
            fora
        };
        let total = removidas.len();
        let mut por_servidor: HashMap<String, usize> = HashMap::new();
        for c in &removidas {
            let _ = c.encerrar.send(true);
            *por_servidor.entry(c.chave.servidor_id.clone()).or_insert(0) += 1;
        }
        let prazo = self.limites.prazo_derrubada;
        let fechar = futures_fechar(removidas, prazo);
        let _ = tokio::time::timeout(prazo, fechar).await;
        for s in servidores {
            let conexoes = por_servidor.get(s).copied().unwrap_or(0);
            let _ = self.eventos.send(EventoPool::Derrubado {
                servidor_id: s.clone(),
                conexoes,
            });
        }
        total
    }

    /// Fecha tudo (desligamento do `servico`).
    pub async fn encerrar_tudo(&self) {
        let todas: Vec<Conexao> = {
            let mut estado = self.estado.lock().await;
            std::mem::take(&mut estado.conexoes)
        };
        for c in &todas {
            let _ = c.encerrar.send(true);
        }
        let prazo = self.limites.prazo_derrubada;
        let _ = tokio::time::timeout(prazo, futures_fechar(todas, prazo)).await;
    }
}

enum Passo {
    Pronto(Emprestimo),
    Conectar(ReservaConexao, Vec<u64>),
    Esperar,
}

fn estado_por_falhas(falhas: u32) -> EstadoServidor {
    match falhas {
        0 => EstadoServidor::Online,
        1..=4 => EstadoServidor::Degradado,
        _ => EstadoServidor::Offline,
    }
}

async fn futures_fechar(conexoes: Vec<Conexao>, prazo: Duration) {
    let mut tarefas = tokio::task::JoinSet::new();
    for c in conexoes {
        tarefas.spawn(async move {
            c.sessao.encerrar(prazo).await;
        });
    }
    while tarefas.join_next().await.is_some() {}
}

async fn varrer_ociosas(
    estado: Arc<Mutex<Estado>>,
    ociosidade: Duration,
    periodo: Duration,
    prazo: Duration,
) {
    let mut tick = tokio::time::interval(periodo.max(Duration::from_millis(50)));
    loop {
        tick.tick().await;
        let fechar: Vec<Conexao> = {
            let mut guarda = estado.lock().await;
            let (fora, ficam): (Vec<Conexao>, Vec<Conexao>) = std::mem::take(&mut guarda.conexoes)
                .into_iter()
                .partition(|c| {
                    let livre = c.canais.available_permits() == c.canais_total;
                    let parada = c
                        .ultimo_uso
                        .lock()
                        .map(|t| t.elapsed() >= ociosidade)
                        .unwrap_or(true);
                    c.sessao.fechada() || (livre && parada)
                });
            guarda.conexoes = ficam;
            fora
        };
        if fechar.is_empty() {
            continue;
        }
        for c in &fechar {
            let _ = c.encerrar.send(true);
        }
        futures_fechar(fechar, prazo).await;
    }
}
