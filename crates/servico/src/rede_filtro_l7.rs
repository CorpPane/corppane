//! Filtro de camada 7 da entrada HTTP (`C11-23`) e escudo L7 automático (`C11-24`).
//!
//! - **Bloqueio:** as linhas ativas de `rede_bloqueios` com camada `l7` ou `ambas` viram um
//!   [`IndiceBloqueiosL7`] em memória. O filtro (`seguranca.rs`) consulta o índice com
//!   `ip_do_cliente()` antes de qualquer outra etapa, nos hosts do portal, dos apps e dos
//!   publicados; origem bloqueada recebe `403 rede.origem_bloqueada`, sem dizer até quando.
//! - **Recarga em `<= 2 s`:** um laço por instância confere a cada segundo uma impressão barata
//!   das tabelas (contagens e maiores instantes de `rede_bloqueios` e `rede_protegidos`, mais a
//!   configuração do escudo) e o próximo vencimento; se algo mudou, reconstrói. As rotas de rede
//!   chamam [`FiltroL7::acordar`] depois de gravar, e a recarga vem na hora.
//! - **Escudo:** com `escudo_l7` em `observar` ou `ligado`, cada resposta alimenta o
//!   [`EscudoL7`] do domínio (pedido de pessoa autenticada não conta; proteções fixas e as
//!   dinâmicas, IPs de administradores nas últimas 24 h, nunca são contadas). Em `ligado`, a
//!   origem que passa do teto entra no índice na hora e vira linha `auto_l7` no banco; em
//!   `observar`, só registro.
//!
//! Faixas reservadas (laço, privadas, link-local) nunca são bloqueadas (`C11-21.4`): o banco
//! recusa, e o escudo ignora. Pedido por soquete local não passa por aqui (`C11-23.3`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use nucleo_regras::c11::bloqueios_e_escudos::{
    CamadaBloqueio, ConfigEscudoL7, DecisaoEscudoL7, ESCUDO_L7_MAX_ORIGENS_PADRAO,
    EntradaNovoBloqueio, EscudoL7, EventoHttpL7, IndiceBloqueiosL7, ModoEscudo, OrigemBloqueio,
    OrigemDinamicaProtegida,
};
use nucleo_regras::c11::repositorio::EntradaPersistirBloqueio;
use nucleo_regras::c11::{CidrCanonico, ERRO_ORIGEM_BLOQUEADA};
use sqlx::SqlitePool;
use tokio::sync::Notify;

use crate::api::ErroApi;
use crate::nucleo::NucleoDominio;
use crate::{Srv, util};

/// Intervalo entre duas conferências da impressão (a recarga vale em `<= 2 s`).
pub const INTERVALO_CONFERENCIA: Duration = Duration::from_secs(1);
/// Releitura das proteções dinâmicas (IPs de administradores), mesmo sem mudança na impressão.
pub const RELER_DINAMICAS_S: i64 = 60;
/// Teto de linhas lidas por tabela numa reconstrução.
const TETO_LINHAS: i64 = 65_536;

/// O que muda quando alguém grava: se a impressão mudou, reconstrói.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Impressao {
    bloqueios_total: i64,
    bloqueios_ativos: i64,
    bloqueios_max_criado: i64,
    bloqueios_max_removido: i64,
    protegidos_total: i64,
    protegidos_max_criado: i64,
    escudo: String,
}

/// Retrato imutável usado no caminho quente (trocado inteiro numa recarga).
#[derive(Debug, Clone, Default)]
pub struct Retrato {
    bloqueios: IndiceBloqueiosL7,
    protegidos: IndiceBloqueiosL7,
    /// Menor `expira_em` futuro entre os bloqueios carregados (reconstrói quando passar).
    proxima_expiracao: Option<i64>,
    total_bloqueios: usize,
}

impl Retrato {
    /// Monta o retrato. Entradas `l4` e vencidas ficam de fora (`IndiceBloqueiosL7::reconstruir`).
    pub fn montar(
        bloqueios: &[(CidrCanonico, CamadaBloqueio, Option<i64>)],
        protegidos: &[CidrCanonico],
        dinamicos: &[IpAddr],
        agora_s: i64,
    ) -> Self {
        let indice = IndiceBloqueiosL7::reconstruir(
            bloqueios.iter().map(|(c, camada, exp)| (c, *camada, *exp)),
            agora_s,
        );
        let total = bloqueios
            .iter()
            .filter(|(_, c, e)| c.inclui_l7() && e.is_none_or(|e| e > agora_s))
            .count();
        let proxima_expiracao = bloqueios
            .iter()
            .filter(|(_, c, _)| c.inclui_l7())
            .filter_map(|(_, _, e)| *e)
            .filter(|e| *e > agora_s)
            .min();
        let mut p = IndiceBloqueiosL7::novo();
        for c in protegidos {
            p.inserir(c);
        }
        for ip in dinamicos {
            p.inserir(&CidrCanonico::de_ip(*ip));
        }
        Self {
            bloqueios: indice,
            protegidos: p,
            proxima_expiracao,
            total_bloqueios: total,
        }
    }

    pub fn bloqueado(&self, ip: IpAddr) -> bool {
        self.bloqueios.contem_ip(ip)
    }

    pub fn protegido(&self, ip: IpAddr) -> bool {
        self.protegidos.contem_ip(ip)
    }

    pub fn total_bloqueios(&self) -> usize {
        self.total_bloqueios
    }
}

/// Estado do filtro de uma instância do `servico` (um por [`Srv`]).
#[derive(Debug)]
pub struct FiltroL7 {
    retrato: RwLock<Arc<Retrato>>,
    escudo: Mutex<Option<EscudoL7>>,
    impressao: Mutex<Option<Impressao>>,
    dinamicas_lidas_em: AtomicU64,
    acordar: Notify,
    laco_iniciado: AtomicBool,
    recargas: AtomicU64,
}

impl Default for FiltroL7 {
    fn default() -> Self {
        Self {
            retrato: RwLock::new(Arc::new(Retrato::default())),
            escudo: Mutex::new(None),
            impressao: Mutex::new(None),
            dinamicas_lidas_em: AtomicU64::new(0),
            acordar: Notify::new(),
            laco_iniciado: AtomicBool::new(false),
            recargas: AtomicU64::new(0),
        }
    }
}

fn travar<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn origem_bloqueada() -> ErroApi {
    ErroApi::novo(403, ERRO_ORIGEM_BLOQUEADA, "Origem bloqueada.", false)
}

impl FiltroL7 {
    fn retrato(&self) -> Arc<Retrato> {
        match self.retrato.read() {
            Ok(g) => Arc::clone(&g),
            Err(e) => Arc::clone(&e.into_inner()),
        }
    }

    fn trocar(&self, novo: Retrato) {
        let novo = Arc::new(novo);
        match self.retrato.write() {
            Ok(mut g) => *g = novo,
            Err(e) => *e.into_inner() = novo,
        }
        self.recargas.fetch_add(1, Ordering::Relaxed);
    }

    /// Quantas reconstruções já houve (observabilidade e testes).
    pub fn recargas(&self) -> u64 {
        self.recargas.load(Ordering::Relaxed)
    }

    /// Bloqueios de camada 7 vigentes no índice.
    pub fn total_bloqueios(&self) -> usize {
        self.retrato().total_bloqueios()
    }

    /// `C11-23`: `Err(403 rede.origem_bloqueada)` se a origem está no índice.
    pub fn decidir(&self, ip: IpAddr) -> Result<(), ErroApi> {
        if self.retrato().bloqueado(ip) {
            return Err(origem_bloqueada());
        }
        Ok(())
    }

    /// Pede recarga já (as rotas de rede chamam depois de gravar).
    pub fn acordar(&self) {
        self.acordar.notify_one();
    }

    /// Lê a impressão e, se mudou (ou venceu um bloqueio, ou é hora de reler os IPs de
    /// administradores), reconstrói. Devolve se reconstruiu.
    pub async fn recarregar(&self, pool: &SqlitePool, agora_s: i64) -> Result<bool, sqlx::Error> {
        let imp = ler_impressao(pool).await?;
        let mudou = travar(&self.impressao).as_ref() != Some(&imp);
        let venceu = self
            .retrato()
            .proxima_expiracao
            .is_some_and(|e| e <= agora_s);
        let lidas = i64::try_from(self.dinamicas_lidas_em.load(Ordering::Relaxed)).unwrap_or(0);
        let reler = agora_s.saturating_sub(lidas) >= RELER_DINAMICAS_S;
        if !mudou && !venceu && !reler {
            return Ok(false);
        }
        let bloqueios = ler_bloqueios(pool, agora_s).await?;
        let protegidos = ler_protegidos(pool).await?;
        let dinamicos: Vec<IpAddr> = crate::c11_rede::origens_de_administradores(pool, agora_s)
            .await?
            .into_iter()
            .map(|(ip, _)| ip)
            .collect();
        self.trocar(Retrato::montar(
            &bloqueios,
            &protegidos,
            &dinamicos,
            agora_s,
        ));
        self.dinamicas_lidas_em
            .store(u64::try_from(agora_s).unwrap_or(0), Ordering::Relaxed);
        self.ajustar_escudo(&imp.escudo);
        *travar(&self.impressao) = Some(imp);
        Ok(true)
    }

    /// Recria o motor do escudo só quando a configuração muda (a contagem se perde nessa hora).
    fn ajustar_escudo(&self, texto: &str) {
        let cfg = config_escudo(texto);
        let mut g = travar(&self.escudo);
        let igual = match (&*g, &cfg) {
            (Some(e), Some(c)) => e.config() == *c,
            (None, None) => true,
            _ => false,
        };
        if igual {
            return;
        }
        *g = cfg.and_then(|c| EscudoL7::novo(c).ok());
    }

    /// Começa o laço de recarga desta instância (uma vez só). O laço segura só um `Weak` entre
    /// as voltas e termina quando o `Srv` é solto ou o banco fecha.
    pub fn iniciar(self: &Arc<Self>, pool: SqlitePool) {
        // Fora de um runtime (montagem em teste síncrono) não há laço: fica para a próxima.
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.laco_iniciado.swap(true, Ordering::SeqCst) {
            return;
        }
        let fraco: Weak<Self> = Arc::downgrade(self);
        rt.spawn(async move {
            let mut falhando = false;
            let mut primeira = true;
            while let Some(f) = fraco.upgrade() {
                if !primeira {
                    tokio::select! {
                        () = tokio::time::sleep(INTERVALO_CONFERENCIA) => {}
                        () = f.acordar.notified() => {}
                    }
                }
                primeira = false;
                if pool.is_closed() {
                    break;
                }
                match f.recarregar(&pool, util::agora_unix()).await {
                    Ok(_) => {
                        if falhando {
                            util::registrar("filtro L7: recarga voltou a funcionar");
                            falhando = false;
                        }
                    }
                    Err(e) => {
                        if !falhando {
                            util::registrar(&format!(
                                "filtro L7: recarga falhou ({e}); mantém o último índice"
                            ));
                            falhando = true;
                        }
                    }
                }
            }
        });
    }

    /// `C11-24`: conta a resposta no escudo. Em `ligado`, a origem que passou do teto entra no
    /// índice na hora e vira linha `auto_l7` (gravada fora do caminho do pedido).
    pub fn registrar_resposta(
        &self,
        srv: &Arc<Srv>,
        ip: IpAddr,
        autenticado: bool,
        status: u16,
        agora_s: i64,
    ) {
        let retrato = self.retrato();
        let decisao = {
            let mut g = travar(&self.escudo);
            let Some(escudo) = g.as_mut() else { return };
            escudo.registrar_evento(EventoHttpL7 {
                ip_cliente: Some(ip),
                autenticado,
                credencial_valida: autenticado,
                status_http: status,
                protegido_fixo_ou_dinamico: retrato.protegido(ip),
                agora_s,
            })
        };
        match decisao {
            DecisaoEscudoL7::Observado {
                cidr,
                duracao_s,
                total_minuto,
                total_hora,
                ..
            } => {
                let detalhe = format!(
                    "bloquearia por {duracao_s} s ({total_minuto}/min, {total_hora}/h)"
                );
                util::registrar(&format!("escudo L7 (observar): {cidr} {detalhe}"));
                if let Some(nucleo) = srv.nucleo.get() {
                    let nucleo = Arc::clone(nucleo);
                    tokio::spawn(async move {
                        let _ = nucleo
                            .c11
                            .registrar_evento_escudo_observado(
                                CamadaBloqueio::L7,
                                &cidr,
                                &detalhe,
                                agora_s,
                            )
                            .await;
                    });
                }
            }
            DecisaoEscudoL7::Bloquear {
                cidr,
                expira_em,
                total_minuto,
                total_hora,
                ..
            } => {
                // Vale já: o índice novo leva a origem, sem esperar o banco.
                let mut novo = (*retrato).clone();
                novo.bloqueios.inserir(&cidr);
                novo.total_bloqueios = novo.total_bloqueios.saturating_add(1);
                novo.proxima_expiracao = Some(
                    novo.proxima_expiracao
                        .map_or(expira_em, |e| e.min(expira_em)),
                );
                self.trocar(novo);
                if let Some(nucleo) = srv.nucleo.get() {
                    let nucleo = Arc::clone(nucleo);
                    let motivo =
                        format!("escudo L7: {total_minuto} pedidos/min, {total_hora} pedidos/h");
                    tokio::spawn(async move {
                        gravar_auto_l7(&nucleo, &cidr, expira_em, motivo, agora_s).await;
                    });
                }
            }
            DecisaoEscudoL7::Ignorado | DecisaoEscudoL7::Contabilizado { .. } => {}
        }
    }
}

/// `escudo_l7:por_min:por_hora` de `rede_config` → configuração do motor (`None` desligado).
fn config_escudo(texto: &str) -> Option<ConfigEscudoL7> {
    let mut p = texto.split(':');
    let modo = match p.next()? {
        "observar" => ModoEscudo::Observar,
        "ligado" => ModoEscudo::Ligado,
        _ => return None,
    };
    let por_min = p.next()?.parse().ok()?;
    let por_hora = p.next()?.parse().ok()?;
    Some(ConfigEscudoL7 {
        modo,
        por_min,
        por_hora,
        max_origens_em_memoria: ESCUDO_L7_MAX_ORIGENS_PADRAO,
    })
}

async fn gravar_auto_l7(
    nucleo: &NucleoDominio,
    cidr: &CidrCanonico,
    expira_em: i64,
    motivo: String,
    agora_s: i64,
) {
    let Ok(id) = util::novo_id("blq") else { return };
    let dinamicas: Vec<OrigemDinamicaProtegida> =
        crate::c11_rede::origens_de_administradores(nucleo.c11.pool_nucleo(), agora_s)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(ip, em)| OrigemDinamicaProtegida {
                ip,
                rotulo: "administrador_24h".to_owned(),
                ultimo_acesso_em: Some(em),
            })
            .collect();
    let entrada = EntradaNovoBloqueio {
        cidr: cidr.texto_canonico(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::AutoL7,
        motivo,
        expira_em: Some(expira_em),
        confirmar_derrubar: false,
        alteracao_id: None,
    };
    let r = nucleo
        .c11
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: &id,
            entrada: &entrada,
            ator: None,
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &dinamicas,
            ips_locais_maquina: &[],
            agora_s,
        })
        .await;
    if let Err(e) = r {
        // Protegido, reservado ou já bloqueado: o banco recusa e a próxima recarga corrige o
        // índice (a origem sai dele se a linha não existir).
        util::registrar(&format!(
            "escudo L7: bloqueio de {cidr} não gravado ({})",
            e.codigo
        ));
    }
}

async fn ler_impressao(pool: &SqlitePool) -> Result<Impressao, sqlx::Error> {
    let (bt, ba, bc, br, pt, pc, esc): (i64, i64, i64, i64, i64, i64, Option<String>) =
        sqlx::query_as(
            "SELECT \
               (SELECT count(*) FROM rede_bloqueios WHERE camada IN ('l7','ambas')), \
               (SELECT count(*) FROM rede_bloqueios WHERE camada IN ('l7','ambas') \
                   AND removido_em IS NULL), \
               (SELECT coalesce(max(criado_em), 0) FROM rede_bloqueios \
                   WHERE camada IN ('l7','ambas')), \
               (SELECT coalesce(max(removido_em), 0) FROM rede_bloqueios \
                   WHERE camada IN ('l7','ambas')), \
               (SELECT count(*) FROM rede_protegidos), \
               (SELECT coalesce(max(criado_em), 0) FROM rede_protegidos), \
               (SELECT escudo_l7 || ':' || escudo_l7_por_min || ':' || escudo_l7_por_hora \
                  FROM rede_config WHERE id = 1)",
        )
        .fetch_one(pool)
        .await?;
    Ok(Impressao {
        bloqueios_total: bt,
        bloqueios_ativos: ba,
        bloqueios_max_criado: bc,
        bloqueios_max_removido: br,
        protegidos_total: pt,
        protegidos_max_criado: pc,
        escudo: esc.unwrap_or_default(),
    })
}

async fn ler_bloqueios(
    pool: &SqlitePool,
    agora_s: i64,
) -> Result<Vec<(CidrCanonico, CamadaBloqueio, Option<i64>)>, sqlx::Error> {
    let linhas: Vec<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT cidr, camada, expira_em FROM rede_bloqueios \
          WHERE removido_em IS NULL AND camada IN ('l7','ambas') \
            AND (expira_em IS NULL OR expira_em > ?1) \
          ORDER BY criado_em DESC LIMIT ?2",
    )
    .bind(agora_s)
    .bind(TETO_LINHAS)
    .fetch_all(pool)
    .await?;
    Ok(linhas
        .into_iter()
        .filter_map(|(cidr, camada, exp)| {
            let camada = match camada.as_str() {
                "l7" => CamadaBloqueio::L7,
                "ambas" => CamadaBloqueio::Ambas,
                _ => return None,
            };
            CidrCanonico::parse(&cidr).ok().map(|c| (c, camada, exp))
        })
        .collect())
}

async fn ler_protegidos(pool: &SqlitePool) -> Result<Vec<CidrCanonico>, sqlx::Error> {
    let linhas: Vec<(String,)> = sqlx::query_as("SELECT cidr FROM rede_protegidos LIMIT ?1")
        .bind(TETO_LINHAS)
        .fetch_all(pool)
        .await?;
    Ok(linhas
        .into_iter()
        .filter_map(|(c,)| CidrCanonico::parse(&c).ok())
        .collect())
}

#[cfg(test)]
mod testes {
    use super::*;

    fn cidr(s: &str) -> CidrCanonico {
        CidrCanonico::parse(s).unwrap_or_else(|_| CidrCanonico::de_ip(IpAddr::from([0, 0, 0, 0])))
    }

    #[test]
    fn retrato_bloqueia_l7_e_ambas_e_ignora_l4_e_vencido() {
        let agora = 1_000;
        let r = Retrato::montar(
            &[
                (cidr("203.0.113.7/32"), CamadaBloqueio::L7, Some(2_000)),
                (cidr("203.0.113.8/32"), CamadaBloqueio::Ambas, None),
                (cidr("203.0.113.9/32"), CamadaBloqueio::L4, None),
                (cidr("203.0.113.10/32"), CamadaBloqueio::L7, Some(999)),
                (cidr("2001:db8:1::/48"), CamadaBloqueio::L7, Some(1_500)),
            ],
            &[],
            &[],
            agora,
        );
        assert!(r.bloqueado("203.0.113.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(r.bloqueado("203.0.113.8".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(!r.bloqueado("203.0.113.9".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(!r.bloqueado("203.0.113.10".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(
            r.bloqueado(
                "2001:db8:1::5"
                    .parse()
                    .unwrap_or(IpAddr::from([0, 0, 0, 0]))
            )
        );
        // IPv4 mapeado em IPv6 cai no mesmo bloqueio.
        assert!(
            r.bloqueado(
                "::ffff:203.0.113.7"
                    .parse()
                    .unwrap_or(IpAddr::from([0, 0, 0, 0]))
            )
        );
        assert_eq!(r.total_bloqueios(), 3);
        assert_eq!(r.proxima_expiracao, Some(1_500));
    }

    #[test]
    fn protegidos_fixos_e_dinamicos() {
        let r = Retrato::montar(
            &[],
            &[cidr("198.51.100.0/24")],
            &["192.0.2.77".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))],
            0,
        );
        assert!(r.protegido("198.51.100.9".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(r.protegido("192.0.2.77".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
        assert!(!r.protegido("192.0.2.78".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))));
    }

    #[test]
    fn configuracao_do_escudo() {
        assert_eq!(config_escudo("desligado:1200:20000"), None);
        assert_eq!(config_escudo(""), None);
        let c = config_escudo("ligado:60:600");
        assert_eq!(
            c.map(|c| (c.modo, c.por_min, c.por_hora)),
            Some((ModoEscudo::Ligado, 60, 600))
        );
        assert_eq!(
            config_escudo("observar:120:1200").map(|c| c.modo),
            Some(ModoEscudo::Observar)
        );
    }

    #[test]
    fn decidir_da_403_so_para_bloqueado() {
        let f = FiltroL7::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        assert!(f.decidir(ip).is_ok());
        f.trocar(Retrato::montar(
            &[(cidr("203.0.113.0/24"), CamadaBloqueio::L7, None)],
            &[],
            &[],
            0,
        ));
        let e = f.decidir(ip).err().map(|e| (e.status, e.codigo));
        assert_eq!(e, Some((403, ERRO_ORIGEM_BLOQUEADA.to_owned())));
        assert_eq!(f.recargas(), 1);
    }
}
