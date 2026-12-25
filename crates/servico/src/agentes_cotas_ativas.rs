//! Medição ativa periódica de cotas de contas pelo próprio servidor (Fatia 1).
//!
//! Diferente do ping de 6 h (`agentes_ping.rs`), aqui o servidor mede o uso real de todas as
//! contas ativas (inclusive paradas) em intervalo de ~10–15 min com sorteio, chamando
//! `perfil.conferir` com `ler_uso: true` no nó dono do perfil.
//!
//! As leituras devolvidas entram em `agentes_cotas_estado` pelo mesmo caminho do evento `limite`
//! ([`crate::agentes_limites::processar_evento_limite`]).
//!
//! Regras:
//! - perfil em uso não se toca (conversa com turno andando, conferência em voo ou sessão viva no nó);
//! - taxa máxima `1/30 s` por perfil aplicada no nó;
//! - falha de leitura não muda estado de cota e registra a versão do CLI/adaptador em auditoria.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::agentes_contas::{
    GuardaConferenciaEmVoo, auditar_agentes, encaminhar_no, estado_provedor_no_no,
};
use crate::comandos::Resultado;
use crate::{Srv, util};

const PRIMEIRA_RODADA_S: u64 = 90;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigCotasAtivas {
    pub ligado: bool,
    pub intervalo_s: u64,
    pub jitter_s: u64,
    pub paralelo: usize,
    pub prazo_s: u64,
    pub provedores: Vec<String>,
}

impl Default for ConfigCotasAtivas {
    fn default() -> Self {
        Self {
            ligado: true,
            intervalo_s: 750,
            jitter_s: 300,
            paralelo: 2,
            prazo_s: 55,
            provedores: vec!["claude".to_owned(), "antigravity".to_owned()],
        }
    }
}

impl ConfigCotasAtivas {
    pub fn do_ambiente() -> Self {
        Self::de_variaveis(|k| std::env::var(k).ok())
    }

    pub fn de_variaveis(ler: impl Fn(&str) -> Option<String>) -> Self {
        let padrao = Self::default();
        let num = |k: &str| ler(k).and_then(|v| v.trim().parse::<u64>().ok());
        let ligado = ler("ORQ_COTAS_ATIVAS").is_none_or(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "nao" | "não" | "desligado" | "false" | "off"
            )
        });
        let intervalo_s = num("ORQ_COTAS_ATIVAS_INTERVALO_S")
            .unwrap_or(padrao.intervalo_s)
            .max(300);
        let jitter_s = num("ORQ_COTAS_ATIVAS_JITTER_S")
            .unwrap_or(padrao.jitter_s)
            .min(intervalo_s);
        let paralelo = num("ORQ_COTAS_ATIVAS_PARALELO")
            .map(|n| n.clamp(1, 8) as usize)
            .unwrap_or(padrao.paralelo);
        let prazo_s = num("ORQ_COTAS_ATIVAS_PRAZO_S")
            .unwrap_or(padrao.prazo_s)
            .clamp(15, 120);
        let provedores: Vec<String> = ler("ORQ_COTAS_ATIVAS_PROVEDORES")
            .map(|v| {
                v.split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| crate::agentes_catalogo::provedor_valido(p))
                    .collect()
            })
            .unwrap_or(padrao.provedores);
        Self {
            ligado,
            intervalo_s,
            jitter_s,
            paralelo,
            prazo_s,
            provedores,
        }
    }

    pub fn proxima_espera(&self, sorteio: u64) -> Duration {
        let faixa = self.jitter_s.saturating_add(1);
        let base = self.intervalo_s.saturating_sub(self.jitter_s / 2);
        Duration::from_secs(base.saturating_add(sorteio % faixa))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesfechoMedicao {
    Ok,
    EmUso,
    Fora,
    SemSuporte,
    Falha(String),
}

impl DesfechoMedicao {
    fn rotulo(&self) -> &str {
        match self {
            Self::Ok => "ok",
            Self::EmUso => "em_uso",
            Self::Fora => "fora",
            Self::SemSuporte => "sem_suporte",
            Self::Falha(_) => "falha",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlvoMedicao {
    pub conta_id: String,
    pub no_id: String,
    pub perfil: String,
    pub provedor: String,
}

#[derive(Debug, Default, Clone)]
pub struct RelatorioMedicao {
    pub perfis: Vec<(AlvoMedicao, DesfechoMedicao)>,
}

impl RelatorioMedicao {
    pub fn resumo(&self) -> String {
        let conta = |r: &str| self.perfis.iter().filter(|(_, d)| d.rotulo() == r).count();
        format!(
            "cotas ativas: {} perfis, {} ok, {} em uso, {} fora, {} sem suporte, {} falha",
            self.perfis.len(),
            conta("ok"),
            conta("em_uso"),
            conta("fora"),
            conta("sem_suporte"),
            conta("falha"),
        )
    }
}

pub async fn perfis_para_medir(srv: &Srv, cfg: &ConfigCotasAtivas) -> Vec<AlvoMedicao> {
    let mut alvos = Vec::new();
    for provedor in &cfg.provedores {
        let linhas: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT f.conta_id, f.no_id, f.perfil_nome \
               FROM agentes_contas_perfis f \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
              WHERE c.provedor = ?1 \
                AND c.ciclo = 'vigente' \
                AND c.estado_conta = 'ativa' \
                AND f.estado_local = 'pronto' \
              ORDER BY f.no_id, f.conta_id",
        )
        .bind(provedor)
        .fetch_all(srv.banco.pool_nucleo())
        .await
        .unwrap_or_default();
        alvos.extend(
            linhas
                .into_iter()
                .filter(|(_, _, p)| util::id_valido(p))
                .map(|(conta_id, no_id, perfil)| AlvoMedicao {
                    conta_id,
                    no_id,
                    perfil,
                    provedor: provedor.clone(),
                }),
        );
    }
    alvos
}

async fn em_uso_no_servidor(srv: &Srv, alvo: &AlvoMedicao) -> bool {
    let em_voo = crate::travar(&srv.agentes.conferencias_em_voo)
        .contains_key(&(alvo.no_id.clone(), alvo.perfil.clone()));
    if em_voo {
        return true;
    }
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_conversas ac \
           JOIN servico_sessoes ss ON ss.sessao_id = ac.sessao_id \
          WHERE ac.conta_id = ?1 AND ac.no_id = ?2 \
            AND ss.no_id = ?2 AND ss.estado IN ('rodando', 'esperando_permissao') \
          LIMIT 1",
    )
    .bind(&alvo.conta_id)
    .bind(&alvo.no_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .ok()
    .flatten()
    .is_some()
}

pub async fn medir_perfil(srv: &Arc<Srv>, alvo: &AlvoMedicao, prazo_s: u64) -> DesfechoMedicao {
    if !srv.conectado(&alvo.no_id) {
        return DesfechoMedicao::Fora;
    }
    if matches!(
        estado_provedor_no_no(srv.banco.pool_nucleo(), &alvo.no_id, &alvo.provedor).await,
        Ok((true, _, _))
    ) {
        return DesfechoMedicao::Fora;
    }
    if em_uso_no_servidor(srv, alvo).await {
        return DesfechoMedicao::EmUso;
    }

    let (desfecho, versao_opt) = {
        let trava = srv.agentes.trava_perfil(&alvo.no_id, &alvo.perfil);
        let _guarda_perfil = trava.lock().await;
        let _guarda_conf =
            GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &alvo.no_id, &alvo.perfil);
        let prazo = Duration::from_secs(prazo_s);
        let medido_em_fallback = util::agora_unix();
        let r = encaminhar_no(
            srv,
            &alvo.no_id,
            "perfil.conferir",
            json!({ "perfil": alvo.perfil, "ler_uso": true }),
            prazo,
        )
        .await;
        match r {
            Ok(Resultado::Resposta(v)) if v["ok"] == true => {
                let res = &v["resultado"];
                let versao = res["versao"].as_str().map(str::to_owned);
                if res["em_uso"].as_bool() == Some(true) {
                    (DesfechoMedicao::EmUso, versao)
                } else if let Some(leituras) = res["leituras"].as_array()
                    && !leituras.is_empty()
                {
                    for l in leituras {
                        let medido_em = l
                            .get("medido_em")
                            .filter(|x| !x.is_null())
                            .cloned()
                            .unwrap_or_else(|| json!(medido_em_fallback));
                        let mut dados = json!({
                            "perfil": alvo.perfil,
                            "tipo": "uso",
                            "grupo_cota": l["grupo_cota"],
                            "janela": l["janela"],
                            "uso_pct": l["uso_pct"],
                            "medido_em": medido_em,
                            "fonte": "leitura_uso",
                        });
                        if let Some(ve) = l.get("volta_em").filter(|x| !x.is_null()) {
                            dados["volta_em"] = ve.clone();
                        }
                        let ev = json!({ "dados": dados });
                        crate::agentes_limites::processar_evento_limite(srv, &alvo.no_id, &ev)
                            .await;
                    }
                    (DesfechoMedicao::Ok, versao)
                } else {
                    let motivo = res["motivo"].as_str().unwrap_or("uso_sem_resposta");
                    if matches!(motivo, "uso_sem_suporte" | "uso_sem_executavel") {
                        (DesfechoMedicao::SemSuporte, versao)
                    } else {
                        (DesfechoMedicao::Falha(motivo.to_owned()), versao)
                    }
                }
            }
            Ok(Resultado::Resposta(v)) => {
                let cod = v["erro"]["codigo"]
                    .as_str()
                    .unwrap_or("no.erro")
                    .chars()
                    .take(64)
                    .collect();
                (DesfechoMedicao::Falha(cod), None)
            }
            Ok(Resultado::EmAndamento { .. }) => (DesfechoMedicao::Falha("prazo".to_owned()), None),
            Err(e) => (
                DesfechoMedicao::Falha(e.codigo.chars().take(64).collect()),
                None,
            ),
        }
    };

    if let DesfechoMedicao::Falha(ref motivo) = desfecho {
        let det = match versao_opt.as_deref() {
            Some(ver) if !ver.is_empty() => format!("uso_ativo motivo={motivo} versao={ver}"),
            _ => format!("uso_ativo motivo={motivo}"),
        };
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "medicao_uso",
            &alvo.provedor,
            &alvo.conta_id,
            &alvo.no_id,
            &alvo.perfil,
            "falhou",
            motivo,
            &det,
        )
        .await;
    }

    desfecho
}

pub async fn rodada(srv: &Arc<Srv>, cfg: &ConfigCotasAtivas) -> RelatorioMedicao {
    let alvos = perfis_para_medir(srv, cfg).await;
    let mut rel = RelatorioMedicao::default();
    if !alvos.is_empty() {
        let sem = Arc::new(Semaphore::new(cfg.paralelo.max(1)));
        let mut set = JoinSet::new();
        for alvo in alvos {
            let s = srv.clone();
            let sem = sem.clone();
            let prazo = cfg.prazo_s;
            set.spawn(async move {
                let Ok(_p) = sem.acquire_owned().await else {
                    return (alvo, DesfechoMedicao::Fora);
                };
                let d = medir_perfil(&s, &alvo, prazo).await;
                (alvo, d)
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(par) = res {
                rel.perfis.push(par);
            }
        }
    }
    crate::agentes_limites::verificar_avisos_sobra_24h(srv).await;
    crate::agentes_redefinicao::verificar_avisos_redefinicao_expirando(srv).await;
    rel
}

fn sorteio() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_ok() {
        return u64::from_le_bytes(b);
    }
    util::agora_unix() as u64
}

pub fn iniciar(
    srv: Arc<Srv>,
    cfg: ConfigCotasAtivas,
    mut parar: watch::Receiver<bool>,
) -> Option<JoinHandle<()>> {
    if !cfg.ligado || cfg.provedores.is_empty() {
        util::registrar("cotas ativas: desligado");
        return None;
    }
    Some(tokio::spawn(async move {
        let mut espera = Duration::from_secs(PRIMEIRA_RODADA_S + sorteio() % 60);
        loop {
            tokio::select! {
                _ = tokio::time::sleep(espera) => {}
                _ = parar.changed() => break,
            }
            if *parar.borrow() || srv.desligando.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let rel = rodada(&srv, &cfg).await;
            util::registrar(&rel.resumo());
            espera = cfg.proxima_espera(sorteio());
        }
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn proxima_espera_entre_10_e_15_min() {
        let c = ConfigCotasAtivas::default();
        let min = Duration::from_secs(600);
        let max = Duration::from_secs(900);
        for s in [0u64, 1, 150, 300, 301, u64::MAX] {
            let e = c.proxima_espera(s);
            assert!(
                e >= min && e <= max,
                "espera {e:?} fora de [{min:?}, {max:?}]"
            );
        }
    }
}
