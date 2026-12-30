//! Ping periódico das contas de agente pelo próprio servidor (T3 da virada).
//!
//! Antes, o login das contas do Antigravity era mantido vivo por um script fora do núcleo, no
//! cron da máquina (a cada 6 h). Aqui o servidor faz o mesmo
//! sozinho: a cada `intervalo` (6 h, com sorteio de ± `jitter`/2) pede ao nó dono de cada perfil
//! um `perfil.conferir` com `ping: true`. O nó sobe o agente na config do perfil, faz
//! `initialize` + `session/new` (carrega o login e pergunta ao fornecedor código, cota e
//! modelos, sem pedido ao modelo), lê o log da partida e responde o desfecho.
//!
//! O desfecho entra no estado da conta pelo mesmo caminho do `conta.estado` do nó
//! ([`crate::agentes_contas::projetar_ping_conta`]): verificação pendente (o link novo fica no
//! cache volátil do nó, trocando o de antes; aqui só chega o host), sem licença, login vencido,
//! ou a conta respondeu (tira a marca). Os avisos ao sino e às conversas são os de sempre.
//!
//! Regras:
//! - perfil em uso não se toca: conversa da conta naquele nó com turno andando, conferência
//!   em voo ou, no nó, sessão com o processo de pé ou perfil em manutenção (o nó responde
//!   `em_uso`);
//! - no máximo `paralelo` pings ao mesmo tempo, em todos os nós;
//! - prazo estourado não muda nada (o nó ainda lê o log e emite o `conta.estado`, que chega
//!   pelo canal de eventos se a partida acabar depois);
//! - o link de verificação nunca passa por aqui: o pedido não pede `ler_url_verificacao` e a
//!   projeção descarta qualquer `url_verificacao` que viesse.
//!
//! Configuração por ambiente (o arquivo de configuração não muda):
//! - `ORQ_PING_CONTAS`: `0`, `nao` ou `desligado` desliga (padrão: ligado);
//! - `ORQ_PING_CONTAS_INTERVALO_S` (padrão 21600, mínimo 600);
//! - `ORQ_PING_CONTAS_JITTER_S` (padrão 1800, no máximo o intervalo);
//! - `ORQ_PING_CONTAS_PARALELO` (padrão 2, de 1 a 8);
//! - `ORQ_PING_CONTAS_PRAZO_S` (padrão 45, de 15 a 120);
//! - `ORQ_PING_CONTAS_PROVEDORES` (padrão `antigravity`, separados por vírgula).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::agentes_contas::{
    GuardaConferenciaEmVoo, ResultadoConferenciaBanco, aplicar_identidade_conferencia,
    auditar_agentes, encaminhar_no, estado_provedor_no_no, projetar_ping_conta,
};
use crate::comandos::Resultado;
use crate::{Srv, util};

/// Espera da primeira rodada depois da partida (mais o sorteio): o servidor recém-subido
/// espera os nós voltarem antes de pingar.
const PRIMEIRA_RODADA_S: u64 = 600;
/// Prazo do comando ao nó: o do ping mais um terço de folga (subida e volta da resposta).
fn prazo_do_comando(prazo_s: u64) -> Duration {
    Duration::from_secs(prazo_s.saturating_add(prazo_s / 3).saturating_add(1))
}

/// Configuração do ping periódico de contas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPing {
    pub ligado: bool,
    pub intervalo_s: u64,
    pub jitter_s: u64,
    pub paralelo: usize,
    pub prazo_s: u64,
    pub provedores: Vec<String>,
}

impl Default for ConfigPing {
    fn default() -> Self {
        Self {
            ligado: true,
            intervalo_s: 21_600,
            jitter_s: 1_800,
            paralelo: 2,
            prazo_s: 45,
            provedores: vec!["antigravity".to_owned()],
        }
    }
}

impl ConfigPing {
    /// Lê `ORQ_PING_CONTAS*` do ambiente do processo.
    pub fn do_ambiente() -> Self {
        Self::de_variaveis(|k| std::env::var(k).ok())
    }

    /// Monta a configuração a partir de um leitor de variáveis; valor ausente, inválido ou
    /// fora da faixa fica no padrão (ou no limite da faixa).
    pub fn de_variaveis(ler: impl Fn(&str) -> Option<String>) -> Self {
        let padrao = Self::default();
        let num = |k: &str| ler(k).and_then(|v| v.trim().parse::<u64>().ok());
        let ligado = ler("ORQ_PING_CONTAS").is_none_or(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "nao" | "não" | "desligado" | "false" | "off"
            )
        });
        let intervalo_s = num("ORQ_PING_CONTAS_INTERVALO_S")
            .unwrap_or(padrao.intervalo_s)
            .max(600);
        let jitter_s = num("ORQ_PING_CONTAS_JITTER_S")
            .unwrap_or(padrao.jitter_s)
            .min(intervalo_s);
        let paralelo = num("ORQ_PING_CONTAS_PARALELO")
            .map(|n| n.clamp(1, 8) as usize)
            .unwrap_or(padrao.paralelo);
        let prazo_s = num("ORQ_PING_CONTAS_PRAZO_S")
            .unwrap_or(padrao.prazo_s)
            .clamp(15, 120);
        let provedores: Vec<String> = ler("ORQ_PING_CONTAS_PROVEDORES")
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

    /// A espera até a próxima rodada: `intervalo` com sorteio uniforme em `[-jitter/2, +jitter/2]`.
    pub fn proxima_espera(&self, sorteio: u64) -> Duration {
        let faixa = self.jitter_s.saturating_add(1);
        let base = self.intervalo_s.saturating_sub(self.jitter_s / 2);
        Duration::from_secs(base.saturating_add(sorteio % faixa))
    }
}

/// O que um ping deu para um perfil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesfechoPing {
    /// A conta respondeu: marca de verificação ou de login tirada.
    Ok,
    /// O fornecedor barrou a conta até verificar; `com_host` diz se o nó achou o endereço
    /// (o link mesmo nunca chega aqui).
    Verificacao {
        com_host: bool,
    },
    SemLicenca,
    SemLogin,
    /// Perfil em uso (aqui ou no nó): não foi pingado.
    EmUso,
    /// O ping passou do prazo sem desfecho: nada mudou.
    Prazo,
    /// O nó respondeu sem desfecho (agente não respondeu, sem suporte a ping).
    SemResposta,
    /// Nó desconectado ou provedor desligado no nó.
    Fora,
    /// O nó recusou o pedido (código do erro).
    Erro(String),
}

impl DesfechoPing {
    fn rotulo(&self) -> &str {
        match self {
            Self::Ok => "ok",
            Self::Verificacao { .. } => "verificacao",
            Self::SemLicenca => "sem_licenca",
            Self::SemLogin => "sem_login",
            Self::EmUso => "em_uso",
            Self::Prazo => "prazo",
            Self::SemResposta => "sem_resposta",
            Self::Fora => "fora",
            Self::Erro(_) => "erro",
        }
    }
}

/// Um perfil a pingar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlvoPing {
    pub conta_id: String,
    pub no_id: String,
    pub perfil: String,
    pub provedor: String,
}

/// O resultado de uma rodada, por perfil.
#[derive(Debug, Default, Clone)]
pub struct RelatorioPing {
    pub perfis: Vec<(AlvoPing, DesfechoPing)>,
}

impl RelatorioPing {
    pub fn desfecho(&self, conta_id: &str) -> Option<&DesfechoPing> {
        self.perfis
            .iter()
            .find(|(a, _)| a.conta_id == conta_id)
            .map(|(_, d)| d)
    }

    /// Linha curta para o registro do servidor (contagens, sem conta nem link).
    pub fn resumo(&self) -> String {
        let conta = |r: &str| self.perfis.iter().filter(|(_, d)| d.rotulo() == r).count();
        format!(
            "ping de contas: {} perfis, {} ok, {} pedindo verificação, {} sem licença, {} sem login, {} em uso, {} no prazo, {} sem resposta, {} fora, {} com erro",
            self.perfis.len(),
            conta("ok"),
            conta("verificacao"),
            conta("sem_licenca"),
            conta("sem_login"),
            conta("em_uso"),
            conta("prazo"),
            conta("sem_resposta"),
            conta("fora"),
            conta("erro"),
        )
    }
}

/// Os perfis dos provedores configurados que podem ser pingados: fora os que estão sendo
/// removidos e os sob bloqueio crítico (identidade divergente, isolamento reprovado), que só
/// saem por reautenticação.
pub async fn perfis_para_ping(srv: &Srv, cfg: &ConfigPing) -> Vec<AlvoPing> {
    let mut alvos = Vec::new();
    for provedor in &cfg.provedores {
        let linhas: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT f.conta_id, f.no_id, f.perfil_nome \
               FROM agentes_contas_perfis f \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
              WHERE c.provedor = ?1 \
                AND f.estado_local != 'removendo' \
                AND NOT (f.estado_local = 'erro' \
                         AND f.motivo_local IN ('identidade_divergente', 'isolamento_reprovado')) \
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
                .map(|(conta_id, no_id, perfil)| AlvoPing {
                    conta_id,
                    no_id,
                    perfil,
                    provedor: provedor.clone(),
                }),
        );
    }
    alvos
}

/// Perfil em uso deste lado: conversa da conta naquele nó com turno andando, ou
/// `perfil.conferir` já em voo para ele. Conversa aberta e parada não conta: o processo dela
/// pode ter hibernado e o login vencer, que é o que o ping evita; se o processo estiver de pé,
/// quem recusa é o nó (`em_uso`).
async fn em_uso_no_servidor(srv: &Srv, alvo: &AlvoPing) -> bool {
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

/// O desfecho que a resposta do nó ao ping descreve.
pub fn desfecho_da_resposta(res: &Value) -> DesfechoPing {
    let b = |c: &str| res.get(c).and_then(Value::as_bool);
    if b("em_uso") == Some(true) {
        return DesfechoPing::EmUso;
    }
    if b("sem_licenca") == Some(true) {
        return DesfechoPing::SemLicenca;
    }
    match res["motivo"].as_str() {
        Some("ping_prazo") => return DesfechoPing::Prazo,
        Some("ping_sem_resposta" | "ping_sem_suporte") => return DesfechoPing::SemResposta,
        _ => {}
    }
    if b("verificacao_pendente") == Some(true) && b("autenticado") == Some(false) {
        return DesfechoPing::Verificacao {
            com_host: res["host_verificacao"]
                .as_str()
                .is_some_and(|h| !h.is_empty()),
        };
    }
    if b("falta_login") == Some(true) || b("autenticado") == Some(false) {
        return DesfechoPing::SemLogin;
    }
    if b("autenticado") == Some(true) {
        return DesfechoPing::Ok;
    }
    DesfechoPing::SemResposta
}

/// Pinga um perfil: pede o ping ao nó dono e grava o desfecho no estado da conta.
pub async fn pingar_perfil(srv: &Arc<Srv>, alvo: &AlvoPing, prazo_s: u64) -> DesfechoPing {
    if !srv.conectado(&alvo.no_id) {
        return DesfechoPing::Fora;
    }
    if matches!(
        estado_provedor_no_no(srv.banco.pool_nucleo(), &alvo.no_id, &alvo.provedor).await,
        Ok((true, _, _))
    ) {
        return DesfechoPing::Fora;
    }
    if em_uso_no_servidor(srv, alvo).await {
        return DesfechoPing::EmUso;
    }

    let desfecho = {
        let trava = srv.agentes.trava_perfil(&alvo.no_id, &alvo.perfil);
        let _guarda_perfil = trava.lock().await;
        let _guarda_conf =
            GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &alvo.no_id, &alvo.perfil);
        let prazo = prazo_do_comando(prazo_s);
        let inicio = std::time::Instant::now();
        let r = encaminhar_no(
            srv,
            &alvo.no_id,
            "perfil.conferir",
            json!({ "perfil": alvo.perfil, "ping": true, "prazo_s": prazo_s }),
            prazo,
        )
        .await;
        match r {
            Ok(Resultado::Resposta(v)) if v["ok"] == true => {
                let res = &v["resultado"];
                let d = desfecho_da_resposta(res);
                if matches!(
                    d,
                    DesfechoPing::Ok
                        | DesfechoPing::Verificacao { .. }
                        | DesfechoPing::SemLicenca
                        | DesfechoPing::SemLogin
                ) {
                    match aplicar_identidade_conferencia(
                        srv,
                        &alvo.conta_id,
                        &alvo.no_id,
                        &alvo.provedor,
                        res,
                    )
                    .await
                    {
                        Ok(ResultadoConferenciaBanco::Ok) => {
                            projetar_ping_conta(srv, &alvo.no_id, &alvo.perfil, res).await;
                            d
                        }
                        Ok(
                            ResultadoConferenciaBanco::IdentidadeDivergente
                            | ResultadoConferenciaBanco::IdentidadeDivergenteJaBloqueada,
                        ) => DesfechoPing::Erro("conta.identidade_divergente".into()),
                        Ok(
                            ResultadoConferenciaBanco::IsolamentoReprovado
                            | ResultadoConferenciaBanco::IsolamentoReprovadoJaBloqueado,
                        ) => DesfechoPing::Erro("conta.isolamento_reprovado".into()),
                        Err(e) => DesfechoPing::Erro(e.codigo.chars().take(64).collect()),
                    }
                } else {
                    d
                }
            }
            Ok(Resultado::Resposta(v)) => DesfechoPing::Erro(
                v["erro"]["codigo"]
                    .as_str()
                    .unwrap_or("no.erro")
                    .chars()
                    .take(64)
                    .collect(),
            ),
            Ok(Resultado::EmAndamento { .. }) => DesfechoPing::Prazo,
            // O nó não respondeu dentro do prazo (o encaminhamento não distingue de queda).
            Err(_) if inicio.elapsed() >= prazo => DesfechoPing::Prazo,
            Err(e) => DesfechoPing::Erro(e.codigo.chars().take(64).collect()),
        }
    };

    let (resultado, codigo) = match &desfecho {
        DesfechoPing::Erro(c) => ("falhou", c.as_str()),
        DesfechoPing::Prazo => ("falhou", "ping.prazo"),
        _ => ("ok", ""),
    };
    let detalhe = match &desfecho {
        DesfechoPing::Verificacao { com_host } => format!(
            "ping desfecho=verificacao {}",
            if *com_host { "com_host" } else { "sem_host" }
        ),
        d => format!("ping desfecho={}", d.rotulo()),
    };
    auditar_agentes(
        srv,
        "sistema",
        "sistema",
        "perfil_conferido",
        &alvo.conta_id,
        &alvo.provedor,
        &alvo.no_id,
        "",
        resultado,
        codigo,
        &detalhe,
    )
    .await;
    desfecho
}

/// Uma rodada: pinga todos os perfis elegíveis, no máximo `paralelo` ao mesmo tempo.
pub async fn rodada(srv: &Arc<Srv>, cfg: &ConfigPing) -> RelatorioPing {
    let alvos = perfis_para_ping(srv, cfg).await;
    let vagas = Arc::new(Semaphore::new(cfg.paralelo.max(1)));
    let mut tarefas = JoinSet::new();
    for alvo in alvos {
        let Ok(vaga) = vagas.clone().acquire_owned().await else {
            break;
        };
        let srv = srv.clone();
        let prazo_s = cfg.prazo_s;
        tarefas.spawn(async move {
            let _vaga = vaga;
            let d = pingar_perfil(&srv, &alvo, prazo_s).await;
            (alvo, d)
        });
    }
    let mut rel = RelatorioPing::default();
    while let Some(r) = tarefas.join_next().await {
        if let Ok(par) = r {
            rel.perfis.push(par);
        }
    }
    rel.perfis.sort_by(|(a, _), (b, _)| {
        a.no_id
            .cmp(&b.no_id)
            .then_with(|| a.conta_id.cmp(&b.conta_id))
    });
    rel
}

fn sorteio() -> u64 {
    util::aleatorio::<8>().map(u64::from_le_bytes).unwrap_or(0)
}

/// Liga o laço do ping periódico (nada, se desligado). Para com `parar`.
pub fn iniciar(
    srv: Arc<Srv>,
    cfg: ConfigPing,
    mut parar: watch::Receiver<bool>,
) -> Option<JoinHandle<()>> {
    if !cfg.ligado || cfg.provedores.is_empty() {
        util::registrar("ping de contas: desligado");
        return None;
    }
    Some(tokio::spawn(async move {
        let mut espera =
            Duration::from_secs(PRIMEIRA_RODADA_S + sorteio() % cfg.jitter_s.saturating_add(1));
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
    use std::collections::HashMap;

    fn cfg_de(pares: &[(&str, &str)]) -> ConfigPing {
        let m: HashMap<String, String> = pares
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        ConfigPing::de_variaveis(|k| m.get(k).cloned())
    }

    #[test]
    fn configuracao_por_ambiente_com_faixas_e_desligar() {
        assert_eq!(cfg_de(&[]), ConfigPing::default());
        assert!(!cfg_de(&[("ORQ_PING_CONTAS", "0")]).ligado);
        assert!(!cfg_de(&[("ORQ_PING_CONTAS", "desligado")]).ligado);
        assert!(cfg_de(&[("ORQ_PING_CONTAS", "1")]).ligado);
        let c = cfg_de(&[
            ("ORQ_PING_CONTAS_INTERVALO_S", "60"),
            ("ORQ_PING_CONTAS_JITTER_S", "99999"),
            ("ORQ_PING_CONTAS_PARALELO", "50"),
            ("ORQ_PING_CONTAS_PRAZO_S", "1"),
        ]);
        assert_eq!(c.intervalo_s, 600, "intervalo tem piso");
        assert_eq!(c.jitter_s, 600, "sorteio nunca passa do intervalo");
        assert_eq!(c.paralelo, 8);
        assert_eq!(c.prazo_s, 15);
        let c = cfg_de(&[("ORQ_PING_CONTAS_PROVEDORES", "antigravity, ../x ,claude")]);
        assert_eq!(c.provedores, vec!["antigravity", "claude"]);
    }

    #[test]
    fn proxima_espera_fica_dentro_do_sorteio() {
        let c = ConfigPing::default();
        let min = Duration::from_secs(21_600 - 900);
        let max = Duration::from_secs(21_600 + 900);
        for s in [0u64, 1, 900, 1_800, 1_801, u64::MAX] {
            let e = c.proxima_espera(s);
            assert!(
                e >= min && e <= max,
                "espera {e:?} fora de [{min:?}, {max:?}]"
            );
        }
        assert_eq!(c.proxima_espera(0), min);
        assert_eq!(c.proxima_espera(1_800), max);
    }

    #[test]
    fn desfecho_da_resposta_do_no() {
        use serde_json::json;
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": true, "verificacao_pendente": false})),
            DesfechoPing::Ok
        );
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": false, "falta_login": false,
                "verificacao_pendente": true, "host_verificacao": "accounts.google.com"})),
            DesfechoPing::Verificacao { com_host: true }
        );
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": null, "sem_licenca": true})),
            DesfechoPing::SemLicenca
        );
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": false, "falta_login": true})),
            DesfechoPing::SemLogin
        );
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": null, "em_uso": true})),
            DesfechoPing::EmUso
        );
        // Prazo no nó com a pendência antiga no cache: não é desfecho novo.
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": null, "verificacao_pendente": true,
                "motivo": "ping_prazo"})),
            DesfechoPing::Prazo
        );
        assert_eq!(
            desfecho_da_resposta(&json!({"autenticado": null})),
            DesfechoPing::SemResposta
        );
    }
}
