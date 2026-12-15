//! Leo: aviso de login de CLI pendente nos nós (GitHub primeiro).
//!
//! O motor confere o login das CLIs como o usuário que roda os agentes e põe o resultado no
//! bloco `logins_cli` do `no.estado` (inclusive no sinal de vida de 30 s; ver `src/login_cli.rs`
//! do motor). Aqui, de minuto em minuto, o servidor lê esse bloco no retrato guardado de cada nó
//! ativo e:
//!
//! - CLI `pendente`: põe no sino do dono do nó e dos administradores um aviso "login do GitHub
//!   pendente no nó X" (ou "token sem escopo repo", "git sem credencial"), com o botão para
//!   Config › Agentes. Um aviso por episódio: a chave é `<motivo>:<desde>`, e enquanto houver um
//!   não lido do mesmo motivo nada nasce de novo (o nó que reinicia muda o `desde`, não o motivo).
//!   Motivo que muda troca o aviso (o antigo é marcado lido).
//! - CLI `ok` ou `nao_instalada`: o aviso não lido daquele nó e CLI some (marcado lido).
//! - `indeterminado` (rede fora, prazo) e nó sem o bloco (motor antigo): nada muda.
//!
//! Nenhum token passa por aqui: o retrato só traz estado, motivo, conta pública e hora.
//!
//! Desliga com `ORQ_LOGINS_CLI=0` (ou `nao`, `desligado`).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::agentes_contas::{emitir_aviso_dedup, listar_admins_ativos};
use crate::banco::NOS;
use crate::canal::No;
use crate::{Srv, util};

/// `origem_tipo` dos avisos.
pub const ORIGEM_TIPO: &str = "sistema";
/// Prefixo do `origem_id`: `login-cli:<no>:<cli>`.
pub const PREFIXO_ORIGEM: &str = "login-cli:";
/// Para onde o botão do aviso leva (o passo GitHub fica em Config › Agentes).
pub const ROTA_DESTINO: &str = "/config/agentes";
/// Janela do dedupe do `emitir_aviso_dedup`: longa, o episódio é que manda.
const JANELA_DEDUP_S: i64 = 30 * 86_400;
/// Primeira rodada depois da partida (os nós voltam e mandam o retrato).
const PRIMEIRA_RODADA: Duration = Duration::from_secs(90);
/// Intervalo entre rodadas.
const INTERVALO: Duration = Duration::from_secs(60);

/// Estado de uma CLI num nó, lido do retrato.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoCli {
    Ok,
    Pendente {
        motivo: String,
        desde: u64,
        conta: Option<String>,
    },
    /// Indeterminado ou desconhecido: não mexe em aviso.
    Nada,
}

/// Lê `logins_cli.clis` do retrato do nó: `(cli, estado)`. Sem o bloco, lista vazia.
pub fn ler_retrato(retrato: &Value) -> Vec<(String, EstadoCli)> {
    let Some(clis) = retrato
        .get("logins_cli")
        .and_then(|b| b.get("clis"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    clis.iter()
        .filter_map(|c| {
            let cli = c["cli"].as_str().filter(|s| nome_valido(s))?.to_owned();
            let estado = match c["estado"].as_str().unwrap_or_default() {
                "ok" | "nao_instalada" => EstadoCli::Ok,
                "pendente" => {
                    let motivo = c["motivo"].as_str().filter(|s| nome_valido(s))?.to_owned();
                    EstadoCli::Pendente {
                        motivo,
                        desde: c["desde"].as_u64().unwrap_or(0),
                        conta: c["conta"]
                            .as_str()
                            .filter(|s| {
                                !s.is_empty()
                                    && s.len() <= 39
                                    && s.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
                            })
                            .map(str::to_owned),
                    }
                }
                _ => EstadoCli::Nada,
            };
            Some((cli, estado))
        })
        .collect()
}

fn nome_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// `origem_id` do aviso de um nó e CLI.
pub fn origem_id(no: &str, cli: &str) -> String {
    format!("{PREFIXO_ORIGEM}{no}:{cli}")
}

/// Chave do episódio: `<motivo>:<desde>`.
pub fn chave_episodio(motivo: &str, desde: u64) -> String {
    format!("{motivo}:{desde}")
}

/// Nome da CLI para a pessoa.
fn nome_cli(cli: &str) -> &str {
    match cli {
        "github" => "GitHub",
        "wrangler" => "Cloudflare (wrangler)",
        outro => outro,
    }
}

/// Título e detalhe do aviso.
pub fn texto_aviso(
    cli: &str,
    motivo: &str,
    nome_no: &str,
    conta: Option<&str>,
) -> (String, String) {
    let n = nome_cli(cli);
    let como = conta.map(|c| format!(" como {c}")).unwrap_or_default();
    match (cli, motivo) {
        ("github", "sem_escopo_repo") => (
            format!("Token do GitHub sem escopo repo no nó {nome_no}"),
            format!(
                "O gh de {nome_no} está logado{como}, mas o token não tem o escopo repo: clone e push de repositório privado falham. Refaça o login com o escopo repo em Config › Agentes."
            ),
        ),
        ("github", "git_sem_credencial") => (
            format!("Git sem credencial do GitHub no nó {nome_no}"),
            format!(
                "O gh de {nome_no} está logado{como}, mas o git não usa esse login (falta o credential helper): push e clone por https pedem usuário e falham. Resolva em Config › Agentes (roda gh auth setup-git como o usuário dos agentes)."
            ),
        ),
        _ => (
            format!("Login do {n} pendente no nó {nome_no}"),
            format!(
                "Os agentes de {nome_no} não têm login no {n}: o que depende dele para até alguém entrar. Resolva em Config › Agentes."
            ),
        ),
    }
}

/// O que fazer com os avisos de um nó e CLI, dado o estado e os avisos não lidos de lá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plano {
    /// Avisos (id, destinatário) a marcar lidos.
    pub retirar: Vec<(String, String)>,
    /// Emitir aviso novo do episódio (para quem ainda não tem).
    pub emitir: bool,
}

/// Decide, sem banco, o que muda. `abertos`: (id, destinatário, chave_dedupe) dos não lidos.
pub fn planejar(estado: &EstadoCli, abertos: &[(String, String, String)]) -> Plano {
    match estado {
        EstadoCli::Nada => Plano {
            retirar: Vec::new(),
            emitir: false,
        },
        EstadoCli::Ok => Plano {
            retirar: abertos
                .iter()
                .map(|(id, d, _)| (id.clone(), d.clone()))
                .collect(),
            emitir: false,
        },
        EstadoCli::Pendente { motivo, .. } => {
            let mesmo = |c: &str| c.split_once(':').map(|(m, _)| m) == Some(motivo.as_str());
            Plano {
                retirar: abertos
                    .iter()
                    .filter(|(_, _, c)| !mesmo(c))
                    .map(|(id, d, _)| (id.clone(), d.clone()))
                    .collect(),
                emitir: true,
            }
        }
    }
}

/// Liga o laço de fundo. `None` quando desligado por ambiente.
pub fn iniciar(srv: Arc<Srv>, mut parar: watch::Receiver<bool>) -> Option<JoinHandle<()>> {
    let desligado = std::env::var("ORQ_LOGINS_CLI")
        .map(|v| matches!(v.trim(), "0" | "nao" | "não" | "desligado"))
        .unwrap_or(false);
    if desligado {
        util::registrar("logins de CLI: desligado");
        return None;
    }
    Some(tokio::spawn(async move {
        let mut espera = PRIMEIRA_RODADA;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(espera) => {}
                _ = parar.changed() => break,
            }
            if *parar.borrow() || srv.desligando.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            rodada(&srv).await;
            espera = INTERVALO;
        }
    }))
}

/// Uma passada por todos os nós ativos.
pub async fn rodada(srv: &Arc<Srv>) {
    let nos: Vec<(String, No)> = match srv.banco.listar(NOS) {
        Ok(n) => n,
        Err(e) => {
            util::registrar(&format!("logins de CLI: nós ilegíveis ({e})"));
            return;
        }
    };
    let pool = srv.banco.pool_nucleo();
    let mut admins: Option<Vec<String>> = None;
    for (_, n) in nos {
        if n.estado != "ativo" {
            continue;
        }
        let Some(retrato) = n.ultimo_no_estado.as_ref() else {
            continue;
        };
        let clis = ler_retrato(retrato);
        if clis.is_empty() {
            continue;
        }
        let nome_no = n
            .nome
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| n.maquina.clone());
        for (cli, estado) in clis {
            let origem = origem_id(&n.no, &cli);
            let abertos: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT id, destinatario, chave_dedupe FROM avisos_central \
                 WHERE origem_tipo = ?1 AND origem_id = ?2 AND lido_em IS NULL \
                 ORDER BY criado_em ASC LIMIT 200",
            )
            .bind(ORIGEM_TIPO)
            .bind(&origem)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            let plano = planejar(&estado, &abertos);
            retirar(srv, &plano.retirar).await;
            let EstadoCli::Pendente {
                motivo,
                desde,
                conta,
            } = &estado
            else {
                continue;
            };
            if !plano.emitir {
                continue;
            }
            // Quem já tem aviso não lido do mesmo motivo (o que não foi retirado) não recebe outro.
            let retirados: HashSet<&str> =
                plano.retirar.iter().map(|(id, _)| id.as_str()).collect();
            let com_aberto: HashSet<&str> = abertos
                .iter()
                .filter(|(id, _, _)| !retirados.contains(id.as_str()))
                .map(|(_, d, _)| d.as_str())
                .collect();
            if admins.is_none() {
                admins = Some(listar_admins_ativos(pool).await);
            }
            let mut dests: Vec<String> = vec![n.dono.clone()];
            for a in admins.iter().flatten() {
                if !dests.contains(a) {
                    dests.push(a.clone());
                }
            }
            let chave = chave_episodio(motivo, *desde);
            // Episódio já avisado a esta pessoa (lido ou não): não volta nem conta ocorrência.
            let ja_avisados: Vec<String> = sqlx::query_scalar(
                "SELECT destinatario FROM avisos_central \
                 WHERE origem_tipo = ?1 AND origem_id = ?2 AND chave_dedupe = ?3",
            )
            .bind(ORIGEM_TIPO)
            .bind(&origem)
            .bind(&chave)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            let (titulo, detalhe) = texto_aviso(&cli, motivo, &nome_no, conta.as_deref());
            for d in dests
                .iter()
                .filter(|d| !com_aberto.contains(d.as_str()) && !ja_avisados.contains(d))
            {
                emitir_aviso_dedup(
                    srv,
                    d,
                    ORIGEM_TIPO,
                    &origem,
                    &chave,
                    "atencao",
                    &titulo,
                    &detalhe,
                    ROTA_DESTINO,
                    JANELA_DEDUP_S,
                )
                .await;
            }
        }
    }
}

async fn retirar(srv: &Srv, avisos: &[(String, String)]) {
    if avisos.is_empty() {
        return;
    }
    let Some(nucleo) = srv.nucleo.get() else {
        return;
    };
    let agora = util::agora_unix();
    for (id, dest) in avisos {
        if let Err(e) = nucleo.c6.marcar_aviso_lido(dest, id, agora).await {
            util::registrar(&format!(
                "logins de CLI: aviso {id} não retirado ({})",
                e.codigo
            ));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use serde_json::json;

    fn aberto(id: &str, d: &str, c: &str) -> (String, String, String) {
        (id.into(), d.into(), c.into())
    }

    #[test]
    fn le_o_bloco_do_retrato() {
        let r = json!({"motor": "x", "logins_cli": {"conferido_em": 5, "clis": [
            {"cli": "github", "estado": "pendente", "motivo": "git_sem_credencial", "desde": 3, "conta": "robo"},
            {"cli": "wrangler", "estado": "ok", "desde": 1},
            {"cli": "outra", "estado": "indeterminado", "desde": 1},
            {"cli": "../x", "estado": "pendente", "motivo": "sem_login"},
            {"cli": "y", "estado": "pendente"}
        ]}});
        let l = ler_retrato(&r);
        assert_eq!(l.len(), 3);
        assert_eq!(
            l[0],
            (
                "github".into(),
                EstadoCli::Pendente {
                    motivo: "git_sem_credencial".into(),
                    desde: 3,
                    conta: Some("robo".into())
                }
            )
        );
        assert_eq!(l[1].1, EstadoCli::Ok);
        assert_eq!(l[2].1, EstadoCli::Nada);
        assert!(ler_retrato(&json!({"motor": "antigo"})).is_empty());
    }

    #[test]
    fn conta_estranha_nao_entra_no_texto() {
        let r = json!({"logins_cli": {"clis": [
            {"cli": "github", "estado": "pendente", "motivo": "sem_escopo_repo", "desde": 1, "conta": "<b>x</b>"}
        ]}});
        match &ler_retrato(&r)[0].1 {
            EstadoCli::Pendente { conta, .. } => assert!(conta.is_none()),
            outro => panic!("{outro:?}"),
        }
    }

    #[test]
    fn ok_retira_todos_os_abertos() {
        let p = planejar(
            &EstadoCli::Ok,
            &[
                aberto("a1", "p1", "sem_login:1"),
                aberto("a2", "p2", "sem_login:1"),
            ],
        );
        assert_eq!(p.retirar.len(), 2);
        assert!(!p.emitir);
    }

    #[test]
    fn indeterminado_nao_mexe() {
        let p = planejar(&EstadoCli::Nada, &[aberto("a1", "p1", "sem_login:1")]);
        assert!(p.retirar.is_empty());
        assert!(!p.emitir);
    }

    #[test]
    fn pendente_mesmo_motivo_nao_repete_e_motivo_novo_troca() {
        let est = EstadoCli::Pendente {
            motivo: "git_sem_credencial".into(),
            desde: 9,
            conta: None,
        };
        // Mesmo motivo, outro `desde` (nó reiniciou): o aberto fica.
        let p = planejar(&est, &[aberto("a1", "p1", "git_sem_credencial:3")]);
        assert!(p.retirar.is_empty());
        // Motivo mudou: o antigo sai.
        let p = planejar(&est, &[aberto("a1", "p1", "sem_login:3")]);
        assert_eq!(p.retirar, vec![("a1".to_owned(), "p1".to_owned())]);
        assert!(p.emitir);
    }

    #[test]
    fn textos_por_motivo() {
        let (t, d) = texto_aviso("github", "sem_login", "prod", None);
        assert_eq!(t, "Login do GitHub pendente no nó prod");
        assert!(d.contains("Config › Agentes"));
        let (t, d) = texto_aviso("github", "git_sem_credencial", "prod", Some("robo"));
        assert_eq!(t, "Git sem credencial do GitHub no nó prod");
        assert!(d.contains("como robo"));
        assert!(d.contains("gh auth setup-git"));
        let (t, _) = texto_aviso("github", "sem_escopo_repo", "prod", None);
        assert!(t.contains("escopo repo"));
        let (t, _) = texto_aviso("wrangler", "sem_login", "prod", None);
        assert_eq!(t, "Login do Cloudflare (wrangler) pendente no nó prod");
        for (t, d) in [
            texto_aviso("github", "sem_login", "prod", None),
            texto_aviso("github", "git_sem_credencial", "prod", Some("robo")),
        ] {
            assert!(t.chars().count() <= 140, "{t}");
            assert!(d.chars().count() <= 300, "{d}");
        }
    }

    #[test]
    fn chaves() {
        assert_eq!(origem_id("no1", "github"), "login-cli:no1:github");
        assert_eq!(chave_episodio("sem_login", 7), "sem_login:7");
    }
}
