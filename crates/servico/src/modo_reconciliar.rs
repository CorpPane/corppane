//! Leo (15/12/2026): "quero modo permissão total, não pedir permissão de nada".
//!
//! A sessão aberta quando o agente ainda não tinha a classe pedida ficou na classe abaixo, com o
//! registro `modo_rebaixado`. Quando o catálogo passa a ter a classe (o modo sem
//! permissão feito pelo motor, `modo_sem_permissao_pelo_motor` em `dados/agentes.toml`), o
//! servidor devolve a sessão à classe que a pessoa pediu, sem clique: manda `sessao.definir` ao
//! nó e limpa o registro. No motor, entrar em `sem_permissao` aprova os pedidos que esperavam.
//!
//! Só volta à classe que a própria pessoa pediu e que o servidor rebaixou pelo catálogo (o
//! `modo_rebaixado` só se grava nesse caso); a política do nó continua valendo, aqui e no motor.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Srv;
use crate::banco::{self, NOS, SESSOES};
use crate::nucleo::despachante::{
    ClasseModo, classes_do_agente, conferir_modo_na_politica_do_no, normalizar_modo_valor,
};
use crate::util;

/// Intervalo entre as rodadas.
const PASSO: Duration = Duration::from_secs(60);
/// Espera da primeira rodada: os nós voltam a se ligar depois de o servidor subir.
const PRIMEIRA: Duration = Duration::from_secs(30);
/// Depois de uma recusa do nó ou da política, a mesma sessão só se tenta de novo depois disto.
const ESPERA_APOS_FALHA: Duration = Duration::from_secs(600);
/// Estados em que a sessão não se mexe.
const ESTADOS_PARADOS: &[&str] = &["fechada", "erro"];

/// Uma sessão a devolver à classe pedida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volta {
    pub sessao: String,
    pub no: String,
    pub agente: String,
    pub classe: ClasseModo,
}

/// As sessões cujo rebaixamento já não vale: o agente tem agora a classe que a pessoa pediu.
pub fn sessoes_a_devolver(lista: &[(String, Value)]) -> Vec<Volta> {
    lista
        .iter()
        .filter_map(|(id, s)| {
            let pedida = ClasseModo::parse_str(s["modo_rebaixado"]["pedida"].as_str()?)?;
            if ESTADOS_PARADOS.contains(&s["estado"].as_str().unwrap_or_default()) {
                return None;
            }
            let agente = s["agente"].as_str()?.trim().to_ascii_lowercase();
            let no = s["no"].as_str().filter(|n| !n.is_empty())?;
            // Só agente do catálogo que tem a classe pedida (o registro só nasce de um deles).
            if !classes_do_agente(&agente).is_some_and(|c| c.contains(&pedida)) {
                return None;
            }
            Some(Volta {
                sessao: id.clone(),
                no: no.to_owned(),
                agente,
                classe: pedida,
            })
        })
        .collect()
}

/// Grava na sessão o modo que o nó aceitou e tira o `modo_rebaixado`, se a sessão ainda está
/// rebaixada da mesma classe (a pessoa pode ter trocado o modo no meio).
pub fn gravar_volta(cur: &mut Value, classe: ClasseModo, modo_do_no: Option<&Value>) -> bool {
    if cur["modo_rebaixado"]["pedida"].as_str() != Some(classe.as_str()) {
        return false;
    }
    let agente = cur["agente"].as_str().unwrap_or_default().to_owned();
    let mut modo = modo_do_no
        .filter(|m| m.is_object())
        .cloned()
        .unwrap_or_else(|| json!({ "classe": classe.as_str() }));
    normalizar_modo_valor(&mut modo, &agente);
    cur["modo"] = modo;
    if let Some(o) = cur.as_object_mut() {
        o.remove("modo_rebaixado");
    }
    true
}

/// Devolve uma sessão: confere o nó e a política, manda `sessao.definir` e grava.
pub async fn devolver(srv: &Arc<Srv>, v: &Volta) -> Result<(), String> {
    if !srv.conectado(&v.no) {
        return Err(format!("nó {} desligado", v.no));
    }
    let modo = json!({ "classe": v.classe.as_str() });
    if let Some(estado) = srv
        .banco
        .ler::<crate::canal::No>(NOS, &v.no)
        .ok()
        .flatten()
        .and_then(|n| n.ultimo_no_estado)
    {
        conferir_modo_na_politica_do_no(&modo, &v.agente, &estado, &v.no, None)
            .map_err(|(_, msg)| msg)?;
    }
    // Não espera quem já está mexendo na sessão (envio, troca de conta): tenta na próxima.
    let trava = srv.agentes.trava_sessao(&v.sessao);
    let Ok(_guarda) = trava.try_lock_owned() else {
        return Err("sessão ocupada".to_owned());
    };
    let resp = crate::agentes_contas::encaminhar_no(
        srv,
        &v.no,
        "sessao.definir",
        json!({ "sessao": v.sessao, "modo": modo }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await
    .map_err(|e| format!("{e:?}"))?;
    let crate::comandos::Resultado::Resposta(r) = resp else {
        return Err("o nó não respondeu a tempo".to_owned());
    };
    if r["ok"] != true {
        return Err(r["erro"].to_string());
    }
    let modo_do_no = r["resultado"]["modo"].clone();
    let sid = v.sessao.clone();
    let classe = v.classe;
    srv.banco.transacao(move |tx| {
        if let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &sid)?
            && gravar_volta(&mut cur, classe, Some(&modo_do_no))
        {
            banco::gravar(tx, SESSOES, &sid, &cur)?;
        }
        Ok(())
    })
}

/// Uma rodada: devolve as sessões que podem voltar, fora as que falharam há pouco.
pub async fn rodada(srv: &Arc<Srv>, falhas: &mut HashMap<String, Instant>) {
    let Ok(lista) = srv.banco.listar::<Value>(SESSOES) else {
        return;
    };
    let agora = Instant::now();
    falhas.retain(|_, t| agora.duration_since(*t) < ESPERA_APOS_FALHA);
    for v in sessoes_a_devolver(&lista) {
        if falhas.contains_key(&v.sessao) {
            continue;
        }
        match devolver(srv, &v).await {
            Ok(()) => util::registrar(&format!(
                "modo: sessão {} ({}) voltou a '{}', a classe que a pessoa pediu (Leo #5814)",
                v.sessao,
                v.agente,
                v.classe.as_str()
            )),
            Err(e) => {
                util::registrar(&format!(
                    "modo: sessão {} ({}) segue rebaixada: {e}",
                    v.sessao, v.agente
                ));
                falhas.insert(v.sessao.clone(), agora);
            }
        }
    }
}

/// O laço do servidor (`lib.rs`).
pub fn iniciar(srv: Arc<Srv>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut falhas = HashMap::new();
        tokio::time::sleep(PRIMEIRA).await;
        loop {
            rodada(&srv, &mut falhas).await;
            tokio::time::sleep(PASSO).await;
        }
    })
}

#[cfg(test)]
mod testes {
    use super::{ClasseModo, Volta, gravar_volta, sessoes_a_devolver};
    use serde_json::json;

    fn sess(agente: &str, estado: &str, classe: &str, pedida: Option<&str>) -> serde_json::Value {
        let mut s = json!({
            "agente": agente,
            "no": "no-1",
            "estado": estado,
            "modo": { "classe": classe },
        });
        if let Some(p) = pedida {
            s["modo_rebaixado"] = json!({ "agente": agente, "pedida": p, "efetiva": classe });
        }
        s
    }

    /// Leo: as 5 sessões antigravity rebaixadas de `sem_permissao` voltam; a rebaixada
    /// de verdade (grok sem `automatico`), a fechada, a com erro, a sem registro e a de agente
    /// fora do catálogo, não.
    #[test]
    fn so_volta_a_rebaixada_cujo_agente_tem_a_classe_agora() {
        let lista = vec![
            (
                "a".to_owned(),
                sess(
                    "antigravity",
                    "esperando_permissao",
                    "automatico",
                    Some("sem_permissao"),
                ),
            ),
            (
                "b".to_owned(),
                sess("Grok", "livre", "pergunta_sempre", Some("sem_permissao")),
            ),
            (
                "c".to_owned(),
                sess("grok", "livre", "pergunta_sempre", Some("automatico")),
            ),
            (
                "d".to_owned(),
                sess(
                    "antigravity",
                    "fechada",
                    "automatico",
                    Some("sem_permissao"),
                ),
            ),
            (
                "e".to_owned(),
                sess("antigravity", "erro", "automatico", Some("sem_permissao")),
            ),
            (
                "f".to_owned(),
                sess("antigravity", "livre", "automatico", None),
            ),
            (
                "g".to_owned(),
                sess("falso", "livre", "pergunta_sempre", Some("sem_permissao")),
            ),
        ];
        let v = sessoes_a_devolver(&lista);
        assert_eq!(
            v,
            vec![
                Volta {
                    sessao: "a".to_owned(),
                    no: "no-1".to_owned(),
                    agente: "antigravity".to_owned(),
                    classe: ClasseModo::SemPermissao,
                },
                Volta {
                    sessao: "b".to_owned(),
                    no: "no-1".to_owned(),
                    agente: "grok".to_owned(),
                    classe: ClasseModo::SemPermissao,
                },
            ]
        );
    }

    #[test]
    fn gravar_volta_troca_o_modo_e_tira_o_registro() {
        let mut s = sess("antigravity", "livre", "automatico", Some("sem_permissao"));
        let do_no = json!({ "id": "sem-permissao", "classe": "sem_permissao" });
        assert!(gravar_volta(&mut s, ClasseModo::SemPermissao, Some(&do_no)));
        assert_eq!(s["modo"], do_no);
        assert!(s.get("modo_rebaixado").is_none(), "{s}");
        // Sem o modo do nó: fica a classe.
        let mut s = sess("antigravity", "livre", "automatico", Some("sem_permissao"));
        assert!(gravar_volta(&mut s, ClasseModo::SemPermissao, None));
        assert_eq!(s["modo"]["classe"], "sem_permissao");
        // A pessoa trocou o modo no meio (registro sumiu ou mudou): não mexe.
        let mut s = sess("antigravity", "livre", "planejamento", None);
        assert!(!gravar_volta(
            &mut s,
            ClasseModo::SemPermissao,
            Some(&do_no)
        ));
        assert_eq!(s["modo"]["classe"], "planejamento");
    }
}
