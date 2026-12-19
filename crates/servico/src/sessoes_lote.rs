//! Retrato em lote das sessões de um dono, para `GET /api/v1/sessoes` projetar a equipe e o
//! gasto de cada item sem ida ao banco por item.
//!
//! A lista lia todas as sessões pela rota do Caderno 1 e relia cada sessão da página mais três
//! vezes (a situação da conversa, a equipe e o gasto), além do nó, das filhas, das permissões e
//! da base semanal: umas dez idas ao banco por item, perto de 2 000 por pedido com 200 itens,
//! todas pela ponte síncrona (`block_in_place`) e cada leitura de sessão com o JSON inteiro. Com
//! o serviço no teto de CPU a lista passava de 100 s e a borda devolvia `524` (#105059).
//!
//! Aqui as sessões do dono saem de uma consulta só, direto no `SqlitePool`, sem a chave
//! [`CHAVES_FORA_DO_RETRATO`], e o nó, as filhas e as permissões vêm em lote. As projeções de
//! [`crate::equipe`] e [`crate::gasto`] e a situação da conversa leem por [`FonteSessoes`]: o
//! banco (uma leitura por pedido, como sempre foi no detalhe e nos avisos) ou este retrato.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};

use crate::banco::{NOS, Res, SESSOES};
use crate::canal::No;
use crate::{Srv, util};

/// De onde as projeções de equipe, de gasto e da situação da conversa leem a sessão, as filhas
/// dela e o acesso ao nó.
///
/// As duas implementações respondem igual para o que a pessoa vê: quem chama confere o dono
/// (S-23) e o nó (S-22) em toda sessão lida, e o retrato em lote só guarda sessões do dono.
pub(crate) trait FonteSessoes {
    /// A sessão gravada (`None`: não existe, é ilegível ou, no retrato em lote, é de outro dono).
    fn sessao(&self, id: &str) -> Option<Value>;
    /// As filhas diretas pelo índice `servico_sessoes_filhas`, em ordem de identificador.
    fn filhas_de(&self, mae: &str) -> Vec<String>;
    /// S-22: `pessoa` é dona ou autorizada no nó.
    fn pode_usar_no(&self, pessoa: &str, no: &str) -> bool;
}

impl FonteSessoes for Srv {
    fn sessao(&self, id: &str) -> Option<Value> {
        self.banco.ler::<Value>(SESSOES, id).ok().flatten()
    }

    fn filhas_de(&self, mae: &str) -> Vec<String> {
        self.banco.filhas_de(mae).unwrap_or_default()
    }

    fn pode_usar_no(&self, pessoa: &str, no: &str) -> bool {
        self.banco
            .ler::<No>(NOS, no)
            .ok()
            .flatten()
            .is_some_and(|n| no_permitido(&n, pessoa))
    }
}

fn no_permitido(n: &No, pessoa: &str) -> bool {
    n.dono == pessoa || n.autorizados.iter().any(|p| p == pessoa)
}

/// Chaves da sessão que a lista nunca lê e que respondem pela maior parte do que está gravado:
/// `comandos` é a lista de comandos do agente, repetida inteira em cada sessão (de 10 a 55 KiB
/// em produção, contra 2 a 4 KiB do resto).
const CHAVES_FORA_DO_RETRATO: &[&str] = &["comandos"];

/// Lê o JSON de uma sessão sem materializar [`CHAVES_FORA_DO_RETRATO`]. Fora elas, o valor é o
/// mesmo de `serde_json::from_str::<Value>` (chave repetida: vale a última). Raiz que não é
/// objeto é erro: uma linha assim nunca é sessão de ninguém. O valor pulado só é conferido na
/// forma (o que o próprio serviço grava sempre passa).
pub(crate) fn sessao_enxuta(raw: &str) -> Result<Value, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let v = SessaoEnxuta.deserialize(&mut de)?;
    de.end()?;
    Ok(v)
}

struct SessaoEnxuta;

impl<'de> DeserializeSeed<'de> for SessaoEnxuta {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SessaoEnxuta {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("o objeto JSON de uma sessão")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut mapa: A) -> Result<Value, A::Error> {
        let mut obj = Map::new();
        while let Some(chave) = mapa.next_key::<String>()? {
            if CHAVES_FORA_DO_RETRATO.contains(&chave.as_str()) {
                mapa.next_value::<IgnoredAny>()?;
            } else {
                let valor = mapa.next_value::<Value>()?;
                obj.insert(chave, valor);
            }
        }
        Ok(Value::Object(obj))
    }
}

/// As sessões de um dono lidas de uma vez, com o índice de filhas e o acesso aos nós delas.
///
/// É retrato só de leitura para as listas: as sessões vêm sem [`CHAVES_FORA_DO_RETRATO`] e
/// nunca voltam para o banco.
pub(crate) struct LoteSessoes {
    pessoa: String,
    sessoes: BTreeMap<String, Value>,
    filhas: HashMap<String, Vec<String>>,
    nos_ok: HashMap<String, bool>,
}

impl LoteSessoes {
    /// Três consultas, qualquer que seja o número de sessões: as sessões do dono, os vínculos
    /// mãe e filha delas e os nós em que elas rodam.
    ///
    /// Erro em qualquer uma falha o retrato inteiro (a lista responde `503`, e quem pediu tenta
    /// de novo): um retrato pela metade viraria sessão sem equipe e com gasto zerado em silêncio.
    pub(crate) async fn carregar(srv: &Srv, pessoa: &str) -> Res<Self> {
        let pool = srv.banco.pool_nucleo();
        let e = |err: sqlx::Error| format!("sessões em lote: {err}");

        // `dono_sessao` (coluna) é gravado junto do JSON, do mesmo campo, em toda escrita.
        let linhas = sqlx::query(
            "SELECT sessao_id, dados_json FROM servico_sessoes \
              WHERE dono_sessao = ?1 ORDER BY sessao_id",
        )
        .bind(pessoa)
        .fetch_all(pool)
        .await
        .map_err(e)?;
        let mut sessoes: BTreeMap<String, Value> = BTreeMap::new();
        let mut nos: BTreeSet<String> = BTreeSet::new();
        for r in linhas {
            let id: String = r.try_get("sessao_id").map_err(e)?;
            let raw: String = r.try_get("dados_json").map_err(e)?;
            // Linha ilegível fica fora, como em `Banco::listar`.
            let Ok(s) = sessao_enxuta(&raw) else {
                continue;
            };
            if s["dono_sessao"].as_str() != Some(pessoa) {
                continue;
            }
            if let Some(n) = s["no"].as_str() {
                nos.insert(n.to_owned());
            }
            sessoes.insert(id, s);
        }

        let mut filhas: HashMap<String, Vec<String>> = HashMap::new();
        let mut nos_ok: HashMap<String, bool> = HashMap::with_capacity(nos.len());
        if !sessoes.is_empty() {
            let vinculos = sqlx::query(
                "SELECT f.mae_sessao, f.filha_sessao \
                   FROM servico_sessoes_filhas f \
                   JOIN servico_sessoes s ON s.sessao_id = f.mae_sessao \
                  WHERE s.dono_sessao = ?1 \
                  ORDER BY f.mae_sessao, f.filha_sessao",
            )
            .bind(pessoa)
            .fetch_all(pool)
            .await
            .map_err(e)?;
            for r in vinculos {
                let mae: String = r.try_get("mae_sessao").map_err(e)?;
                let filha: String = r.try_get("filha_sessao").map_err(e)?;
                filhas.entry(mae).or_default().push(filha);
            }

            let registros = sqlx::query(
                "SELECT no_id, dados_json FROM servico_nos \
                  WHERE no_id IN (SELECT value FROM json_each(?1))",
            )
            .bind(json!(nos).to_string())
            .fetch_all(pool)
            .await
            .map_err(e)?;
            for r in registros {
                let id: String = r.try_get("no_id").map_err(e)?;
                let raw: String = r.try_get("dados_json").map_err(e)?;
                let ok = serde_json::from_str::<No>(&raw).is_ok_and(|n| no_permitido(&n, pessoa));
                nos_ok.insert(id, ok);
            }
        }

        Ok(Self {
            pessoa: pessoa.to_owned(),
            sessoes,
            filhas,
            nos_ok,
        })
    }

    /// Todas as sessões do dono (sem filtro de área, nó ou estado), em ordem de identificador
    /// como em `Banco::listar`.
    pub(crate) fn sessoes(&self) -> impl Iterator<Item = &Value> {
        self.sessoes.values()
    }
}

impl FonteSessoes for LoteSessoes {
    fn sessao(&self, id: &str) -> Option<Value> {
        self.sessoes.get(id).cloned()
    }

    fn filhas_de(&self, mae: &str) -> Vec<String> {
        self.filhas.get(mae).cloned().unwrap_or_default()
    }

    fn pode_usar_no(&self, pessoa: &str, no: &str) -> bool {
        // O retrato é de um dono só: para qualquer outra pessoa, nada passa.
        pessoa == self.pessoa && self.nos_ok.get(no).copied().unwrap_or(false)
    }
}

/// Permissões pendentes de várias sessões numa consulta: o mesmo critério de
/// `Banco::pendentes_da_sessao` (`pendente` é `true` no JSON; linha ilegível não conta). Sessão
/// sem pendência fica fora do mapa. Erro de leitura vale zero para todas, como lá.
pub(crate) async fn pendentes_das_sessoes(
    pool: &SqlitePool,
    sessoes: &[String],
) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    if sessoes.is_empty() {
        return out;
    }
    let linhas = match sqlx::query(
        "SELECT sessao_id, COUNT(*) AS n FROM servico_permissoes \
          WHERE sessao_id IN (SELECT value FROM json_each(?1)) \
            AND CASE WHEN json_valid(dados_json) \
                     THEN json_type(dados_json, '$.pendente') END = 'true' \
          GROUP BY sessao_id",
    )
    .bind(json!(sessoes).to_string())
    .fetch_all(pool)
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!(
                "sessões em lote: permissões pendentes ilegíveis ({e})"
            ));
            return out;
        }
    };
    for r in linhas {
        let Ok(sid) = r.try_get::<String, _>("sessao_id") else {
            continue;
        };
        let n: i64 = r.try_get("n").unwrap_or(0);
        if n > 0 {
            out.insert(sid, usize::try_from(n).unwrap_or(usize::MAX));
        }
    }
    out
}

#[cfg(test)]
mod testes {
    use super::*;

    fn sem_as_chaves_de_fora(raw: &str) -> Value {
        let mut v: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            for k in CHAVES_FORA_DO_RETRATO {
                o.remove(*k);
            }
        }
        v
    }

    #[test]
    fn enxuta_e_o_mesmo_valor_sem_as_chaves_de_fora() {
        let raw = json!({
            "sessao": "s-1", "no": "no-1", "dono_sessao": "ana", "estado": "livre",
            "perfil": {"nome": "p", "tipo": "login_no_agente"},
            "modo": {"classe": "sem_permissao", "id": "bypassPermissions"},
            "comandos": [{"nome": "/ajuda", "descricao": "x", "entrada": {"dica": "y"}}, 1, null],
            "fila": {"itens": [1, 2, 3]}, "contexto": {"usado": 12.5, "janela": 200000},
            "gasto_estado": {"versao": 1, "turnos": 3, "por_modelo": {"m": {"tokens_total": 9007199254740993u64}}},
            "titulo": "Título com \"aspas\" e \\ barra, acento é e emoji 🙂",
            "ultimo_aviso": null, "interrompida": false, "negativo": -3, "grande": 1e300
        })
        .to_string();
        let enxuta = sessao_enxuta(&raw).unwrap_or(Value::Null);
        assert_eq!(enxuta, sem_as_chaves_de_fora(&raw));
        assert!(enxuta.get("comandos").is_none(), "{enxuta}");
        assert_eq!(enxuta["fila"]["itens"], json!([1, 2, 3]));
    }

    #[test]
    fn enxuta_com_chave_repetida_vale_a_ultima_como_no_serde() {
        let raw =
            r#"{"estado":"livre","comandos":[1],"estado":"rodando","comandos":{"a":[2]},"no":"n"}"#;
        let enxuta = sessao_enxuta(raw).unwrap_or(Value::Null);
        assert_eq!(enxuta, sem_as_chaves_de_fora(raw));
        assert_eq!(enxuta["estado"], "rodando");
    }

    #[test]
    fn enxuta_recusa_o_que_nao_e_objeto_e_json_quebrado() {
        for raw in [
            "[]",
            "\"x\"",
            "12",
            "null",
            "true",
            "",
            "{",
            "{\"a\":1} x",
            "{\"comandos\":[1,}",
            "{\"comandos\":[1]",
        ] {
            assert!(sessao_enxuta(raw).is_err(), "{raw:?} devia ser recusado");
        }
        // Número, texto e literal malformados (dentro ou fora das chaves puladas).
        for raw in ["{\"a\":01}", "{\"a\":\"\\x\"}", "{\"comandos\":tru}"] {
            assert!(serde_json::from_str::<Value>(raw).is_err(), "{raw:?}");
            assert!(sessao_enxuta(raw).is_err(), "{raw:?} devia ser recusado");
        }
    }

    #[test]
    fn enxuta_aceita_objeto_vazio_e_so_chaves_de_fora() {
        assert_eq!(sessao_enxuta("{}").unwrap_or(Value::Null), json!({}));
        assert_eq!(
            sessao_enxuta(" {\"comandos\": [[[{\"a\": \"}]\"}]]]} ").unwrap_or(Value::Null),
            json!({})
        );
    }
}
