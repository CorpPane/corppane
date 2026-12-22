//! Credenciais de servidores de ferramentas (S-25 a S-28; seção 7 do
//! contrato).
//!
//! - A abertura com `servidores_ferramentas` é conferida (só `https://`, na
//!   lista branca, `ferramentas` não vazia) antes de acionar o nó, e fica
//!   registrada como abertura em voo do nó (uma por nó, P-37).
//! - `credencial.emitir` só passa na abertura em voo (vínculo provisório)
//!   ou numa sessão ativa que gravou aquela lista (renovação).
//! - O segredo tem 256 bits e só o resumo SHA-256 vai ao banco; o valor em
//!   claro só sai no `retorno` ao nó. Ele não autentica a interface de
//!   consumo nem responde permissão (S-2): não está na lista de tokens.
//! - Revogação imediata (S-28): pedido do nó, abertura que falhou,
//!   `sessao.estado` `fechada`/`erro`, `sessao.fechar` e nó revogado.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ErroApi;
use crate::banco::{self, CREDENCIAIS, SESSOES, Tx};
use crate::config::ServidorFerramentas;
use crate::{Srv, travar, util};

/// Um servidor de ferramentas pedido numa abertura.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pedido {
    pub nome: String,
    pub url: String,
    pub ferramentas: Vec<String>,
}

/// A abertura em voo de um nó (S-25, item 2).
#[derive(Debug, Clone)]
pub struct EmVoo {
    pub pessoa: String,
    pub servidores: Vec<Pedido>,
    /// A sessão que o nó vinculou com o primeiro `credencial.emitir`.
    pub sessao: Option<String>,
    /// Agente da abertura em voo (ex.: `"antigravity"`, `"claude"`), usado já no primeiro
    /// `tools/list` antes de `sessao.aberta` gravar `SESSOES[sessao]`.
    pub agente: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credencial {
    pub id: String,
    pub no: String,
    pub sessao: String,
    pub pessoa: String,
    pub servidor_ferramentas: String,
    pub url: String,
    pub ferramentas: Vec<String>,
    pub expira_unix: i64,
    pub expira_em: String,
    /// Emitida numa abertura em voo, ainda sem `sessao.aberta`.
    pub provisoria: bool,
    #[serde(default)]
    pub revogada_unix: Option<i64>,
    #[serde(default)]
    pub agente: String,
}

/// Campo da sessão gravada com a lista autorizada na abertura.
pub const CAMPO_SESSAO: &str = "ferramentas_autorizadas";

///  C2: nome, na lista branca (`[[servidor_ferramentas]]`), do servidor de ferramentas do
/// próprio Orquestrador (`/api/orq/mcp`). Configurado: toda abertura com o núcleo ligado (a da
/// rota e a do despachante da equipe) leva as `orq_*`, com a credencial da sessão (M-80).
pub const SERVIDOR_ORQUESTRADOR: &str = "orquestrador";

/// Começo das credenciais emitidas aqui (`mcf_…`).
pub const PREFIXO_CREDENCIAL: &str = "mcf_";

///  C2: põe o servidor `orquestrador` (com as ferramentas do catálogo do MCP) em
/// `servidores_ferramentas` da abertura, antes da conferência da S-25. Nada muda quando ele não
/// está na lista branca, o núcleo está desligado, o pedido já o traz (vale o que veio, conferido
/// como qualquer outro) ou a lista já tem o máximo.
pub fn injetar_orquestrador(srv: &Srv, d: &mut Value) {
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some(alvo) = srv
        .cfg
        .servidor_ferramentas
        .iter()
        .find(|f| f.nome == SERVIDOR_ORQUESTRADOR)
    else {
        return;
    };
    let Some(obj) = d.as_object_mut() else {
        return;
    };
    let mut lista = match obj.get("servidores_ferramentas") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(l)) => l.clone(),
        Some(_) => return,
    };
    if lista.len() >= 16 || lista.iter().any(|x| x["nome"] == SERVIDOR_ORQUESTRADOR) {
        return;
    }
    let ferramentas: Vec<String> = n
        .mcp
        .ferramentas()
        .into_iter()
        .map(|f| f.name)
        .take(256)
        .collect();
    if ferramentas.is_empty() {
        return;
    }
    lista.push(json!({"nome": SERVIDOR_ORQUESTRADOR, "url": alvo.url, "ferramentas": ferramentas}));
    obj.insert("servidores_ferramentas".to_owned(), Value::Array(lista));
}

///  C2: quem chama o `/api/orq/mcp` com a credencial da sessão.
#[derive(Debug, Clone)]
pub struct ChamadaDaSessao {
    pub pessoa: String,
    pub sessao: String,
    pub no: String,
    pub ferramentas: Vec<String>,
    pub agente: String,
}

///  C2: a credencial (M-80) como identidade do agente no `/api/orq/mcp`. Vale só a do
/// servidor `orquestrador`, com a audiência (`url`) da lista branca, não revogada nem vencida,
/// de sessão gravada no mesmo nó, do mesmo dono e não fechada. A revogação no fim da sessão
/// (S-28: `sessao.fechar`, `sessao.estado` fechada/erro, nó revogado) corta o acesso na hora.
pub fn autenticar_credencial_orquestrador(srv: &Srv, credencial: &str) -> Option<ChamadaDaSessao> {
    let alvo = srv
        .cfg
        .servidor_ferramentas
        .iter()
        .find(|f| f.nome == SERVIDOR_ORQUESTRADOR)?;
    if !credencial.starts_with(PREFIXO_CREDENCIAL) || credencial.len() > 512 {
        return None;
    }
    let resumo = util::sha256_hex(credencial.as_bytes());
    let c: Credencial = srv.banco.ler(CREDENCIAIS, &resumo).ok().flatten()?;
    if c.revogada_unix.is_some()
        || c.expira_unix <= util::agora_unix()
        || c.servidor_ferramentas != SERVIDOR_ORQUESTRADOR
        || c.url != alvo.url
    {
        return None;
    }
    let mut agente = c.agente.clone();
    match srv.banco.ler::<Value>(SESSOES, &c.sessao).ok().flatten() {
        Some(s) => {
            if s["no"] != c.no.as_str()
                || s["dono_sessao"] != c.pessoa.as_str()
                || matches!(s["estado"].as_str(), Some("fechada" | "erro"))
            {
                return None;
            }
            if agente.trim().is_empty()
                && let Some(ag) = s["agente"].as_str().filter(|x| !x.trim().is_empty())
            {
                agente = ag.to_owned();
            }
        }
        // Enquanto o `sessao.abrir` não grava `SESSOES[sessao]`, o cliente MCP do agente
        // já envia `initialize` e `tools/list`; aceita a credencial provisória se a
        // abertura em voo desse nó estiver vinculada à mesma sessão e à mesma pessoa.
        None => {
            let voo_guard = travar(&srv.ferramentas_em_voo);
            let em_voo_ag = voo_guard
                .get(&c.no)
                .filter(|a| {
                    c.provisoria
                        && a.pessoa == c.pessoa
                        && a.sessao.as_deref() == Some(c.sessao.as_str())
                })
                .map(|a| a.agente.clone());
            let ag_voo = em_voo_ag?;
            if agente.trim().is_empty() {
                agente = ag_voo;
            }
        }
    }
    Some(ChamadaDaSessao {
        pessoa: c.pessoa,
        sessao: c.sessao,
        no: c.no,
        ferramentas: c.ferramentas,
        agente,
    })
}

fn texto_ok(v: &Value, max: usize) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty() && s.len() <= max)
}

/// S-25, item 1: confere a lista antes de acionar o nó.
pub fn conferir_abertura(srv: &Srv, v: &Value) -> Result<Vec<Pedido>, ErroApi> {
    let invalido = |m: &str| ErroApi::novo(400, "pedido.invalido", m, false);
    let lista = v
        .as_array()
        .filter(|l| !l.is_empty() && l.len() <= 16)
        .ok_or_else(|| invalido("servidores_ferramentas: lista de 1 a 16 itens."))?;
    let mut saida: Vec<Pedido> = Vec::new();
    for x in lista {
        let (Some(nome), Some(url)) = (texto_ok(&x["nome"], 128), texto_ok(&x["url"], 2048)) else {
            return Err(invalido("servidores_ferramentas: nome e url obrigatórios."));
        };
        if !util::id_valido(nome) {
            return Err(invalido("servidores_ferramentas: nome inválido."));
        }
        if !url.starts_with("https://") {
            return Err(ErroApi::novo(
                400,
                "ferramentas.url_invalida",
                "Servidor de ferramentas só por https:// (S-25).",
                false,
            ));
        }
        let ferramentas: Vec<String> = x["ferramentas"]
            .as_array()
            .map(|l| {
                l.iter()
                    .filter_map(|f| texto_ok(f, 128).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if ferramentas.is_empty()
            || ferramentas.len() > 256
            || Some(ferramentas.len()) != x["ferramentas"].as_array().map(Vec::len)
        {
            return Err(invalido(
                "servidores_ferramentas: ferramentas tem de ser uma lista não vazia de nomes.",
            ));
        }
        let alvo = ServidorFerramentas {
            nome: nome.into(),
            url: url.into(),
        };
        if !srv.cfg.servidor_ferramentas.contains(&alvo) {
            return Err(ErroApi::novo(
                403,
                "ferramentas.nao_permitido",
                "Servidor de ferramentas fora da lista branca deste servidor.",
                false,
            ));
        }
        if saida.iter().any(|p| p.nome == nome) {
            return Err(invalido("servidores_ferramentas: nome repetido."));
        }
        saida.push(Pedido {
            nome: nome.into(),
            url: url.into(),
            ferramentas,
        });
    }
    Ok(saida)
}

fn cobre(lista: &[Pedido], nome: &str, url: &str, ferramentas: &[String]) -> bool {
    lista.iter().any(|p| {
        p.nome == nome && p.url == url && ferramentas.iter().all(|f| p.ferramentas.contains(f))
    })
}

fn erro_retorno(id: &Value, mensagem: &str) -> Value {
    json!({"v": 1, "tipo": "retorno", "id": id, "ok": false,
        "erro": {"codigo": "ferramentas.credencial_indisponivel", "mensagem": mensagem, "pode_repetir": false}})
}

/// S-26: `credencial.emitir` vindo do nó.
pub fn emitir(srv: &Srv, no: &str, v: &Value) -> Value {
    let id = &v["id"];
    let d = &v["dados"];
    let (Some(sessao), Some(nome), Some(url)) = (
        d["sessao"].as_str().filter(|s| util::id_valido(s)),
        d["servidor_ferramentas"]
            .as_str()
            .filter(|s| util::id_valido(s)),
        texto_ok(&d["url"], 2048),
    ) else {
        return erro_retorno(id, "credencial.emitir mal formado.");
    };
    let ferramentas: Vec<String> = d["ferramentas"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|f| texto_ok(f, 128).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if ferramentas.is_empty() {
        return erro_retorno(id, "credencial.emitir sem ferramentas.");
    }
    let recusar = |motivo: &str| {
        srv.banco.auditar(
            json!({"tipo": "credencial.emitir_recusado", "no": no, "sessao": sessao,
            "servidor_ferramentas": nome, "url": url, "motivo": motivo}),
        );
        erro_retorno(
            id,
            "Credencial recusada: fora de abertura em voo ou de sessão ativa autorizada.",
        )
    };
    let gravada: Option<Value> = match srv.banco.ler(SESSOES, sessao) {
        Ok(s) => s,
        Err(_) => return recusar("banco"),
    };
    // (b) sessão ativa neste nó com lista gravada na abertura (ou servidor interno `orquestrador`
    //     quando o núcleo está ligado; em `erro`, `preparar_retomada_erro` libera para `livre`).
    let ativa = gravada
        .as_ref()
        .filter(|s| s["no"] == no && !matches!(s["estado"].as_str(), Some("fechada" | "erro")));
    let mut reemissao_orq = false;
    let (pessoa, provisoria, agente) = if let Some(s) = ativa
        && let Some(aut) = s.get(CAMPO_SESSAO)
    {
        let lista: Vec<Pedido> = serde_json::from_value(aut.clone()).unwrap_or_default();
        if !cobre(&lista, nome, url, &ferramentas) {
            if nome == SERVIDOR_ORQUESTRADOR
                && let Some(n) = srv.nucleo()
                && let Some(alvo) = srv
                    .cfg
                    .servidor_ferramentas
                    .iter()
                    .find(|f| f.nome == SERVIDOR_ORQUESTRADOR && f.url == url)
            {
                let permitidas: Vec<String> =
                    n.mcp.ferramentas().into_iter().map(|f| f.name).collect();
                let pedido_orq = [Pedido {
                    nome: alvo.nome.clone(),
                    url: alvo.url.clone(),
                    ferramentas: permitidas,
                }];
                if !cobre(&pedido_orq, nome, url, &ferramentas) {
                    return recusar("fora da lista do orquestrador");
                }
                reemissao_orq = true;
            } else {
                return recusar("fora da lista da sessão");
            }
        }
        (
            s["dono_sessao"].as_str().unwrap_or_default().to_owned(),
            false,
            s["agente"].as_str().unwrap_or_default().to_owned(),
        )
    } else if let Some(s) = ativa
        && nome == SERVIDOR_ORQUESTRADOR
        && srv.nucleo().is_some()
        && let Some(alvo) = srv
            .cfg
            .servidor_ferramentas
            .iter()
            .find(|f| f.nome == SERVIDOR_ORQUESTRADOR && f.url == url)
    {
        let permitidas: Vec<String> = srv
            .nucleo()
            .map(|n| n.mcp.ferramentas().into_iter().map(|f| f.name).collect())
            .unwrap_or_default();
        let pedido_orq = [Pedido {
            nome: alvo.nome.clone(),
            url: alvo.url.clone(),
            ferramentas: permitidas,
        }];
        if !cobre(&pedido_orq, nome, url, &ferramentas) {
            return recusar("fora da lista do orquestrador");
        }
        reemissao_orq = true;
        (
            s["dono_sessao"].as_str().unwrap_or_default().to_owned(),
            false,
            s["agente"].as_str().unwrap_or_default().to_owned(),
        )
    } else {
        // (a) abertura em voo neste nó, sem `sessao.aberta` ainda.
        let mut voo = travar(&srv.ferramentas_em_voo);
        let Some(a) = voo.get_mut(no) else {
            return recusar("sem abertura em voo");
        };
        if a.sessao.as_deref().is_some_and(|s| s != sessao) {
            return recusar("abertura em voo já vinculada a outra sessão");
        }
        if gravada.as_ref().is_some_and(|s| {
            s["dono_sessao"].as_str().is_some_and(|d| d != a.pessoa) || s["no"] != no
        }) {
            return recusar("sessão de outro dono");
        }
        if gravada.is_some() && a.sessao.is_none() {
            // Sessão que já existia, sem ser desta abertura: não vincula.
            return recusar("sessão já registrada fora desta abertura");
        }
        if !cobre(&a.servidores, nome, url, &ferramentas) {
            return recusar("fora da lista da abertura");
        }
        a.sessao = Some(sessao.to_owned());
        (a.pessoa.clone(), true, a.agente.clone())
    };
    let (Ok(segredo), Ok(cid)) = (util::aleatorio::<32>(), util::novo_id("cred")) else {
        return recusar("aleatório");
    };
    let credencial = format!("mcf_{}", util::b64(&segredo));
    let resumo = util::sha256_hex(credencial.as_bytes());
    let validade = i64::try_from(srv.cfg.validade_credencial_s).unwrap_or(600);
    let expira_unix = util::agora_unix() + validade;
    let expira_em = time::OffsetDateTime::from_unix_timestamp(expira_unix)
        .map(util::hora_de)
        .unwrap_or_default();
    let reg = Credencial {
        id: cid.clone(),
        no: no.into(),
        sessao: sessao.into(),
        pessoa: pessoa.clone(),
        servidor_ferramentas: nome.into(),
        url: url.into(),
        ferramentas: ferramentas.clone(),
        expira_unix,
        expira_em: expira_em.clone(),
        provisoria,
        revogada_unix: None,
        agente,
    };
    let resumo_tx = resumo.clone();
    let cid_tx = cid.clone();
    let no_tx = no.to_owned();
    let sessao_tx = sessao.to_owned();
    let nome_tx = nome.to_owned();
    let url_tx = url.to_owned();
    let expira_tx = expira_em.clone();
    let r = srv.banco.transacao(move |tx| {
        banco::gravar(tx, CREDENCIAIS, &resumo_tx, &reg)?;
        banco::auditar(
            tx,
            &json!({"tipo": if reemissao_orq { "credencial.reemitida" } else { "credencial.emitida" }, "id": cid_tx, "no": no_tx, "sessao": sessao_tx,
            "pessoa": pessoa, "servidor_ferramentas": nome_tx, "url": url_tx, "ferramentas": ferramentas,
            "provisoria": provisoria, "expira_em": expira_tx}),
        )
    });
    if r.is_err() {
        return recusar("banco");
    }
    json!({"v": 1, "tipo": "retorno", "id": id, "ok": true,
        "resultado": {"credencial": credencial, "id": cid, "expira_em": expira_em}})
}

/// Marca como revogadas, numa transação dada, as credenciais ainda ativas que `f` escolher
/// (usa `idx_servico_cred_expira` para não varrer linhas já expiradas).
pub fn revogar_tx(
    tx: &mut Tx<'_>,
    motivo: &str,
    f: impl Fn(&Credencial) -> bool,
) -> banco::Res<usize> {
    let agora = util::agora_unix();
    let ativas: Vec<(String, Credencial)> = banco::listar_credenciais_ativas_tx(tx, agora)?;
    let mut n = 0;
    let mut ids = Vec::new();
    for (k, mut c) in ativas {
        if c.revogada_unix.is_none() && f(&c) {
            c.revogada_unix = Some(agora);
            banco::gravar(tx, CREDENCIAIS, &k, &c)?;
            ids.push(c.id.clone());
            n += 1;
        }
    }
    if n > 0 {
        banco::auditar(
            tx,
            &json!({"tipo": "credencial.revogada", "ids": ids, "motivo": motivo}),
        )?;
    }
    Ok(n)
}

/// Marca como revogadas, numa transação dada, as credenciais de uma sessão específica
/// (usa `idx_servico_cred_sessao` — O(credenciais da sessão) em vez de varrer toda a tabela).
pub fn revogar_sessao_tx(
    tx: &mut Tx<'_>,
    no: &str,
    sessao: &str,
    motivo: &str,
    f: impl Fn(&Credencial) -> bool,
) -> banco::Res<usize> {
    let da_sessao: Vec<(String, Credencial)> = banco::listar_credenciais_da_sessao_tx(tx, sessao)?;
    let agora = util::agora_unix();
    let mut n = 0;
    let mut ids = Vec::new();
    for (k, mut c) in da_sessao {
        if c.revogada_unix.is_none() && c.no == no && c.sessao == sessao && f(&c) {
            c.revogada_unix = Some(agora);
            banco::gravar(tx, CREDENCIAIS, &k, &c)?;
            ids.push(c.id.clone());
            n += 1;
        }
    }
    if n > 0 {
        banco::auditar(
            tx,
            &json!({"tipo": "credencial.revogada", "ids": ids, "motivo": motivo}),
        )?;
    }
    Ok(n)
}

pub fn revogar(srv: &Srv, motivo: &str, f: impl Fn(&Credencial) -> bool + Send + 'static) {
    let motivo_tx = motivo.to_owned();
    if let Err(e) = srv.banco.transacao(move |tx| revogar_tx(tx, &motivo_tx, f)) {
        util::registrar(&format!("falha ao revogar credenciais: {e}"));
    }
}

pub fn revogar_sessao(
    srv: &Srv,
    no: &str,
    sessao: &str,
    motivo: &str,
    f: impl Fn(&Credencial) -> bool + Send + 'static,
) {
    let no_tx = no.to_owned();
    let sessao_tx = sessao.to_owned();
    let motivo_tx = motivo.to_owned();
    if let Err(e) = srv
        .banco
        .transacao(move |tx| revogar_sessao_tx(tx, &no_tx, &sessao_tx, &motivo_tx, f))
    {
        util::registrar(&format!("falha ao revogar credenciais: {e}"));
    }
}

/// S-28: `credencial.revogar { sessao, ids? }` do nó.
pub fn revogar_do_no(srv: &Srv, no: &str, v: &Value) -> Value {
    let id = &v["id"];
    let d = &v["dados"];
    let Some(sessao) = d["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return json!({"v": 1, "tipo": "retorno", "id": id, "ok": false,
            "erro": {"codigo": "contrato.mensagem_invalida", "mensagem": "credencial.revogar sem sessao.", "pode_repetir": false}});
    };
    let ids: Option<Vec<String>> = d["ids"].as_array().map(|l| {
        l.iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    });
    revogar_sessao(srv, no, sessao, "pedido do nó", move |c| {
        ids.as_ref().is_none_or(|l| l.contains(&c.id))
    });
    json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {}})
}

/// S-26, item 4: a abertura terminou. Com sessão aberta, o vínculo vira
/// definitivo; sem ela, as provisórias caem.
pub fn fim_da_abertura(srv: &Srv, no: &str, aberta: Option<&str>) {
    let Some(a) = travar(&srv.ferramentas_em_voo).remove(no) else {
        return;
    };
    let Some(vinculada) = a.sessao.clone() else {
        return;
    };
    if aberta == Some(vinculada.as_str()) {
        let no_tx = no.to_owned();
        let r = srv.banco.transacao(move |tx| {
            let da_sessao: Vec<(String, Credencial)> =
                banco::listar_credenciais_da_sessao_tx(tx, &vinculada)?;
            for (k, mut c) in da_sessao {
                if c.provisoria && c.no == no_tx && c.sessao == vinculada {
                    c.provisoria = false;
                    banco::gravar(tx, CREDENCIAIS, &k, &c)?;
                }
            }
            Ok(())
        });
        if let Err(e) = r {
            util::registrar(&format!("falha ao confirmar credenciais: {e}"));
        }
    } else {
        revogar_sessao(
            srv,
            no,
            &vinculada,
            "abertura falhou, foi recusada ou expirou",
            |c| c.provisoria,
        );
    }
}

/// S-27: introspecção, só com o segredo próprio dos servidores de
/// ferramentas confiáveis (nunca com token de pessoa).
pub async fn introspeccao(State(srv): State<Arc<Srv>>, c: HeaderMap, b: Bytes) -> Response {
    let nao = || {
        ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Segredo de introspecção inválido.",
            false,
        )
    };
    let Some(esperado) = srv.cfg.introspeccao_resumo.as_deref() else {
        return ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Introspecção desligada.",
            false,
        )
        .into_response();
    };
    let dado = c
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| format!("sha256:{}", util::sha256_hex(t.trim().as_bytes())));
    if !dado.is_some_and(|d| util::iguais(d.as_bytes(), esperado.as_bytes())) {
        return nao().into_response();
    }
    let d: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    let invalida = || axum::Json(json!({"valida": false})).into_response();
    let (Some(cred), Some(url), Some(ferramenta)) = (
        texto_ok(&d["credencial"], 512),
        texto_ok(&d["url"], 2048),
        texto_ok(&d["ferramenta"], 128),
    ) else {
        return invalida();
    };
    let resumo = util::sha256_hex(cred.as_bytes());
    let Ok(Some(c)) = srv.banco.ler::<Credencial>(CREDENCIAIS, &resumo) else {
        return invalida();
    };
    let ok = c.revogada_unix.is_none()
        && c.expira_unix > util::agora_unix()
        && c.url == url
        && c.ferramentas.iter().any(|f| f == ferramenta);
    if !ok {
        return invalida();
    }
    axum::Json(json!({"valida": true, "sessao": c.sessao, "pessoa": c.pessoa, "no": c.no, "expira_em": c.expira_em}))
        .into_response()
}
