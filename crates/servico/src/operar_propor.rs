//! Proposta tipada de operações do operador do CorpPane (`orq_operar_propor` / `orq.operar.propor`).
//!
//! Permite que um agente (inclusive em conversa iniciada por rotina, como `@dev-infra` no vigia)
//! proponha 1 a 25 operações do operador (`rotina_editar` modelo, `rotina_ligar`, `rotina_pausar`,
//! `rotina_rodar`, `scripts_chaves`, `scripts_env`, `scripts_rodar`, `app_tarefas_ligar`,
//! `app_tarefas_desligar`, `lote_virar`) como um pedido `ac_*` em `admin_chat_pedidos` (`dominio =
//! "operar"`), exibido em **Por ti › Envios** e inline dentro da **Dúvida** com botão de 1 clique
//! **"Aprovar, executar e responder"**.
//!
//! Regras de segurança:
//! - Nunca aceita chamada de token MCP externo (`ctx.externo.is_some()`).
//! - Nunca executa diretamente na chamada da ferramenta (nem com `admin_chat_direto` ligado):
//!   toda execução exige confirmação explícita da pessoa administradora na tela (`S-24`).
//! - Pré-valida estrutura e faz ensaio (`ensaiar = true`) de cada operação antes de gravar o card.
//! - Na aprovação, executa cada operação pelos mesmos miolos de `operador_local` / `operador_agenda`
//!   / `c4_apps` após revalidar que a pessoa segue administradora ativa com acesso completo.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{ContextoChamadaMcp, FutMcp, PortaFerramentaMcp};
use serde_json::{Map, Value, json};

use crate::Srv;
use crate::admin_chat::ChamadorAdminChat;
use crate::api::ErroApi;
use crate::operador_local::PessoaOperador;
use crate::servidores_rotas::VinculoSrv;

pub const DOMINIO_OPERAR: &str = "operar";
pub const MAX_OPERACOES_LOTE: usize = 25;
const MAX_TITULO_CHARS: usize = 140;
const MAX_MOTIVO_CHARS: usize = 500;
const MAX_CAMPO_CURTO: usize = 120;
const MAX_APP_CHARS: usize = 64;
const MAX_ENV_ITEM_CHARS: usize = 512;
const MAX_LISTA_CURTA: usize = 32;
const MAX_LISTA_ITENS_LOTE: usize = 200;

fn erro_para_recusa(e: ErroApi) -> Recusa {
    Recusa::nova(e.status, format!("{}: {}", e.codigo, e.mensagem))
}

fn campo_texto_obrigatorio(
    obj: &Map<String, Value>,
    chave: &str,
    max: usize,
    ctx: &str,
) -> Result<String, Recusa> {
    let s = obj
        .get(chave)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Recusa::entrada_invalida(format!("{ctx}: campo \"{chave}\" obrigatório."))
        })?;
    if s.chars().count() > max {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" excede {max} caracteres."
        )));
    }
    if s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" não pode conter quebra de linha nem byte nulo."
        )));
    }
    Ok(s.to_owned())
}

fn campo_texto_opcional(
    obj: &Map<String, Value>,
    chave: &str,
    max: usize,
    ctx: &str,
) -> Result<Option<String>, Recusa> {
    let Some(v) = obj.get(chave) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let Some(s) = v.as_str() else {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" deve ser texto."
        )));
    };
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.chars().count() > max {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" excede {max} caracteres."
        )));
    }
    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" não pode conter quebra de linha nem byte nulo."
        )));
    }
    Ok(Some(t.to_owned()))
}

fn campo_lista_texto(
    obj: &Map<String, Value>,
    chave: &str,
    max_itens: usize,
    max_chars: usize,
    ctx: &str,
) -> Result<Vec<String>, Recusa> {
    let Some(v) = obj.get(chave) else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = v.as_array() else {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" deve ser lista de textos."
        )));
    };
    if arr.len() > max_itens {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: campo \"{chave}\" aceita no máximo {max_itens} itens."
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for it in arr {
        let Some(raw) = it.as_str() else {
            return Err(Recusa::entrada_invalida(format!(
                "{ctx}: todos os itens de \"{chave}\" devem ser texto."
            )));
        };
        let t = raw.trim();
        if t.is_empty() || t.chars().count() > max_chars {
            return Err(Recusa::entrada_invalida(format!(
                "{ctx}: item inválido em \"{chave}\" (1..={max_chars} caracteres)."
            )));
        }
        if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(Recusa::entrada_invalida(format!(
                "{ctx}: item de \"{chave}\" não pode conter quebra de linha nem byte nulo."
            )));
        }
        out.push(t.to_owned());
    }
    Ok(out)
}

fn recusar_campos_extras(
    obj: &Map<String, Value>,
    permitidos: &[&str],
    ctx: &str,
) -> Result<(), Recusa> {
    for k in obj.keys() {
        if !permitidos.contains(&k.as_str()) {
            return Err(Recusa::entrada_invalida(format!(
                "{ctx}: campo \"{k}\" não é permitido nesta ação."
            )));
        }
    }
    Ok(())
}

/// Representação canônica validada de uma operação dentro de um lote `operar`.
#[derive(Debug, Clone)]
struct OperacaoNormalizada {
    acao: String,
    alvo: String,
    previa_linha: String,
    carga_item: Value,
}

fn normalizar_operacao(raw: &Value, indice: usize) -> Result<OperacaoNormalizada, Recusa> {
    let ctx = format!("Operação #{indice}");
    let Some(obj) = raw.as_object() else {
        return Err(Recusa::entrada_invalida(format!(
            "{ctx}: deve ser um objeto JSON."
        )));
    };
    let acao = campo_texto_obrigatorio(obj, "acao", 40, &ctx)?;
    match acao.as_str() {
        "rotina_editar" => {
            recusar_campos_extras(obj, &["acao", "slug", "modelo"], &ctx)?;
            let slug = campo_texto_obrigatorio(obj, "slug", MAX_CAMPO_CURTO, &ctx)?;
            let modelo = match obj.get("modelo") {
                Some(Value::String(s)) => {
                    let t = s.trim();
                    if t.chars().count() > MAX_CAMPO_CURTO {
                        return Err(Recusa::entrada_invalida(format!(
                            "{ctx}: campo \"modelo\" excede {MAX_CAMPO_CURTO} caracteres."
                        )));
                    }
                    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                        return Err(Recusa::entrada_invalida(format!(
                            "{ctx}: campo \"modelo\" inválido."
                        )));
                    }
                    t.to_owned()
                }
                _ => {
                    return Err(Recusa::entrada_invalida(format!(
                        "{ctx}: rotina_editar exige campo \"modelo\" (string; use \"\" para limpar e liberar failover)."
                    )));
                }
            };
            let previa_linha = format!("rotina editar --slug {slug} --modelo \"{modelo}\"");
            Ok(OperacaoNormalizada {
                acao,
                alvo: slug.clone(),
                previa_linha,
                carga_item: json!({
                    "acao": "rotina_editar",
                    "slug": slug,
                    "modelo": modelo,
                }),
            })
        }
        "rotina_ligar" | "rotina_pausar" => {
            recusar_campos_extras(obj, &["acao", "slug"], &ctx)?;
            let slug = campo_texto_obrigatorio(obj, "slug", MAX_CAMPO_CURTO, &ctx)?;
            let verbo = if acao == "rotina_ligar" {
                "ligar"
            } else {
                "pausar"
            };
            Ok(OperacaoNormalizada {
                alvo: slug.clone(),
                previa_linha: format!("rotina {verbo} --slug {slug}"),
                carga_item: json!({
                    "acao": acao,
                    "slug": slug,
                }),
                acao,
            })
        }
        "rotina_rodar" => {
            recusar_campos_extras(obj, &["acao", "slug", "item"], &ctx)?;
            let slug = campo_texto_opcional(obj, "slug", MAX_CAMPO_CURTO, &ctx)?;
            let item = campo_texto_opcional(obj, "item", MAX_CAMPO_CURTO, &ctx)?;
            match (slug, item) {
                (Some(s), None) => Ok(OperacaoNormalizada {
                    acao,
                    alvo: s.clone(),
                    previa_linha: format!("rotina rodar --slug {s}"),
                    carga_item: json!({ "acao": "rotina_rodar", "slug": s }),
                }),
                (None, Some(it)) => Ok(OperacaoNormalizada {
                    acao,
                    alvo: it.clone(),
                    previa_linha: format!("rotina rodar --item {it}"),
                    carga_item: json!({ "acao": "rotina_rodar", "item": it }),
                }),
                _ => Err(Recusa::entrada_invalida(format!(
                    "{ctx}: rotina_rodar exige \"slug\" ou \"item\" (exatamente um)."
                ))),
            }
        }
        "scripts_chaves" => {
            recusar_campos_extras(obj, &["acao", "item", "chaves"], &ctx)?;
            let item = campo_texto_obrigatorio(obj, "item", MAX_CAMPO_CURTO, &ctx)?;
            let chaves = campo_lista_texto(obj, "chaves", MAX_LISTA_CURTA, MAX_CAMPO_CURTO, &ctx)?;
            if chaves.is_empty() {
                return Err(Recusa::entrada_invalida(format!(
                    "{ctx}: scripts_chaves exige ao menos um nome em \"chaves\"."
                )));
            }
            for c in &chaves {
                if c.contains(',') || c.contains('=') {
                    return Err(Recusa::entrada_invalida(format!(
                        "{ctx}: informe apenas nomes de chaves do Cofre em \"chaves\" (sem '=' ou ',')."
                    )));
                }
            }
            let lista = chaves.join(",");
            Ok(OperacaoNormalizada {
                acao,
                alvo: item.clone(),
                previa_linha: format!("scripts chaves --item {item} --chaves {lista}"),
                carga_item: json!({
                    "acao": "scripts_chaves",
                    "item": item,
                    "chaves": chaves,
                }),
            })
        }
        "scripts_env" => {
            recusar_campos_extras(obj, &["acao", "item", "env", "remover"], &ctx)?;
            let item = campo_texto_obrigatorio(obj, "item", MAX_CAMPO_CURTO, &ctx)?;
            let env = campo_lista_texto(obj, "env", MAX_LISTA_CURTA, MAX_ENV_ITEM_CHARS, &ctx)?;
            let remover =
                campo_lista_texto(obj, "remover", MAX_LISTA_CURTA, MAX_CAMPO_CURTO, &ctx)?;
            if env.is_empty() && remover.is_empty() {
                return Err(Recusa::entrada_invalida(format!(
                    "{ctx}: scripts_env exige \"env\" e/ou \"remover\"."
                )));
            }
            for par in &env {
                if !par.contains('=') || par.contains(',') {
                    return Err(Recusa::entrada_invalida(format!(
                        "{ctx}: cada entrada de \"env\" deve estar no formato NOME=valor (sem vírgula)."
                    )));
                }
            }
            let mut partes = vec![format!("scripts env --item {item}")];
            if !env.is_empty() {
                partes.push(format!("--env {}", env.join(",")));
            }
            if !remover.is_empty() {
                partes.push(format!("--remover {}", remover.join(",")));
            }
            Ok(OperacaoNormalizada {
                acao,
                alvo: item.clone(),
                previa_linha: partes.join(" "),
                carga_item: json!({
                    "acao": "scripts_env",
                    "item": item,
                    "env": env,
                    "remover": remover,
                }),
            })
        }
        "scripts_rodar" => {
            recusar_campos_extras(obj, &["acao", "item"], &ctx)?;
            let item = campo_texto_obrigatorio(obj, "item", MAX_CAMPO_CURTO, &ctx)?;
            Ok(OperacaoNormalizada {
                acao,
                alvo: item.clone(),
                previa_linha: format!("scripts rodar --item {item}"),
                carga_item: json!({ "acao": "scripts_rodar", "item": item }),
            })
        }
        "app_tarefas_ligar" | "app_tarefas_desligar" => {
            recusar_campos_extras(obj, &["acao", "app", "tarefa"], &ctx)?;
            let app = campo_texto_obrigatorio(obj, "app", MAX_APP_CHARS, &ctx)?;
            let tarefa = campo_texto_opcional(obj, "tarefa", MAX_CAMPO_CURTO, &ctx)?;
            let verbo = if acao == "app_tarefas_ligar" {
                "ligar"
            } else {
                "desligar"
            };
            let previa_linha = match &tarefa {
                Some(t) => format!("app tarefas {verbo} --app {app} --tarefa {t}"),
                None => format!("app tarefas {verbo} --app {app}"),
            };
            let alvo = match &tarefa {
                Some(t) => format!("{app}:{t}"),
                None => app.clone(),
            };
            Ok(OperacaoNormalizada {
                alvo,
                previa_linha,
                carga_item: json!({
                    "acao": acao,
                    "app": app,
                    "tarefa": tarefa,
                }),
                acao,
            })
        }
        "lote_virar" => {
            recusar_campos_extras(obj, &["acao", "lote", "itens"], &ctx)?;
            let lote = obj
                .get("lote")
                .and_then(Value::as_i64)
                .filter(|n| (0..=3).contains(n))
                .ok_or_else(|| {
                    Recusa::entrada_invalida(format!("{ctx}: lote_virar exige \"lote\" de 0 a 3."))
                })?;
            let itens =
                campo_lista_texto(obj, "itens", MAX_LISTA_ITENS_LOTE, MAX_CAMPO_CURTO, &ctx)?;
            let previa_linha = if itens.is_empty() {
                format!("lote virar --lote {lote}")
            } else {
                format!("lote virar --lote {lote} --item {}", itens.join(","))
            };
            Ok(OperacaoNormalizada {
                acao,
                alvo: format!("lote:{lote}"),
                previa_linha,
                carga_item: json!({
                    "acao": "lote_virar",
                    "lote": lote,
                    "itens": itens,
                }),
            })
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "{ctx}: ação desconhecida \"{outro}\"."
        ))),
    }
}

fn normalizar_lote(args: &Value) -> Result<(String, Option<String>, Vec<OperacaoNormalizada>), Recusa> {
    let Some(obj) = args.as_object() else {
        return Err(Recusa::entrada_invalida(
            "Argumentos de operar_propor devem ser um objeto JSON.",
        ));
    };
    recusar_campos_extras(obj, &["titulo", "motivo", "operacoes"], "operar_propor")?;
    let titulo = campo_texto_obrigatorio(obj, "titulo", MAX_TITULO_CHARS, "operar_propor")?;
    let motivo = match obj.get("motivo") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else if t.chars().count() > MAX_MOTIVO_CHARS {
                return Err(Recusa::entrada_invalida(format!(
                    "operar_propor: campo \"motivo\" excede {MAX_MOTIVO_CHARS} caracteres."
                )));
            } else {
                Some(t.replace('\r', ""))
            }
        }
        _ => {
            return Err(Recusa::entrada_invalida(
                "operar_propor: campo \"motivo\" deve ser texto.",
            ));
        }
    };
    let Some(arr) = obj.get("operacoes").and_then(Value::as_array) else {
        return Err(Recusa::entrada_invalida(
            "operar_propor: campo \"operacoes\" obrigatório (lista com 1 a 25 operações).",
        ));
    };
    if arr.is_empty() || arr.len() > MAX_OPERACOES_LOTE {
        return Err(Recusa::entrada_invalida(format!(
            "operar_propor: informe de 1 a {MAX_OPERACOES_LOTE} operações por pedido."
        )));
    }
    let mut ops = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        ops.push(normalizar_operacao(item, idx + 1)?);
    }
    Ok((titulo, motivo, ops))
}

fn montar_previa(motivo: Option<&str>, ops: &[OperacaoNormalizada]) -> String {
    let mut linhas = Vec::with_capacity(ops.len() + 2);
    if let Some(m) = motivo {
        linhas.push(format!("# {m}"));
    }
    for (idx, op) in ops.iter().enumerate() {
        if ops.len() == 1 {
            linhas.push(op.previa_linha.clone());
        } else {
            linhas.push(format!("{}. {}", idx + 1, op.previa_linha));
        }
    }
    linhas.join("\n")
}

async fn executar_uma_operacao(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    op: &OperacaoNormalizada,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let c = &op.carga_item;
    match op.acao.as_str() {
        "rotina_editar" => {
            let dados = json!({
                "slug": c["slug"],
                "modelo": c["modelo"],
            });
            crate::operador_agenda::rotina_editar(srv, p, &dados, ensaiar).await
        }
        "rotina_ligar" | "rotina_pausar" => {
            let slug = c["slug"].as_str().unwrap_or("");
            crate::operador_local::rotina_alternar(
                srv,
                p,
                slug,
                op.acao == "rotina_ligar",
                ensaiar,
            )
            .await
        }
        "rotina_rodar" => {
            let mut dados = Map::new();
            if let Some(s) = c.get("slug").and_then(Value::as_str) {
                dados.insert("slug".to_owned(), Value::String(s.to_owned()));
            }
            if let Some(it) = c.get("item").and_then(Value::as_str) {
                dados.insert("item".to_owned(), Value::String(it.to_owned()));
            }
            crate::operador_local::rodar_item(srv, p, "rotina", &Value::Object(dados), ensaiar)
                .await
        }
        "scripts_chaves" => {
            let chaves = c["chaves"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let dados = json!({
                "item": c["item"],
                "chaves": chaves,
            });
            crate::operador_agenda::scripts_chaves(srv, &p.pessoa, &dados, ensaiar).await
        }
        "scripts_env" => {
            let mut dados = Map::new();
            dados.insert("item".to_owned(), c["item"].clone());
            if let Some(arr) = c.get("env").and_then(Value::as_array)
                && !arr.is_empty()
            {
                let s = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",");
                dados.insert("env".to_owned(), Value::String(s));
            }
            if let Some(arr) = c.get("remover").and_then(Value::as_array)
                && !arr.is_empty()
            {
                let s = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",");
                dados.insert("remover".to_owned(), Value::String(s));
            }
            crate::operador_agenda::scripts_env(srv, &p.pessoa, &Value::Object(dados), ensaiar)
                .await
        }
        "scripts_rodar" => {
            let dados = json!({ "item": c["item"] });
            crate::operador_local::rodar_item(srv, p, "scripts", &dados, ensaiar).await
        }
        "app_tarefas_ligar" | "app_tarefas_desligar" => {
            let mut dados = Map::new();
            dados.insert(
                "operacao".to_owned(),
                Value::String(
                    if op.acao == "app_tarefas_ligar" {
                        "ligar"
                    } else {
                        "desligar"
                    }
                    .to_owned(),
                ),
            );
            dados.insert("app".to_owned(), c["app"].clone());
            if let Some(t) = c.get("tarefa").and_then(Value::as_str) {
                dados.insert("tarefa".to_owned(), Value::String(t.to_owned()));
            }
            crate::operador_local::app_tarefas(srv, p, &Value::Object(dados), ensaiar).await
        }
        "lote_virar" => {
            let mut dados = Map::new();
            dados.insert("lote".to_owned(), c["lote"].clone());
            if let Some(arr) = c.get("itens").and_then(Value::as_array)
                && !arr.is_empty()
            {
                let s = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",");
                dados.insert("item".to_owned(), Value::String(s));
            }
            crate::operador_agenda::lote_virar(srv, &p.pessoa, &Value::Object(dados), ensaiar).await
        }
        outro => Err(ErroApi::invalido(&format!(
            "Ação de operar_propor desconhecida: {outro}."
        ))),
    }
}

/// Pré-valida (com `ensaiar = true`) todas as operações antes de criar o card `ac_*`.
/// Para `rotina_rodar` / `scripts_rodar`, se houver operação anterior no mesmo lote que prepara o
/// item (ex.: `scripts_chaves` + `rotina_ligar` + `rotina_rodar`), um conflito `409` transitório
/// no ensaio é tolerado; `400`/`403`/`404` sempre falham imediatamente.
async fn prevalidar_lote(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    ops: &[OperacaoNormalizada],
) -> Result<(), Recusa> {
    let mut houve_preparo = false;
    for (idx, op) in ops.iter().enumerate() {
        match executar_uma_operacao(srv, p, op, true).await {
            Ok(_) => {}
            Err(e)
                if matches!(op.acao.as_str(), "rotina_rodar" | "scripts_rodar")
                    && e.status == 409
                    && houve_preparo => {}
            Err(e) => {
                return Err(Recusa::nova(
                    e.status,
                    format!(
                        "Pré-validação falhou na operação #{}/{} ({}): {} — {}",
                        idx + 1,
                        ops.len(),
                        op.previa_linha,
                        e.codigo,
                        e.mensagem
                    ),
                ));
            }
        }
        if matches!(
            op.acao.as_str(),
            "rotina_ligar" | "scripts_chaves" | "scripts_env" | "lote_virar"
        ) {
            houve_preparo = true;
        }
    }
    Ok(())
}

/// Executa o lote aprovado pela pessoa administradora em `POST /api/v1/por-ti/envios/ac_.../responder`.
pub(crate) async fn executar_mutacao_admin_chat(
    srv: &Arc<Srv>,
    chamador: &ChamadorAdminChat,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    if acao != "lote" {
        return Err(Recusa::entrada_invalida(format!(
            "Ação administrativa de operar inválida: \"{acao}\"."
        )));
    }
    let p = crate::operador_local::exigir_admin_local(srv, &chamador.pessoa)
        .await
        .map_err(erro_para_recusa)?;
    let Some(arr) = carga.get("operacoes").and_then(Value::as_array) else {
        return Err(Recusa::entrada_invalida(
            "Carga de operar sem lista \"operacoes\".",
        ));
    };
    if arr.is_empty() || arr.len() > MAX_OPERACOES_LOTE {
        return Err(Recusa::entrada_invalida(
            "Carga de operar com quantidade inválida de operações.",
        ));
    }
    let mut ops = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        ops.push(normalizar_operacao(item, idx + 1)?);
    }

    let total = ops.len();
    let mut itens_res = Vec::with_capacity(total);
    let mut linhas_resumo = Vec::with_capacity(total);

    for (idx, op) in ops.iter().enumerate() {
        match executar_uma_operacao(srv, &p, op, false).await {
            Ok(saida) => {
                linhas_resumo.push(op.previa_linha.clone());
                itens_res.push(json!({
                    "indice": idx + 1,
                    "acao": op.acao,
                    "alvo": op.alvo,
                    "comando": op.previa_linha,
                    "ok": true,
                    "resultado": saida,
                }));
            }
            Err(e) => {
                let s2 = Arc::clone(srv);
                let por = chamador.pessoa.clone();
                let cmd_falha = op.previa_linha.clone();
                let cod = e.codigo.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    s2.banco.auditar(json!({
                        "tipo": "operar_propor.erro",
                        "por": por,
                        "passo": idx + 1,
                        "total": total,
                        "comando": cmd_falha,
                        "codigo": cod,
                    }));
                })
                .await;
                return Err(Recusa::nova(
                    e.status,
                    format!(
                        "Falhou na operação {}/{total} ({}): {} — {} ({} anterior(es) já aplicada(s)).",
                        idx + 1,
                        op.previa_linha,
                        e.codigo,
                        e.mensagem,
                        idx
                    ),
                ));
            }
        }
    }

    let s2 = Arc::clone(srv);
    let por = chamador.pessoa.clone();
    let conversa_id = chamador.conversa_id;
    let resumo_cmds = linhas_resumo.join("; ");
    let _ = tokio::task::spawn_blocking(move || {
        s2.banco.auditar(json!({
            "tipo": "operar_propor.executado",
            "por": por,
            "conversa_id": conversa_id,
            "total": total,
        }));
    })
    .await;

    Ok(json!({
        "ok": true,
        "total": total,
        "executadas": total,
        "resumo": format!("{total}/{total} operação(ões) executada(s): {resumo_cmds}"),
        "itens": itens_res,
    }))
}

/// Porta MCP de `orq_operar_propor` / `orq.operar.propor`.
pub struct PortaOperarProporMcp {
    pub vinculo: VinculoSrv,
}

impl PortaFerramentaMcp for PortaOperarProporMcp {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let srv = self
                .vinculo
                .get()
                .and_then(std::sync::Weak::upgrade)
                .ok_or_else(|| {
                    Recusa::indisponivel(
                        "Servidor ainda não conectado ao módulo de propostas do operador.",
                    )
                })?;
            let chamador =
                crate::admin_chat::verificar_chamador_operar_propor(&srv, ctx).await?;
            let (titulo, motivo, ops) = normalizar_lote(&args)?;
            let p = crate::operador_local::exigir_admin_local(&srv, &chamador.pessoa)
                .await
                .map_err(erro_para_recusa)?;
            prevalidar_lote(&srv, &p, &ops).await?;

            let previa = montar_previa(motivo.as_deref(), &ops);
            let operacoes_json: Vec<Value> = ops.iter().map(|o| o.carga_item.clone()).collect();
            let params_sanitizados = json!({
                "total_operacoes": ops.len(),
                "motivo": motivo,
                "comandos": ops.iter().map(|o| o.previa_linha.clone()).collect::<Vec<_>>(),
            });
            let carga = json!({
                "titulo": titulo,
                "motivo": motivo,
                "operacoes": operacoes_json,
            });
            let saida = crate::admin_chat::despachar_mutacao_operar(
                &srv,
                &chamador,
                &titulo,
                &previa,
                &params_sanitizados,
                &carga,
            )
            .await?;

            Ok(serde_json::to_string_pretty(&saida).unwrap_or_else(|_| "{}".to_owned()))
        })
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn normalizar_lote_aceita_casos_reais_e_monta_previa_limpa() {
        let args = json!({
            "titulo": "Restaurar chaves_refs e religar so-vigia-saude",
            "motivo": "Bug zerou chaves_refs_json em 01/01",
            "operacoes": [
                {
                    "acao": "scripts_chaves",
                    "item": "migrs_4f773d99a8130f85faa960c1",
                    "chaves": ["PAINEL_LEITURA_CLIENT_ID", "PAINEL_LEITURA_CLIENT_SECRET"]
                },
                { "acao": "rotina_ligar", "slug": "so-vigia-saude" },
                { "acao": "rotina_rodar", "slug": "so-vigia-saude" },
                { "acao": "rotina_editar", "slug": "muse-vigia-cartoes-e-fila", "modelo": "" },
                { "acao": "app_tarefas_desligar", "app": "artex", "tarefa": "backup" }
            ]
        });
        let (titulo, motivo, ops) = normalizar_lote(&args).unwrap();
        assert_eq!(titulo, "Restaurar chaves_refs e religar so-vigia-saude");
        assert_eq!(motivo.as_deref(), Some("Bug zerou chaves_refs_json em 01/01"));
        assert_eq!(ops.len(), 5);
        let previa = montar_previa(motivo.as_deref(), &ops);
        assert!(previa.contains("1. scripts chaves --item migrs_4f773d99a8130f85faa960c1 --chaves PAINEL_LEITURA_CLIENT_ID,PAINEL_LEITURA_CLIENT_SECRET"));
        assert!(previa.contains("4. rotina editar --slug muse-vigia-cartoes-e-fila --modelo \"\""));
        assert!(previa.contains("5. app tarefas desligar --app artex --tarefa backup"));
    }

    #[test]
    fn normalizar_lote_rejeita_prompt_em_rotina_editar_e_chaves_com_valor() {
        let com_prompt = json!({
            "titulo": "Tentar editar prompt",
            "operacoes": [{ "acao": "rotina_editar", "slug": "x", "modelo": "", "prompt": "malicioso" }]
        });
        assert!(normalizar_lote(&com_prompt).is_err());

        let com_igual = json!({
            "titulo": "Chave com segredo inline",
            "operacoes": [{ "acao": "scripts_chaves", "item": "migrs_1", "chaves": ["GH_TOKEN=ghp_123"] }]
        });
        assert!(normalizar_lote(&com_igual).is_err());

        let vazio = json!({ "titulo": "Vazio", "operacoes": [] });
        assert!(normalizar_lote(&vazio).is_err());
    }
}
