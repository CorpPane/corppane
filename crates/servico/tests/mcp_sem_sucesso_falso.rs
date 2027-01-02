//! O MCP `orq_*` nunca responde sucesso sem efeito.
//!
//! Até aqui o despacho genérico respondia `{"ok":true,"ferramenta":…}` para toda ferramenta sem
//! ramo (`usar`, `mandar`, `abrir`, `entregar`…): o agente achava que tinha agido. Este teste
//! percorre **todas** as ferramentas que o `tools/list` anuncia, com `{}` e com cada valor do
//! `enum` de `acao` do esquema dela, e exige:
//!
//! 1. sucesso só em (ferramenta, ação) declarada em `LIGADAS`, onde há domínio de verdade;
//! 2. nenhuma resposta com a forma do sucesso falso (só `ok`/`ferramenta`/`conversa_id`/`acao`);
//! 3. as ferramentas e ações sem domínio, chamadas com argumentos válidos, devolvem erro com
//!    `ferramenta.nao_implementada` e o nome da ferramenta.
//!
//! Ferramenta nova anunciada sem domínio cai no item 3 sem mexer aqui; ferramenta ligada que
//! passa a responder sucesso precisa entrar em `LIGADAS` (de propósito: é a lista do que tem
//! efeito).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use nucleo_mcp::mcp::{CODIGO_NAO_IMPLEMENTADA, ContextoChamadaMcp};
use serde_json::{Map, Value, json};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};

const EMAIL: &str = "ana@exemplo.invalid";

/// (ferramenta canônica, ação) que podem responder sucesso. `"*"` = qualquer ação (serviço
/// dedicado com validação própria, ou ferramenta sem `acao`); `""` = chamada sem `acao`.
const LIGADAS: &[(&str, &str)] = &[
    ("atualizar", "*"),
    // Leo (b9ca62bb): as regras do agente vêm embutidas pela `orq_regras`, que só lê.
    ("regras", "*"),
    ("equipe", "*"),
    ("conversas", "*"),
    ("conectores", "*"),
    ("usar", "*"),
    ("codigo", "*"),
    ("entregar", "*"),
    ("computador", "*"),
    //  C3/C7: conversa entre agentes, memória por ação e wiki por ação vão ao domínio.
    ("mandar", "*"),
    ("abrir", "*"),
    ("falar", "*"),
    ("perguntar", "*"),
    ("ler", "*"),
    ("parar", "*"),
    ("memoria", ""),
    ("memoria", "buscar"),
    ("memoria", "abrir"),
    ("memoria", "salvar"),
    ("drive", ""),
    ("drive", "listar"),
    ("wiki", ""),
    ("wiki", "projetos"),
    ("wiki", "ler"),
    ("wiki", "buscar"),
    ("wiki", "escrever"),
    ("wiki", "grafo"),
    ("wiki", "lint"),
    // : ingestão em 2 passos e fila de Revisão (`nucleo_wiki_agente.rs`).
    ("wiki", "revisoes"),
    ("wiki", "revisar"),
    ("wiki", "salvar_pagina"),
    ("wiki", "apagar_pagina"),
    ("wiki", "adicionar_fonte"),
    ("wiki", "capturar_url"),
    ("wiki", "revarrer"),
    ("wiki", "ingerir"),
    ("wiki", "ingestao_atualizar"),
    ("wiki", "criar_revisao"),
    ("wiki", "resolver_revisao"),
    ("agendar", "*"),
    ("rotinas", ""),
    ("rotinas", "listar"),
    ("rotinas", "historico"),
    ("rotinas", "propor"),
    ("fiscal_subidas", ""),
    ("fiscal_subidas", "diagnosticar"),
    ("fiscal_subidas", "provar_git"),
    ("fiscal_subidas", "cobrar"),
    ("fiscal_subidas", "propor_acao"),
    ("chrome", "*"),
    ("nuvem", "*"),
    ("desktop", "estado"),
    ("desktop", "rodar"),
    ("desktop", "arquivos"),
    ("desktop", "sessoes"),
    ("desktop", "tarefa"),
    ("desktop", "cancelar"),
    ("desktop", "ler_sessao"),
    ("servidores_listar", "*"),
    ("servidor_sondar", "*"),
    ("servidor_executar", "*"),
    ("servidor_tarefa", "*"),
    ("servidor_arquivos", "*"),
    ("servidor_tunel", "*"),
    ("ideias", "*"),
];

fn ligada(ferramenta: &str, acao: &str) -> bool {
    LIGADAS
        .iter()
        .any(|&(f, a)| f == ferramenta && (a == "*" || a == acao))
}

struct Ambiente {
    _dir: tempfile::TempDir,
    nucleo: Arc<NucleoDominio>,
    ctx: ContextoChamadaMcp,
}

async fn subir() -> Ambiente {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = ConfigNucleoDominio::padrao(dir.path().join("n2"));
    let nucleo = NucleoDominio::abrir(cfg).await.expect("abrir domínio");
    let agora = servico::nucleo::agora_ms();
    let conversa: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv MCP', 'trabalho', 'aberta', 'trabalhando', ?2, ?2) RETURNING id",
    )
    .bind(EMAIL)
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .expect("conversa");
    let ctx = ContextoChamadaMcp {
        email: EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        conversa_id: conversa,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    Ambiente {
        _dir: dir,
        nucleo,
        ctx,
    }
}

/// `(é erro, texto)` de um `tools/call`.
async fn chamar(amb: &Ambiente, nome: &str, args: &Value) -> (bool, String) {
    let pedido = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": nome, "arguments": args }
    });
    let r = amb.nucleo.mcp.atender(&amb.ctx, pedido).await;
    let corpo = r.corpo.unwrap_or(Value::Null);
    if let Some(erro) = corpo.get("error") {
        return (true, erro.to_string());
    }
    let res = &corpo["result"];
    let texto = res["content"][0]["text"].as_str().unwrap_or("").to_owned();
    (res["isError"] == json!(true), texto)
}

/// A forma do sucesso falso de antes: objeto com `ok: true` e nada além de eco.
fn tem_forma_de_sucesso_falso(texto: &str) -> bool {
    let Ok(Value::Object(o)) = serde_json::from_str::<Value>(texto) else {
        return false;
    };
    o.get("ok") == Some(&Value::Bool(true))
        && o.keys()
            .all(|k| matches!(k.as_str(), "ok" | "ferramenta" | "conversa_id" | "acao"))
}

async fn ferramentas_anunciadas(amb: &Ambiente) -> Vec<(String, Vec<String>)> {
    let pedido = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    let r = amb.nucleo.mcp.atender(&amb.ctx, pedido).await;
    let corpo = r.corpo.expect("corpo do tools/list");
    let lista = corpo["result"]["tools"].as_array().expect("tools").clone();
    lista
        .iter()
        .map(|t| {
            let nome = t["name"].as_str().expect("name").to_owned();
            let acoes = t["inputSchema"]["properties"]["acao"]["enum"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            (nome, acoes)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nenhuma_ferramenta_anunciada_responde_sucesso_sem_efeito() {
    let amb = subir().await;
    let anunciadas = ferramentas_anunciadas(&amb).await;
    assert!(
        anunciadas.len() >= 26,
        "tools/list encolheu: {}",
        anunciadas.len()
    );
    let mut falhas = Vec::new();
    for (nome, acoes) in &anunciadas {
        let canonico = nome.strip_prefix("orq_").unwrap_or(nome);
        let mut tentativas: Vec<(String, Value)> = vec![(String::new(), json!({}))];
        for a in acoes {
            tentativas.push((a.clone(), json!({ "acao": a })));
        }
        for (acao, args) in tentativas {
            let (erro, texto) = chamar(&amb, nome, &args).await;
            if tem_forma_de_sucesso_falso(&texto) {
                falhas.push(format!("{nome} {args}: forma de sucesso falso: {texto}"));
            }
            if !erro && !ligada(canonico, &acao) {
                falhas.push(format!(
                    "{nome} {args}: respondeu sucesso sem estar em LIGADAS: {texto}"
                ));
            }
        }
    }
    assert!(falhas.is_empty(), "{}", falhas.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ferramentas_sem_dominio_dizem_que_nada_foi_feito() {
    let amb = subir().await;
    // Argumentos que passam na validação do MCP e chegam ao despacho.
    let casos: Vec<(&str, Value)> = vec![
        ("escopo", json!({ "soltar": true })),
        ("drive", json!({ "acao": "apagar", "caminho": "a.md" })),
        (
            "desktop",
            json!({ "acao": "executar", "funcionario": "x", "pedido": "y" }),
        ),
    ];
    let mut falhas = Vec::new();
    for (ferramenta, args) in casos {
        let nome = format!("orq_{ferramenta}");
        let (erro, texto) = chamar(&amb, &nome, &args).await;
        if !erro || !texto.contains(CODIGO_NAO_IMPLEMENTADA) || !texto.contains(ferramenta) {
            falhas.push(format!("{nome} {args}: erro={erro} {texto}"));
        }
    }
    assert!(falhas.is_empty(), "{}", falhas.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conectores_e_usar_chegam_ao_dominio() {
    let amb = subir().await;
    // `usar` sem conector nem pedido: a recusa é a do domínio, não `nao_implementada`.
    let (erro, texto) = chamar(&amb, "orq_usar", &json!({})).await;
    assert!(erro, "usar vazio deveria recusar: {texto}");
    assert!(!texto.contains(CODIGO_NAO_IMPLEMENTADA), "{texto}");
    assert!(
        texto.contains("ferramenta"),
        "recusa do domínio esperada: {texto}"
    );
    // `conectores` com um conector que não existe: o domínio responde (texto ou recusa), e
    // nunca com a lista crua de antes (`[]`).
    // Sem argumentos: o índice curto, nunca a lista crua de antes.
    let (erro, texto) = chamar(&amb, "orq_conectores", &json!({})).await;
    assert!(!erro, "{texto}");
    assert!(texto.contains("Nenhum conector"), "{texto}");
    let mut args = Map::new();
    args.insert("conector".to_owned(), json!("nao-existe"));
    let (_, texto) = chamar(&amb, "orq_conectores", &Value::Object(args)).await;
    assert!(!texto.contains(CODIGO_NAO_IMPLEMENTADA), "{texto}");
    assert_ne!(
        texto.trim(),
        "[]",
        "conectores ignorou o argumento `conector`"
    );
}

/// F3: `orq.*` dentro do script vai às mesmas ferramentas do MCP (antes: `501` sempre).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codigo_chama_as_ferramentas_do_nucleo() {
    let amb = subir().await;
    let (erro, texto) = chamar(
        &amb,
        "orq_codigo",
        &json!({ "codigo": r#"
            const e = await orq.equipe();
            return (e && typeof e === "object") ? "EQUIPE-OK" : "EQUIPE-" + typeof e;
        "# }),
    )
    .await;
    assert!(!erro, "{texto}");
    assert!(texto.contains("EQUIPE-OK"), "{texto}");

    // Sem domínio no MCP: o script recebe a mesma recusa explícita, nunca sucesso.
    let (erro, texto) = chamar(
        &amb,
        "orq_codigo",
        &json!({ "codigo": r#"
            try { await orq.drive.ler("a.md"); return "FEZ"; }
            catch (e) { return "RECUSOU " + String(e && e.message); }
        "# }),
    )
    .await;
    assert!(!erro, "{texto}");
    assert!(
        texto.contains("RECUSOU") && texto.contains(CODIGO_NAO_IMPLEMENTADA),
        "{texto}"
    );

    // `orq.subida` agora chega ao domínio (entrega inexistente -> recusa do domínio, nunca 501).
    let (erro, texto) = chamar(
        &amb,
        "orq_codigo",
        &json!({ "codigo": r#"
            try { await orq.subida({ entrega: 999999, situacao: "no_ar" }); return "FEZ"; }
            catch (e) { return "RECUSOU " + String(e && e.message); }
        "# }),
    )
    .await;
    assert!(!erro, "{texto}");
    assert!(
        texto.contains("RECUSOU") && !texto.contains(CODIGO_NAO_IMPLEMENTADA),
        "{texto}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subida_e_revisar_chegam_ao_dominio() {
    let amb = subir().await;
    let (erro, texto) = chamar(
        &amb,
        "orq_entregar",
        &json!({
            "produto": "nucleo",
            "repo": "corppane/nucleo",
            "branch": "fix/subida-mcp",
            "sha": "12345678",
            "muda": "Liga orq_subida e orq_revisar no MCP real",
            "alvo": "producao",
            "sobe": "dona"
        }),
    )
    .await;
    assert!(!erro, "orq_entregar falhou: {texto}");
    let v: Value = serde_json::from_str(&texto).expect("json de orq_entregar");
    let entrega_id = v["entrega"].as_i64().unwrap_or(0);
    assert!(entrega_id > 0, "id de entrega ausente: {v}");

    // orq_revisar chega ao domínio (nunca ferramenta.nao_implementada).
    let (erro_rev, texto_rev) = chamar(
        &amb,
        "orq_revisar",
        &json!({
            "entrega": entrega_id,
            "parecer": "aprovado",
            "resumo": "Conferido no teste"
        }),
    )
    .await;
    assert!(
        !texto_rev.contains(CODIGO_NAO_IMPLEMENTADA),
        "orq_revisar devolveu nao_implementada (erro={erro_rev}): {texto_rev}"
    );

    // orq_subida chega ao domínio (nunca ferramenta.nao_implementada).
    let (erro_sub, texto_sub) = chamar(
        &amb,
        "orq_subida",
        &json!({
            "entrega": entrega_id,
            "situacao": "no_ar",
            "resultado": "teste ok"
        }),
    )
    .await;
    assert!(
        !texto_sub.contains(CODIGO_NAO_IMPLEMENTADA),
        "orq_subida devolveu nao_implementada (erro={erro_sub}): {texto_sub}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entregar_chega_ao_dominio_e_persiste_entrega() {
    let amb = subir().await;
    let (erro, texto) = chamar(
        &amb,
        "orq_entregar",
        &json!({
            "produto": "nucleo",
            "repo": "corppane/nucleo",
            "branch": "fix/entregar-mcp",
            "sha": "abcdef12",
            "muda": "Liga orq_entregar no MCP real",
            "alvo": "producao",
            "sobe": "dona"
        }),
    )
    .await;
    assert!(!erro, "orq_entregar falhou: {texto}");
    let v: Value = serde_json::from_str(&texto).expect("json de orq_entregar");
    let entrega_id = v["entrega"].as_i64().unwrap_or(0);
    assert!(entrega_id > 0, "id de entrega ausente: {v}");
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM entregas WHERE email = ?1 AND conversa_id = ?2 AND id = ?3",
    )
    .bind(EMAIL)
    .bind(amb.ctx.conversa_id)
    .bind(entrega_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("contar entregas");
    assert_eq!(total, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn computador_chega_ao_dominio_e_respeita_k07() {
    let amb = subir().await;
    let (erro, texto) = chamar(&amb, "orq_computador", &json!({ "acao": "estado" })).await;
    assert!(!erro, "estado falhou: {texto}");
    assert!(!texto.contains(CODIGO_NAO_IMPLEMENTADA), "{texto}");

    let (erro, texto) = chamar(
        &amb,
        "orq_computador",
        &json!({ "acao": "criar_site", "nome": "Kiwify", "url": "https://kiwify.com.br" }),
    )
    .await;
    assert!(!erro, "criar_site falhou: {texto}");

    let (erro, texto) = chamar(&amb, "orq_computador", &json!({ "acao": "listar_sites" })).await;
    assert!(!erro, "listar_sites falhou: {texto}");
    assert!(texto.contains("kiwify"), "site não apareceu: {texto}");

    let (erro, texto) = chamar(
        &amb,
        "orq_computador",
        &json!({ "acao": "importar_cookies", "site": "kiwify" }),
    )
    .await;
    assert!(erro, "importar_cookies deveria recusar (K07): {texto}");
    assert!(texto.contains("K07"), "mensagem K07 esperada: {texto}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fiscal_subidas_cobrar_propor_acao_e_provar_git_chegam_ao_dominio() {
    let amb = subir().await;

    // diagnosticar deve apontar para orq_fiscal_subidas({ acao: "provar_git" }) em comando_git.
    let (erro, texto) = chamar(
        &amb,
        "orq_fiscal_subidas",
        &json!({ "acao": "diagnosticar" }),
    )
    .await;
    assert!(!erro, "diagnosticar falhou: {texto}");
    assert!(
        texto.contains("provar_git"),
        "comando_git deve indicar provar_git: {texto}"
    );

    // provar_git sem entregas abertas retorna JSON limpo sem erro de banco.
    let (erro, texto) = chamar(
        &amb,
        "orq_fiscal_subidas",
        &json!({ "acao": "provar_git" }),
    )
    .await;
    assert!(!erro, "provar_git falhou: {texto}");
    assert!(!texto.contains(CODIGO_NAO_IMPLEMENTADA), "{texto}");
    assert!(
        texto.contains("nenhuma entrega aberta"),
        "esperado resumo sem entregas abertas: {texto}"
    );

    // cobrar chega ao domínio (recusa de validação por falta de mensagem/alvo, nunca nao_implementada).
    let (erro, texto) = chamar(&amb, "orq_fiscal_subidas", &json!({ "acao": "cobrar" })).await;
    assert!(erro, "cobrar vazio deveria recusar: {texto}");
    assert!(
        !texto.contains(CODIGO_NAO_IMPLEMENTADA),
        "cobrar não pode retornar nao_implementada: {texto}"
    );

    // propor_acao chega ao domínio (recusa por não ser conversa @fiscal-subidas, nunca nao_implementada).
    let (erro, texto) = chamar(
        &amb,
        "orq_fiscal_subidas",
        &json!({
            "acao": "propor_acao",
            "pergunta": "Voltar entrega #1 pra fila?",
            "acoes": [{ "acao": "voltar", "entregas": [1] }]
        }),
    )
    .await;
    assert!(erro, "propor_acao fora de @fiscal-subidas deveria recusar: {texto}");
    assert!(
        !texto.contains(CODIGO_NAO_IMPLEMENTADA),
        "propor_acao não pode retornar nao_implementada: {texto}"
    );
    assert!(
        texto.contains("@fiscal-subidas"),
        "esperada recusa de domínio @fiscal-subidas: {texto}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codigo_rotinas_pausar_ligar_retomar_e_agenda_funcionam_de_ponta_a_ponta() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO rotinas_so ( \
            email, slug, nome, descricao, grupo, modo, cron, fuso, ligada, teto_min, \
            cwd, comando, gate_cmd, prompt, executar_em, no_desktop_slug, area_trabalho, \
            aprov_em, aprov_por, criado_em, atualizado_em \
         ) VALUES ( \
            ?1, 'rot-cm-teste', 'Rotina Code Mode', '', '', 'agente', '0 9 * * *', 'UTC', \
            1, 30, '', '', '', 'Checar rotina', 'vps', '', 'trabalho', ?2, ?1, ?2, ?2 \
         )",
    )
    .bind(EMAIL)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir rotina");

    let (erro, texto) = chamar(
        &amb,
        "orq_codigo",
        &json!({ "codigo": r#"
            const p1 = await orq.rotinas.pausar("rot-cm-teste");
            const l1 = await orq.rotinas.ligar("rot-cm-teste");
            const p2 = await orq.rotinas.pausar("rot-cm-teste");
            const r1 = await orq.rotinas.retomar("rot-cm-teste");
            const ag = await orq.rotinas.agenda({ slug: "rot-cm-teste", cron: "30 10 * * *" });
            return {
                p1: p1.ligada,
                l1: l1.ligada,
                p2: p2.ligada,
                r1: r1.ligada,
                cron: ag.cron,
            };
        "# }),
    )
    .await;
    assert!(!erro, "orq_codigo rotinas falhou: {texto}");
    let v: Value = serde_json::from_str(&texto).expect("json retorno orq_codigo");
    assert_eq!(v["p1"], json!(false), "{texto}");
    assert_eq!(v["l1"], json!(true), "{texto}");
    assert_eq!(v["p2"], json!(false), "{texto}");
    assert_eq!(v["r1"], json!(true), "{texto}");
    assert_eq!(v["cron"], json!("30 10 * * *"), "{texto}");

    // Chamada direta MCP com `acao: "ligar"` e `acao: "editar"` também chega ao domínio.
    let (erro_ed, texto_ed) = chamar(
        &amb,
        "orq_rotinas",
        &json!({ "acao": "editar", "slug": "rot-cm-teste", "cron": "15 11 * * *" }),
    )
    .await;
    assert!(!erro_ed, "orq_rotinas editar falhou: {texto_ed}");
    let (erro_lg, texto_lg) = chamar(
        &amb,
        "orq_rotinas",
        &json!({ "acao": "ligar", "slug": "rot-cm-teste" }),
    )
    .await;
    assert!(!erro_lg, "orq_rotinas ligar falhou: {texto_lg}");
}
