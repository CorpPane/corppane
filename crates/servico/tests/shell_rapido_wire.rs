//! Teste de integração ponta a ponta do Shell Rápido (F1+F2) ligado ao `NucleoDominio`,
//! ao `ServidorMcp` (`orq_shell_executar`, `orq_shell_lote`, `orq_shell_sessao`) e às métricas.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

use nucleo_mcp::mcp::ContextoChamadaMcp;
use nucleo_regras::regras::AreaDefinicao;
use nucleo_shell_rapido::web::semear_cache_para_teste;
use serde_json::{Value, json};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};

/// Permissões do nó para o shell rápido no teste.
#[derive(Clone, Copy, Default)]
struct Liga {
    ligado: bool,
    externos: bool,
    rede: bool,
    escrita: bool,
}

const LIGADO_SO_INTERNOS: Liga = Liga {
    ligado: true,
    externos: false,
    rede: false,
    escrita: false,
};

const SEGREDO_B: &str = "SEGREDO_DA_AREA_B_51e0";

async fn abrir_dominio_teste(
    ligado: bool,
) -> (
    tempfile::TempDir,
    std::sync::Arc<NucleoDominio>,
    std::path::PathBuf,
) {
    abrir_dominio_com(Liga {
        ligado,
        // O teste antigo usa `fetch` (rede) com cache semeado; o resto continua fechado.
        rede: ligado,
        ..Liga::default()
    })
    .await
}

/// Duas áreas: `trabalho` (Leo é membro) e `outra` (só a Ana). Conversa 77 do Leo na
/// `trabalho`; conversa 78 do Leo marcada na `outra` (sem acesso).
async fn abrir_dominio_com(
    liga: Liga,
) -> (
    tempfile::TempDir,
    std::sync::Arc<NucleoDominio>,
    std::path::PathBuf,
) {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("area-trabalho");
    let outra = dir.path().join("area-outra");
    fs::create_dir_all(&outra).unwrap();
    fs::write(outra.join("segredo.txt"), SEGREDO_B).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("src/app.rs"),
        "pub struct Motor;\npub fn iniciar() -> i32 {\n    42\n}\nfn aux() {}\n",
    )
    .unwrap();
    fs::write(dir.path().join("fora.txt"), "SEGREDO_FORA_DA_AREA").unwrap();

    let mut cfg = ConfigNucleoDominio::padrao(dir.path().join("dados"));
    cfg.shell_rapido_ligado = liga.ligado;
    cfg.shell_rapido_comandos_externos = liga.externos;
    cfg.shell_rapido_rede = liga.rede;
    cfg.shell_rapido_escrita = liga.escrita;
    cfg.areas = vec![
        AreaDefinicao {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            caminho: ws.to_string_lossy().into_owned(),
            membros: vec!["leo@exemplo.com".to_owned()],
        },
        AreaDefinicao {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            caminho: outra.to_string_lossy().into_owned(),
            membros: vec!["ana@exemplo.com".to_owned()],
        },
    ];
    let dom = NucleoDominio::abrir(cfg).await.unwrap();

    // Cria conversa de posse do titular para passar pelo ValidadorConversaSql (fail-closed)
    sqlx::query(
        "INSERT INTO conversas (id, email, titulo, area, area_trabalho, situacao, criado_em, atualizado_em) \
         VALUES (77, 'leo@exemplo.com', 'Teste Shell', 'trabalho', 'trabalho', 'trabalhando', 1, 1), \
                (78, 'leo@exemplo.com', 'Na outra', 'outra', 'outra', 'trabalhando', 1, 1)",
    )
    .execute(dom.pool_nucleo())
    .await
    .unwrap();

    (dir, dom, ws)
}

fn ctx_leo() -> ContextoChamadaMcp {
    ctx_conversa(77)
}

fn ctx_conversa(conversa_id: i64) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "leo@exemplo.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id,
        funcionario_id: 1,
        externo: None,
        ferramentas_permitidas: None,
    }
}

async fn chamar_mcp(dom: &NucleoDominio, nome: &str, args: Value) -> Value {
    chamar_mcp_em(dom, 77, nome, args).await
}

/// Resposta inteira (`result` ou `error`) de uma chamada na conversa dada.
async fn chamar_bruto(dom: &NucleoDominio, conversa: i64, nome: &str, args: Value) -> Value {
    dom.mcp
        .atender(
            &ctx_conversa(conversa),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": nome, "arguments": args }
            }),
        )
        .await
        .corpo
        .unwrap()
}

async fn chamar_mcp_em(dom: &NucleoDominio, conversa: i64, nome: &str, args: Value) -> Value {
    dom.mcp
        .atender(
            &ctx_conversa(conversa),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": nome, "arguments": args }
            }),
        )
        .await
        .corpo
        .unwrap()["result"]
        .clone()
}

#[tokio::test]
async fn nucleo_expoe_3_ferramentas_shell_rapido_executa_lote_fetch_e_atualiza_metricas() {
    let (_dir, dom, _ws) = abrir_dominio_teste(true).await;

    // 1. tools/list traz as 3 ferramentas sem anyOf/oneOf
    let lista = dom
        .mcp
        .atender(
            &ctx_leo(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
        )
        .await
        .corpo
        .unwrap();
    let tools = lista["result"]["tools"].as_array().unwrap();
    let nomes: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(nomes.contains(&"orq_shell_executar"));
    assert!(nomes.contains(&"orq_shell_lote"));
    assert!(nomes.contains(&"orq_shell_sessao"));

    // 2. Execução zero-spawn (outline + slice) dentro da área
    let r_run = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "outline src/app.rs" }),
    )
    .await;
    assert_ne!(r_run["isError"], true, "{r_run:?}");
    let txt_run = r_run["content"][0]["text"].as_str().unwrap();
    assert!(txt_run.contains("L1: pub struct Motor;"));
    assert!(txt_run.contains("L2: pub fn iniciar()"));

    // 3. Cerca de workspace bloqueia escape `../fora.txt`
    let r_escape = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "cat ../fora.txt" }),
    )
    .await;
    let txt_esc = r_escape["content"][0]["text"].as_str().unwrap();
    assert!(!txt_esc.contains("SEGREDO_FORA_DA_AREA"));

    // 4. Lote DAG (`orq_shell_lote`) com `$OUT_a`
    let r_lote = chamar_mcp(
        &dom,
        "orq_shell_lote",
        json!({
            "jobs": [
                { "id": "a", "cmd": "fd -t f -e rs" },
                { "id": "b", "cmd": "echo achei=$OUT_a", "after": ["a"] }
            ]
        }),
    )
    .await;
    assert_ne!(r_lote["isError"], true, "{r_lote:?}");
    let txt_lote = r_lote["content"][0]["text"].as_str().unwrap();
    assert!(txt_lote.contains("achei=src/app.rs"));

    // 5. `fetch` bloqueia SSRF em 127.0.0.1 e atende drill-down em cache
    let r_ssrf = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "fetch http://127.0.0.1:8080/admin" }),
    )
    .await;
    let txt_ssrf = r_ssrf["content"][0]["text"].as_str().unwrap();
    assert!(txt_ssrf.contains("exit=1") || r_ssrf["isError"] == true);

    semear_cache_para_teste(
        dom.shell_rapido.cache_web(),
        "https://docs.example.com/corppane",
        "text/html",
        "<h1>CorpPane</h1><h2>Motor</h2><p>Sem unsafe e com rustls.</p>",
    );
    let r_fetch = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "fetch --section Motor https://docs.example.com/corppane" }),
    )
    .await;
    assert_ne!(r_fetch["isError"], true, "{r_fetch:?}");
    let txt_fetch = r_fetch["content"][0]["text"].as_str().unwrap();
    assert!(txt_fetch.contains("Sem unsafe e com rustls."));
    assert!(txt_fetch.contains("<conteudo-web"));

    // 6. Métricas de economia contabilizam chamadas, lote e cache hit
    let met = dom.shell_rapido.resumo_metricas();
    assert!(met.chamadas_run >= 3);
    assert_eq!(met.chamadas_lote, 1);
    assert_eq!(met.comandos_no_lote, 2);
    assert!(met.builtins_sem_spawn >= 4);
    assert_eq!(met.fetch_cache_hits, 1);
    assert!(met.turnos_economizados_est >= 2);
}

/// Dúvida: sem ligar, o catálogo MCP não traz as ferramentas `shell_*`, a chamada direta
/// é recusada e nada é executado nem lido da área.
#[tokio::test]
async fn desligado_por_padrao_some_do_catalogo_e_recusa_a_chamada() {
    let (_dir, dom, _ws) = abrir_dominio_teste(false).await;
    let lista = dom
        .mcp
        .atender(
            &ctx_leo(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
        )
        .await
        .corpo
        .unwrap();
    let tools = lista["result"]["tools"].as_array().unwrap();
    let com_shell: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .filter(|n| n.contains("shell"))
        .collect();
    assert!(com_shell.is_empty(), "{com_shell:?}");

    let r = dom
        .mcp
        .atender(
            &ctx_leo(),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "orq_shell_executar",
                    "arguments": { "cmd": "outline src/app.rs" }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    let texto = r.to_string();
    assert!(!texto.contains("pub struct Motor"), "{texto}");
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "chamada com o shell desligado tem de ser erro: {texto}"
    );
    let met = dom.shell_rapido.resumo_metricas();
    assert_eq!(met.chamadas_run, 0);
    assert_eq!(met.chamadas_lote, 0);
}

fn texto(r: &Value) -> String {
    r.to_string()
}

/// Item 2: a raiz é só a área da conversa que chamou. A conversa da área `trabalho` não lê a
/// `outra` (nem por `..`, nem por caminho absoluto, nem por comando externo); a conversa
/// marcada numa área em que a pessoa não é membro é recusada sem executar nada.
#[tokio::test]
async fn raiz_vem_da_conversa_e_outra_area_fica_fora() {
    let (dir, dom, _ws) = abrir_dominio_com(Liga {
        externos: true,
        ..LIGADO_SO_INTERNOS
    })
    .await;
    let outra = fs::canonicalize(dir.path().join("area-outra")).unwrap();

    let r = chamar_mcp(&dom, "orq_shell_executar", json!({ "cmd": "ls" })).await;
    let t = texto(&r);
    assert!(t.contains("src"), "{t}");
    assert!(!t.contains("segredo.txt"), "{t}");

    for cmd in [
        "cat ../area-outra/segredo.txt".to_owned(),
        format!("cat {}/segredo.txt", outra.display()),
        format!("/bin/cat {}/segredo.txt", outra.display()),
        "rg -F SEGREDO ..".to_owned(),
        "cd .. && /bin/cat area-outra/segredo.txt".to_owned(),
    ] {
        let r = chamar_mcp(&dom, "orq_shell_executar", json!({ "cmd": cmd })).await;
        assert!(!texto(&r).contains(SEGREDO_B), "{cmd}: {r}");
    }
    let r = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "ls", "cwd": outra.to_string_lossy() }),
    )
    .await;
    assert!(!texto(&r).contains("segredo.txt"), "{r}");

    // Conversa marcada na área `outra`, onde o Leo não é membro: recusa e nada roda.
    let r = chamar_bruto(&dom, 78, "orq_shell_executar", json!({ "cmd": "ls" })).await;
    let t = texto(&r);
    assert!(!t.contains("segredo.txt"), "{t}");
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "sem acesso à área tem de ser erro: {t}"
    );
    let r = chamar_bruto(
        &dom,
        78,
        "orq_shell_executar",
        json!({ "cmd": "cat segredo.txt" }),
    )
    .await;
    assert!(!texto(&r).contains(SEGREDO_B), "{r}");

    // Conversa de outra pessoa (posse): recusa.
    let r = dom
        .mcp
        .atender(
            &ContextoChamadaMcp {
                email: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: 77,
                funcionario_id: 2,
                externo: None,
                ferramentas_permitidas: None,
            },
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "orq_shell_executar", "arguments": { "cmd": "ls" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert!(!texto(&r).contains("src"), "{r}");
}

/// Item 4: ligado sem permissão explícita, comando externo, sessão e rede ficam fechados.
#[tokio::test]
async fn ligado_sem_permissao_externo_sessao_e_rede_fechados() {
    let (dir, dom, ws) = abrir_dominio_com(LIGADO_SO_INTERNOS).await;
    let marca = ws.join("marca");
    let r = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": format!("/usr/bin/touch {}", marca.display()) }),
    )
    .await;
    assert!(
        r["isError"] == true || texto(&r).contains("bloqueado"),
        "{r}"
    );
    assert!(!marca.exists());

    let r = chamar_mcp(
        &dom,
        "orq_shell_sessao",
        json!({ "acao": "start", "cmd": "sleep 5" }),
    )
    .await;
    assert!(r["isError"] == true, "{r}");

    semear_cache_para_teste(
        dom.shell_rapido.cache_web(),
        "https://docs.example.com/x",
        "text/html",
        "<p>conteudo</p>",
    );
    let r = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "fetch https://docs.example.com/x" }),
    )
    .await;
    assert!(!texto(&r).contains("conteudo</"), "{r}");
    assert!(texto(&r).contains("bloqueado"), "{r}");
    assert_eq!(dom.shell_rapido.resumo_metricas().comandos_externos, 0);
    drop(dir);
}

/// Itens 1, 3 e 5 pelo `NucleoDominio` real: o comando externo roda no `servico`
/// reexecutado como executor confinado, sem o ambiente do processo e sem gravar com a escrita
/// fechada; com a escrita aberta, grava só na área, e papel só de leitura não grava.
#[tokio::test]
async fn externo_pelo_servico_confinado_ambiente_e_escrita() {
    let (_dir, dom, ws) = abrir_dominio_com(Liga {
        externos: true,
        ..LIGADO_SO_INTERNOS
    })
    .await;
    let r = chamar_mcp(&dom, "orq_shell_executar", json!({ "cmd": "/usr/bin/env" })).await;
    let t = r["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(t.contains("exit=0"), "{r}");
    assert!(t.contains("PATH=/usr/local/bin:/usr/bin:/bin"), "{t}");
    assert!(!t.contains("CARGO"), "{t}");
    for linha in t.lines().skip(1) {
        if let Some((k, _)) = linha.split_once('=') {
            assert!(
                [
                    "PATH", "HOME", "PWD", "LANG", "LC_ALL", "TERM", "SHLVL", "_"
                ]
                .contains(&k),
                "variável fora da lista: {k}\n{t}"
            );
        }
    }

    let r = chamar_mcp(
        &dom,
        "orq_shell_executar",
        json!({ "cmd": "/bin/echo x > gravado.txt" }),
    )
    .await;
    assert!(!ws.join("gravado.txt").exists(), "escrita fechada: {r}");

    // Nó com escrita: operador grava na própria área.
    let (_dir2, dom2, ws2) = abrir_dominio_com(Liga {
        externos: true,
        escrita: true,
        ..LIGADO_SO_INTERNOS
    })
    .await;
    let r = chamar_mcp(
        &dom2,
        "orq_shell_executar",
        json!({ "cmd": "/bin/echo x > gravado.txt" }),
    )
    .await;
    assert!(ws2.join("gravado.txt").exists(), "{r}");

    // Papel só de leitura na área: não grava, mesmo com o nó liberando.
    sqlx::query(
        "UPDATE areas_membros SET papel_area = 'somente_leitura' WHERE area_id = 'trabalho'",
    )
    .execute(dom2.pool_nucleo())
    .await
    .unwrap();
    let r = chamar_mcp(
        &dom2,
        "orq_shell_executar",
        json!({ "cmd": "/bin/echo y > so-leitura.txt; echo y > so-leitura2.txt" }),
    )
    .await;
    assert!(!ws2.join("so-leitura.txt").exists(), "{r}");
    assert!(!ws2.join("so-leitura2.txt").exists(), "{r}");
}
