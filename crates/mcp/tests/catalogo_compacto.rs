//! Testes do `CatalogoMcp::Compacto` (orçamento ~15 KiB do Antigravity CLI, #104951):
//! - Garante que `orq_chrome`, `orq_desktop`, `orq_muse`, `orq_revisar`, `orq_drive` e `orq_wiki`
//!   entram no `tools/list` sem serem descartadas silenciosamente;
//! - Garante teto individual (`<= 800 B`) e total (`<= 13_000 B`) no formato JSON do Antigravity;
//! - Garante validade estrita de esquemas para o Gemini (`array` com `items`, zero `anyOf`/`oneOf`);
//! - Garante achatamento seguro de `params` (com `verificar_chaves_bloqueadas` preservado).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_mcp::mcp::{
    CatalogoMcp, ConfigMcp, ContextoChamadaMcp, FutMcp, PortaDesktopMcp, PortaFerramentaMcp,
    ServicosMcp, ServidorMcp, SessaoPcLocalLeitura, agente_exige_catalogo_compacto,
};
use nucleo_navegadores::chrome::{ConfigChrome, HostChromeNulo, ServicoChrome};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Default)]
struct PortaGravadora {
    chamadas: Mutex<Vec<(String, Value)>>,
}

impl PortaFerramentaMcp for PortaGravadora {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        _ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let nome = nome_canonico.to_owned();
        Box::pin(async move {
            self.chamadas.lock().unwrap().push((nome.clone(), args));
            Ok(format!("ok:{nome}"))
        })
    }
}

#[derive(Default)]
struct DesktopGravador {
    chamadas: Mutex<Vec<(String, Value)>>,
}

impl PortaDesktopMcp for DesktopGravador {
    fn executar_acao<'a>(
        &'a self,
        _ctx: &'a ContextoChamadaMcp,
        acao: &'a str,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let a = acao.to_owned();
        Box::pin(async move {
            self.chamadas.lock().unwrap().push((a.clone(), args));
            Ok(format!("ok:desktop:{a}"))
        })
    }

    fn ler_sessao<'a>(
        &'a self,
        _ctx: &'a ContextoChamadaMcp,
        _sessao_id: Option<i64>,
        _sessao_local_id: Option<i64>,
        _no_slug: Option<&'a str>,
    ) -> FutMcp<'a, Result<SessaoPcLocalLeitura, Recusa>> {
        Box::pin(async { Err(Recusa::nao_encontrado("mock")) })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "leo@exemplo.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id: 104084,
        funcionario_id: 1,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn conferir_gemini(no: &Value, caminho: &str, falhas: &mut Vec<String>) {
    match no {
        Value::Object(m) => {
            if m.contains_key("anyOf") || m.contains_key("oneOf") {
                falhas.push(format!("{caminho}: contém anyOf/oneOf"));
            }
            if m.get("type").and_then(Value::as_str) == Some("array") {
                match m.get("items") {
                    Some(Value::Object(i)) if !i.is_empty() => {
                        if i.get("type").and_then(Value::as_str) == Some("object")
                            && !i
                                .get("properties")
                                .and_then(Value::as_object)
                                .is_some_and(|p| !p.is_empty())
                        {
                            falhas.push(format!("{caminho}.items: object sem properties"));
                        }
                    }
                    _ => falhas.push(format!("{caminho}: array sem items")),
                }
            }
            for (k, v) in m {
                conferir_gemini(v, &format!("{caminho}.{k}"), falhas);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                conferir_gemini(v, &format!("{caminho}[{i}]"), falhas);
            }
        }
        _ => {}
    }
}

async fn servidor_cheio(
    catalogo: CatalogoMcp,
) -> (
    TempDir,
    ServidorMcp,
    Arc<PortaGravadora>,
    Arc<DesktopGravador>,
) {
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let uploads = dir.path().join("uploads");
    fs::create_dir_all(&uploads).unwrap();
    let chrome = Arc::new(ServicoChrome::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        ConfigChrome::novo(uploads, None),
        Arc::new(HostChromeNulo),
    ));
    let porta = Arc::new(PortaGravadora::default());
    let desk = Arc::new(DesktopGravador::default());
    let srv = ServidorMcp::novo(
        ConfigMcp {
            prefixo_ferramenta: "orq_".to_owned(),
            exigir_validador_conversa: false,
            catalogo,
            regras_embutidas: true,
            ..ConfigMcp::default()
        },
        ServicosMcp {
            chrome: Some(chrome),
            desktop: Some(desk.clone()),
            porta_generica: Some(porta.clone()),
            servidores: Some(porta.clone()),
            shell_rapido: Some(porta.clone()),
            colab: Some(porta.clone()),
            ideias: Some(porta.clone()),
            proxies: Some(porta.clone()),
            banco_ler: Some(porta.clone()),
            publicados: Some(porta.clone()),
            ..ServicosMcp::default()
        },
    );
    (dir, srv, porta, desk)
}

#[test]
fn do_texto_e_agente_compacto() {
    assert_eq!(
        CatalogoMcp::do_texto("compacto"),
        Some(CatalogoMcp::Compacto)
    );
    assert_eq!(
        CatalogoMcp::do_texto(" COMPACTO "),
        Some(CatalogoMcp::Compacto)
    );
    assert!(agente_exige_catalogo_compacto("antigravity"));
    assert!(agente_exige_catalogo_compacto("Antigravity"));
    assert!(!agente_exige_catalogo_compacto("claude"));
    assert!(!agente_exige_catalogo_compacto("codex"));
    assert!(!agente_exige_catalogo_compacto(""));
}

#[tokio::test]
async fn catalogo_compacto_cabe_no_teto_do_antigravity_e_preserva_chrome_desktop_muse() {
    let (_dir, srv, _, _) = servidor_cheio(CatalogoMcp::Completo).await;
    let tools = srv
        .ferramentas_da_conversa_com_catalogo(&ctx(), Some(CatalogoMcp::Compacto))
        .await;
    let nomes: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();

    for obrigatoria in [
        "orq_chrome",
        "orq_desktop",
        "orq_muse",
        "orq_revisar",
        "orq_drive",
        "orq_wiki",
        "orq_codigo",
        "orq_regras",
        "orq_atualizar",
        "orq_perguntar",
        "orq_entregar",
        "orq_subida",
        "orq_escopo",
        "orq_conectores",
        "orq_nuvem",
        "orq_banco_ler",
        "orq_publicados",
        "orq_equipe",
        "orq_falar",
        "orq_abrir",
        "orq_mandar",
        "orq_conversas",
        "orq_ler",
        "orq_memoria",
    ] {
        assert!(
            nomes.contains(&obrigatoria),
            "{obrigatoria} ausente no catálogo compacto: {nomes:?}"
        );
    }

    // Não desperdiça orçamento com ferramenta não implementada nem com schemas gigantes secundários.
    for omitida in ["orq_computador", "orq_ideias", "orq_servidores_listar"] {
        assert!(
            !nomes.contains(&omitida),
            "{omitida} não deveria entrar no catálogo compacto"
        );
    }

    let mut total_bytes = 0usize;
    let mut falhas_gemini = Vec::new();
    for t in &tools {
        let json_antigravity = serde_json::to_string(&json!({
            "name": t.name,
            "description": t.description,
            "parameters": t.input_schema,
        }))
        .unwrap();
        let bytes = json_antigravity.len();
        total_bytes += bytes;
        assert!(
            bytes <= 800,
            "{} estourou teto individual de 800 B ({bytes} B): {json_antigravity}",
            t.name
        );
        conferir_gemini(&t.input_schema, &t.name, &mut falhas_gemini);
    }
    assert!(
        falhas_gemini.is_empty(),
        "esquemas compactos inválidos no Gemini:\n{}",
        falhas_gemini.join("\n")
    );
    assert!(
        total_bytes <= 13_000,
        "soma do catálogo compacto ({total_bytes} B) ultrapassou teto seguro de 13000 B (orçamento Antigravity ~15 KiB)"
    );
}

#[tokio::test]
async fn compacto_achata_params_com_seguranca_e_nao_bloqueia_tools_call() {
    let (_dir, srv, porta, desk) = servidor_cheio(CatalogoMcp::Completo).await;
    let c = ctx();

    // 1) initialize em modo compacto avisa do catálogo compacto.
    let init = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    let instr = init.corpo.unwrap()["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(instr.contains("orq_chrome"), "{instr}");
    assert!(instr.contains("orq_codigo"), "{instr}");

    // 2) `desktop` com extras em `params` passa em `validar_args_desktop_d17` e chega achatado.
    let r_desk = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "orq_desktop",
                    "arguments": {
                        "acao": "tela",
                        "operacao": "clicar",
                        "params": { "x": 320, "y": 240, "operacao": "ignorado_topo_vence" }
                    }
                }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    let corpo_desk = r_desk.corpo.unwrap();
    assert_ne!(corpo_desk["result"]["isError"], json!(true), "{corpo_desk}");
    assert_eq!(
        corpo_desk["result"]["content"][0]["text"],
        json!("ok:desktop:tela")
    );
    let chamadas_desk = desk.chamadas.lock().unwrap().clone();
    assert_eq!(chamadas_desk.len(), 1);
    assert_eq!(chamadas_desk[0].0, "tela");
    assert_eq!(chamadas_desk[0].1["x"], json!(320));
    assert_eq!(chamadas_desk[0].1["y"], json!(240));
    assert_eq!(chamadas_desk[0].1["operacao"], json!("clicar"));
    assert!(chamadas_desk[0].1.get("params").is_none());

    // 3) `drive` com extras em `params` chega achatado na porta genérica.
    let r_drive = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "orq_drive",
                    "arguments": {
                        "acao": "mover",
                        "caminho": "a.md",
                        "params": { "para": "b.md" }
                    }
                }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    let corpo_drive = r_drive.corpo.unwrap();
    assert_ne!(
        corpo_drive["result"]["isError"],
        json!(true),
        "{corpo_drive}"
    );
    assert_eq!(
        corpo_drive["result"]["content"][0]["text"],
        json!("ok:drive")
    );
    let chamadas_gen = porta.chamadas.lock().unwrap().clone();
    assert_eq!(chamadas_gen.last().unwrap().0, "drive");
    assert_eq!(chamadas_gen.last().unwrap().1["para"], json!("b.md"));

    // 4) Chave privilegiada (`email`) dentro de `params` segue bloqueada.
    let r_bloq = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "orq_chrome",
                    "arguments": {
                        "acao": "estado",
                        "params": { "email": "vitima@exemplo.com" }
                    }
                }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    assert_eq!(
        r_bloq.corpo.unwrap()["result"]["isError"],
        json!(true),
        "chave privilegiada em params deve ser bloqueada"
    );

    // 5) `params` não-objeto devolve erro de entrada.
    let r_invalido = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "orq_chrome",
                    "arguments": { "acao": "estado", "params": "nao-objeto" }
                }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    assert_eq!(r_invalido.corpo.unwrap()["result"]["isError"], json!(true));

    // 6) Ferramenta fora do `tools/list` compacto (ex.: `orq_proxies`) segue executável em `tools/call`.
    let r_proxy = srv
        .atender_com_catalogo(
            &c,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "orq_proxies",
                    "arguments": { "acao": "listar" }
                }
            }),
            Some(CatalogoMcp::Compacto),
        )
        .await;
    let corpo_proxy = r_proxy.corpo.unwrap();
    assert_ne!(
        corpo_proxy["result"]["isError"],
        json!(true),
        "Compacto não deve recusar tools/call com so_no_codigo: {corpo_proxy}"
    );
    assert_eq!(
        corpo_proxy["result"]["content"][0]["text"],
        json!("ok:proxies")
    );
}
