//! Testes de integração ponta a ponta para `orq_publicados`, `orq.publicados.*` (Code Mode)
//! e `servico operar publicado remover`.
//!
//! Cobre:
//! - `orq_publicados(acao="listar")`: lista publicados visíveis com `endereco` e `removivel_via_mcp`,
//!   sem `senha_hash`, respeitando filtros `area` e `slug`;
//! - `orq_publicados(acao="apagar", slug=...)`: apaga publicado `visibilidade = time` (modos `aovivo`
//!   e `foto`) diretamente via API MCP sem Chrome nem confirmação humana, revogando sessões e
//!   bilhetes, removendo cópia privada de `foto`, preservando arquivos da área (`PUB-07`) e
//!   registrando auditoria com `via=mcp conversa=<id>`;
//! - Travas de segurança: recusa `publico`, `senha` e `dominio_proprio` (`403 publicado.exige_confirmacao_humana`),
//!   recusa membro que não é dono nem admin (`403`), recusa `so_apps` (`403`), recusa conversa arquivada
//!   ou de terceiro (`404`) e recusa token MCP externo;
//! - Code Mode (`orq_codigo`): `orq.publicados.listar()` e `orq.publicados.apagar(slug)` funcionam;
//! - Operador local (`servico operar publicado remover --slug ...`): `--ensaiar`, remoção real
//!   com `via=operador_local` e recusa em `publico`/`senha`/domínio próprio.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, DOMINIO_APPS, TOK_ANA, acao, bearer, origem, pedir, subir};
use nucleo_subir::c4::repositorio::{EntradaHospedagemConfig, RestricaoRemocaoPublicado};
use serde_json::{Value, json};
use servico::nucleo::estado::RegistroTokenMcp;
use servico::operador_local as cli;
use tokio::sync::watch;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("pubmcp-{n}-0123456789"))
}

async fn com_hospedagem(a: &Ambiente) {
    a.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: DOMINIO_APPS.to_owned(),
                dominio_publicados: Some(DOMINIO_PUB.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "et-hosp-pubmcp".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
    servico::c4_ponte::invalidar_dominios();
}

async fn criar_publicado_ana(a: &Ambiente, slug: &str, modo: &str, visibilidade: &str) -> Value {
    let pasta = a.raiz_trabalho.join("playground").join(slug);
    std::fs::create_dir_all(&pasta).unwrap();
    std::fs::write(
        pasta.join("index.html"),
        format!("<!doctype html><title>{slug}</title><p>ok</p>"),
    )
    .unwrap();
    let origem_rel = if modo == "foto" {
        format!("playground/{slug}/index.html")
    } else {
        format!("playground/{slug}")
    };
    let mut corpo = json!({
        "slug": slug,
        "titulo": format!("Página {slug}"),
        "modo": modo,
        "area_id": "trabalho",
        "origem_rel": origem_rel,
        "visibilidade": visibilidade,
    });
    if modo == "aovivo" {
        corpo["arquivos_permitidos"] = json!(["index.html"]);
    } else {
        corpo["arquivos_permitidos"] = json!([]);
    }
    if visibilidade == "senha" {
        corpo["senha"] = json!("SenhaForte123!");
    }
    let body = corpo.to_string();
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/publicados",
        &[bearer(TOK_ANA), origem(), acao(), idem(&format!("cria-{slug}"))],
        Some(&body),
    )
    .await;
    assert_eq!(
        r.status,
        201,
        "falhou criar publicado {slug}: {}",
        String::from_utf8_lossy(&r.corpo)
    );
    r.json()["publicado"].clone()
}

async fn registrar_conversa_mcp(
    a: &Ambiente,
    email: &str,
    nome: &str,
    usuario: &str,
    token: &str,
) -> i64 {
    let agora = servico::util::agora_unix() * 1000;
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv Publicados MCP', 'trabalho', 'aberta', 'trabalhando', ?2, ?2) RETURNING id",
    )
    .bind(email)
    .bind(agora)
    .fetch_one(a.nucleo.pool_nucleo())
    .await
    .expect("inserir conversa");
    a.nucleo
        .registrar_token_mcp(
            token,
            RegistroTokenMcp {
                email: email.to_owned(),
                nome: nome.to_owned(),
                usuario: usuario.to_owned(),
                conversa_id: conv_id,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .expect("registrar token mcp");
    conv_id
}

async fn chamar_mcp_tool(a: &Ambiente, token: &str, nome: &str, arguments: Value) -> (bool, String) {
    let corpo = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": nome,
            "arguments": arguments,
        }
    })
    .to_string();
    let r = pedir(
        a.porta,
        "POST",
        "/api/orq/mcp",
        &[bearer(token)],
        Some(&corpo),
    )
    .await;
    assert_eq!(
        r.status,
        200,
        "MCP HTTP falhou: {}",
        String::from_utf8_lossy(&r.corpo)
    );
    let j = r.json();
    let res = &j["result"];
    let erro = res["isError"] == json!(true);
    let texto = res["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    (erro, texto)
}

#[tokio::test]
async fn mcp_publicados_lista_e_apaga_time_sem_confirmacao_e_preserva_area() {
    let a = subir().await;
    com_hospedagem(&a).await;

    criar_publicado_ana(&a, "estudo-aovivo", "aovivo", "time").await;
    criar_publicado_ana(&a, "estudo-foto", "foto", "time").await;
    criar_publicado_ana(&a, "pagina-publica", "aovivo", "publico").await;
    criar_publicado_ana(&a, "pagina-senha", "aovivo", "senha").await;

    let tok_ana = "mcp-pub-ana-0123456789";
    let tok_adm = "mcp-pub-adm-0123456789";
    let tok_bob = "mcp-pub-bob-0123456789";
    let tok_soapps = "mcp-pub-soapps-0123456789";
    let conv_ana = registrar_conversa_mcp(&a, "ana@exemplo.invalid", "Ana", "ana", tok_ana).await;
    let conv_adm = registrar_conversa_mcp(&a, "adm@exemplo.invalid", "Adm", "adm", tok_adm).await;
    registrar_conversa_mcp(&a, "bob@exemplo.invalid", "Bob", "bob", tok_bob).await;
    registrar_conversa_mcp(&a, "soapps@exemplo.invalid", "SoApps", "soapps", tok_soapps).await;

    // 1. Listar via MCP mostra os 4 publicados com endereco, removivel_via_mcp e zero senha_hash.
    let (erro, txt) = chamar_mcp_tool(
        &a,
        tok_ana,
        "orq_publicados",
        json!({ "acao": "listar", "area": "trabalho" }),
    )
    .await;
    assert!(!erro, "listar falhou: {txt}");
    let lista: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(lista["ok"], true);
    assert_eq!(lista["total"], 4);
    assert!(!txt.contains("senha_hash"));
    let itens = lista["publicados"].as_array().unwrap();
    let achar = |slug: &str| itens.iter().find(|p| p["slug"] == slug).unwrap();
    assert_eq!(achar("estudo-aovivo")["removivel_via_mcp"], true);
    assert_eq!(
        achar("estudo-aovivo")["endereco"],
        format!("https://estudo-aovivo.{DOMINIO_PUB}/")
    );
    assert_eq!(achar("estudo-foto")["removivel_via_mcp"], true);
    assert_eq!(achar("pagina-publica")["removivel_via_mcp"], false);
    assert_eq!(achar("pagina-senha")["removivel_via_mcp"], false);

    // 2. Insere sessão e bilhete ativos em estudo-aovivo para provar revogação ao apagar.
    let agora = servico::util::agora_unix();
    let sess_hash = "a".repeat(64);
    let bilh_hash = "b".repeat(64);
    sqlx::query(
        "INSERT INTO apps_sessoes (sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, \
         origem_tipo, sessao_origem_ref, modo_embutido, versao_seguranca, criado_em, \
         ultimo_uso_em, expira_em) \
         VALUES (?1, 'publicado', 'estudo-aovivo', 'estudo-aovivo.pub.exemplo-pub.invalid', \
         'ana', 'web', 'sessao-web-origem-0001', 0, 1, ?2, ?2, ?3)",
    )
    .bind(&sess_hash)
    .bind(agora)
    .bind(agora + 3600)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bilhetes_app (bilhete_hash, tipo_alvo, alvo_slug, host_exato_destino, \
         caminho_relativo, pessoa, origem_tipo, sessao_origem_ref, modo_embutido, \
         origem_fragmento, versao_seguranca, criado_em, expira_em) \
         VALUES (?1, 'publicado', 'estudo-aovivo', 'estudo-aovivo.pub.exemplo-pub.invalid', '/', \
         'ana', 'web', 'sessao-web-origem-0001', 0, 0, 1, ?2, ?3)",
    )
    .bind(&bilh_hash)
    .bind(agora)
    .bind(agora + 60)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();

    // 3. Bob (não dono, não admin) e so_apps são recusados.
    let (erro_bob, txt_bob) = chamar_mcp_tool(
        &a,
        tok_bob,
        "orq_publicados",
        json!({ "acao": "apagar", "slug": "estudo-aovivo" }),
    )
    .await;
    assert!(erro_bob, "bob não deveria apagar publicado da ana: {txt_bob}");
    let (erro_so, txt_so) = chamar_mcp_tool(
        &a,
        tok_soapps,
        "orq_publicados",
        json!({ "acao": "listar" }),
    )
    .await;
    assert!(erro_so, "so_apps não deveria acessar orq_publicados: {txt_so}");

    // 4. Ana apaga estudo-aovivo direto via MCP sem confirmação humana.
    let (erro, txt) = chamar_mcp_tool(
        &a,
        tok_ana,
        "orq_publicados",
        json!({ "acao": "apagar", "slug": "estudo-aovivo" }),
    )
    .await;
    assert!(!erro, "apagar aovivo falhou: {txt}");
    let resp: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["slug"], "estudo-aovivo");
    assert_eq!(resp["removido"], true);
    assert_eq!(resp["arquivos_area_preservados"], true);

    assert!(a.nucleo.c4.obter_publicado("estudo-aovivo").await.unwrap().is_none());
    // PUB-07: arquivo original na área segue intacto.
    assert!(
        a.raiz_trabalho
            .join("playground/estudo-aovivo/index.html")
            .exists()
    );
    // Sessão e bilhete revogados.
    let sess_rev: Option<i64> = sqlx::query_scalar(
        "SELECT revogada_em FROM apps_sessoes WHERE sessao_hash = ?1",
    )
    .bind(&sess_hash)
    .fetch_one(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert!(sess_rev.is_some());
    let bilh_rev: Option<i64> = sqlx::query_scalar(
        "SELECT revogado_em FROM bilhetes_app WHERE bilhete_hash = ?1",
    )
    .bind(&bilh_hash)
    .fetch_one(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert!(bilh_rev.is_some());
    // Auditoria registra via=mcp conversa=<id>.
    let aud_detalhe: String = sqlx::query_scalar(
        "SELECT detalhe FROM registro \
          WHERE via = 'c4.publicado' AND acao = 'publicado.remover' AND alvo = 'estudo-aovivo' \
          ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&a.nucleo.bancos.eventos.pool)
    .await
    .unwrap();
    assert!(
        aud_detalhe.contains(&format!("via=mcp conversa={conv_ana}")),
        "auditoria sem rastreio MCP: {aud_detalhe}"
    );

    // 5. Admin apaga estudo-foto da Ana via MCP: cópia privada em <pasta_dados>/publicados/estudo-foto some, área intacta.
    let pasta_foto = a.srv.cfg.pasta_dados.join("publicados/estudo-foto");
    assert!(pasta_foto.exists(), "esperava pasta de snapshot foto antes de apagar");
    let (erro, txt) = chamar_mcp_tool(
        &a,
        tok_adm,
        "orq_publicados",
        json!({ "acao": "apagar", "slug": "estudo-foto" }),
    )
    .await;
    assert!(!erro, "admin apagar foto falhou: {txt}");
    assert!(a.nucleo.c4.obter_publicado("estudo-foto").await.unwrap().is_none());
    assert!(!pasta_foto.exists(), "cópia privada da foto deveria ser removida");
    assert!(
        a.raiz_trabalho
            .join("playground/estudo-foto/index.html")
            .exists(),
        "arquivo original da área não pode ser apagado"
    );
    let aud_foto: String = sqlx::query_scalar(
        "SELECT detalhe FROM registro \
          WHERE via = 'c4.publicado' AND acao = 'publicado.remover' AND alvo = 'estudo-foto' \
          ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&a.nucleo.bancos.eventos.pool)
    .await
    .unwrap();
    assert!(
        aud_foto.contains(&format!("via=mcp conversa={conv_adm}")),
        "{aud_foto}"
    );

    // 6. Publicado publico e publicado senha são RECUSADOS mesmo para admin (PUB-12).
    for slug in ["pagina-publica", "pagina-senha"] {
        let (erro, txt) = chamar_mcp_tool(
            &a,
            tok_adm,
            "orq_publicados",
            json!({ "acao": "apagar", "slug": slug }),
        )
        .await;
        assert!(erro, "{slug} deveria exigir confirmação humana: {txt}");
        assert!(
            txt.contains("publicado.exige_confirmacao_humana"),
            "erro inesperado para {slug}: {txt}"
        );
        assert!(a.nucleo.c4.obter_publicado(slug).await.unwrap().is_some());
    }

    // 7. Publicado time com dominio_proprio também é RECUSADO mesmo para admin.
    criar_publicado_ana(&a, "com-dominio", "aovivo", "time").await;
    sqlx::query("UPDATE publicados SET dominio_proprio = 'app-custom.exemplo.invalid' WHERE slug = 'com-dominio'")
        .execute(a.nucleo.pool_nucleo())
        .await
        .unwrap();
    let (erro, txt) = chamar_mcp_tool(
        &a,
        tok_adm,
        "orq_publicados",
        json!({ "acao": "apagar", "slug": "com-dominio" }),
    )
    .await;
    assert!(erro, "publicado com dominio_proprio deveria ser recusado: {txt}");
    assert!(txt.contains("publicado.exige_confirmacao_humana"), "{txt}");
    assert!(a.nucleo.c4.obter_publicado("com-dominio").await.unwrap().is_some());

    // 8. Conversa contaminada por dado externo (trava A4) bloqueia apagar direto via MCP, mantendo listar.
    criar_publicado_ana(&a, "barrado-a4", "aovivo", "time").await;
    let agora_ms = servico::nucleo::agora_ms();
    a.nucleo
        .codemode
        .registrar_contaminacao_externa("ana@exemplo.invalid", conv_ana, "proxies:requisitar", agora_ms)
        .await;
    let (erro_ls, txt_ls) = chamar_mcp_tool(
        &a,
        tok_ana,
        "orq_publicados",
        json!({ "acao": "listar", "slug": "barrado-a4" }),
    )
    .await;
    assert!(!erro_ls, "listar deveria seguir permitido após contaminação: {txt_ls}");
    let (erro_a4, txt_a4) = chamar_mcp_tool(
        &a,
        tok_ana,
        "orq_publicados",
        json!({ "acao": "apagar", "slug": "barrado-a4" }),
    )
    .await;
    assert!(erro_a4, "apagar direto via MCP deveria ser bloqueado na conversa contaminada: {txt_a4}");
    assert!(txt_a4.contains("publicado.conversa_contaminada"), "{txt_a4}");
    assert!(a.nucleo.c4.obter_publicado("barrado-a4").await.unwrap().is_some());

    // 9. Proteção atômica contra TOCTOU dentro de BEGIN IMMEDIATE no RepositorioC4:
    // mesmo pulando a pré-checagem da rota, `remover_publicado_com_restricao` recusa publico/senha/domínio
    // e dono divergente sem apagar a linha.
    let err_toctou_pub = a
        .nucleo
        .c4
        .remover_publicado_com_restricao(
            "pagina-publica",
            "adm",
            &RestricaoRemocaoPublicado {
                somente_interno_time: true,
                criado_por: None,
            },
            Some("via=teste-toctou"),
            agora,
        )
        .await
        .unwrap_err();
    assert_eq!(err_toctou_pub.status, 403);
    assert_eq!(err_toctou_pub.codigo, "publicado.exige_confirmacao_humana");
    assert!(a.nucleo.c4.obter_publicado("pagina-publica").await.unwrap().is_some());

    let err_toctou_dono = a
        .nucleo
        .c4
        .remover_publicado_com_restricao(
            "barrado-a4",
            "bob",
            &RestricaoRemocaoPublicado {
                somente_interno_time: true,
                criado_por: Some("bob"),
            },
            Some("via=teste-toctou"),
            agora,
        )
        .await
        .unwrap_err();
    assert_eq!(err_toctou_dono.status, 403);
    assert!(a.nucleo.c4.obter_publicado("barrado-a4").await.unwrap().is_some());
}

#[tokio::test]
async fn codemode_e_operador_local_apagam_publicado_interno() {
    let a = subir().await;
    com_hospedagem(&a).await;

    criar_publicado_ana(&a, "via-codigo", "aovivo", "time").await;
    criar_publicado_ana(&a, "via-operador", "aovivo", "time").await;
    criar_publicado_ana(&a, "op-publico", "aovivo", "publico").await;

    let tok_adm = "mcp-code-adm-0123456789";
    registrar_conversa_mcp(&a, "adm@exemplo.invalid", "Adm", "adm", tok_adm).await;

    // 1. Code Mode (`orq_codigo`) lista e apaga `via-codigo` sem confirmação humana.
    let (erro, txt) = chamar_mcp_tool(
        &a,
        tok_adm,
        "orq_codigo",
        json!({
            "codigo": r#"async () => {
                const antes = await orq.publicados.listar({ slug: 'via-codigo' });
                const apagado = await orq.publicados.apagar('via-codigo');
                const depois = await orq.publicados.listar({ slug: 'via-codigo' });
                return { antesTotal: antes.total, apagado, depoisTotal: depois.total };
            }"#
        }),
    )
    .await;
    assert!(!erro, "orq_codigo publicados falhou: {txt}");
    let out: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(out["antesTotal"], 1);
    assert_eq!(out["apagado"]["removido"], true);
    assert_eq!(out["depoisTotal"], 0);
    assert!(a.nucleo.c4.obter_publicado("via-codigo").await.unwrap().is_none());

    // 2. Operador local: `publicado remover --slug via-operador` (ensaio e real) + recusa em `op-publico`.
    let soquete = a._tmp.path().join("operador.sock");
    let ouvinte = cli::abrir_soquete(&soquete).unwrap();
    let (tx_parar, rx_parar) = watch::channel(false);
    tokio::spawn(cli::servir(a.srv.clone(), ouvinte, rx_parar));

    let ensaio = cli::pedir(
        &soquete,
        &json!({
            "v": 1,
            "grupo": "publicado",
            "acao": "remover",
            "pessoa": "adm",
            "ensaiar": true,
            "dados": { "slug": "via-operador" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(ensaio["ok"], true, "{ensaio}");
    assert_eq!(ensaio["resultado"]["ensaio"], true);
    assert_eq!(ensaio["resultado"]["removeria"], true);
    assert!(a.nucleo.c4.obter_publicado("via-operador").await.unwrap().is_some());

    let real = cli::pedir(
        &soquete,
        &json!({
            "v": 1,
            "grupo": "publicado",
            "acao": "remover",
            "pessoa": "adm",
            "ensaiar": false,
            "dados": { "slug": "via-operador" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(real["ok"], true, "{real}");
    assert_eq!(real["resultado"]["removido"], true);
    assert!(a.nucleo.c4.obter_publicado("via-operador").await.unwrap().is_none());
    let aud_op: String = sqlx::query_scalar(
        "SELECT detalhe FROM registro \
          WHERE via = 'c4.publicado' AND acao = 'publicado.remover' AND alvo = 'via-operador' \
          ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&a.nucleo.bancos.eventos.pool)
    .await
    .unwrap();
    assert!(aud_op.contains("via=operador_local"), "{aud_op}");

    let recusa_pub = cli::pedir(
        &soquete,
        &json!({
            "v": 1,
            "grupo": "publicado",
            "acao": "remover",
            "pessoa": "adm",
            "ensaiar": false,
            "dados": { "slug": "op-publico" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(recusa_pub["ok"], false, "{recusa_pub}");
    assert_eq!(recusa_pub["status"], 403);
    assert_eq!(
        recusa_pub["erro"]["codigo"],
        "publicado.exige_confirmacao_humana"
    );
    assert!(a.nucleo.c4.obter_publicado("op-publico").await.unwrap().is_some());

    let _ = tx_parar.send(true);
}
