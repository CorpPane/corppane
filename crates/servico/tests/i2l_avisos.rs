//! I-2l: C6 avisos, Por ti e leituras, mais o aviso assinado de app (`c6_avisos.rs`).
//!
//! **Escritos e não rodados** (regra): a I-2·Z roda quando o cargo for liberado.
//!
//! Cobre: deduplicação por chave (não emite duas vezes), marcar lidos em lote, IDOR por `ref`
//! e por `id` (o mesmo `404` para alheio e inexistente), permissões (membro para outra pessoa,
//! serviço, `so_apps`, falta de `X-Nucleo-Acao`, sem login), entrada inválida e, na rota
//! pública do app: assinatura errada e app inexistente com a mesma `401`, janela de 5 min,
//! replay `409`, assinatura errada não gasta o nonce, teto de corpo `413`, mais de 50
//! destinatários `400`, só quem tem acesso ao app recebe (sem oráculo na resposta), dedupe por
//! `assunto_id`, `so_apps` lendo aviso de app por `POST /leituras` e o 61º aviso na hora `429`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir,
    subir,
};
use nucleo_agenda::agendados::{
    EntradaCriarAgendado, OpcoesMandarAgendado, PessoaAgenda, ResultadoMandarAgendado,
};
use nucleo_subir::c4::ciclo_vida_e_ponte::{assinar_aviso_app, escopo_cofre_app};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, ManifestoApp, PapelBaseApp, RecursosApp, SaudeApp,
    TipoTransporteApp, TransporteApp, VisibilidadeAreas,
};
use nucleo_subir::c4::repositorio::{
    EntradaAppHospedado, EntradaHospedagemConfig, EntradaIniciarPublicacaoApp,
};
use serde_json::{Value, json};
use servico::sessao_web;

const APP: &str = "avisador";
const SEGREDO_APP: &str = "segredo-hmac-do-avisador-i2l-0123456789abcdef";
const OUTRO_SEGREDO: &str = "outro-segredo-que-nao-e-do-app-0123456789abcdef";
const CAB_ASSINATURA: &str = "x-nucleo-app-assinatura";

// ------------------------------------------------------------ ajudantes

async fn emitir(amb: &Ambiente, tok: &str, corpo: Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &[bearer(tok), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await
}

async fn por_ti(amb: &Ambiente, tok: &str, consulta: &str) -> Resp {
    pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/por-ti/avisos{consulta}"),
        &[bearer(tok)],
        None,
    )
    .await
}

async fn marcar_lidos(amb: &Ambiente, tok: &str, corpo: Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/por-ti/avisos/marcar-lidos",
        &[bearer(tok), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await
}

async fn ler(amb: &Ambiente, tok: &str, recurso_id: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/leituras",
        &[bearer(tok), origem(), acao()],
        Some(&json!({ "recurso_tipo": "aviso", "recurso_id": recurso_id }).to_string()),
    )
    .await
}

fn itens(r: &Resp) -> Vec<Value> {
    r.json()["itens"].as_array().cloned().unwrap_or_default()
}

fn nao_lidos(r: &Resp) -> u64 {
    r.json()["contadores"]["nao_lidos_total"]
        .as_u64()
        .unwrap_or(u64::MAX)
}

fn manifesto(nome: &str) -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: nome.to_owned(),
        titulo: "Avisador".to_owned(),
        descricao: Some("App que manda avisos".to_owned()),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::TodasAreas,
        suporta_areas: true,
        // Só quem recebeu acesso explícito: `bob`, membro da área, fica de fora.
        acesso_padrao: AcessoPadraoApp::ListaExplicita,
        papeis: vec![
            "administrador".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(18_331),
            socket_nome: None,
        },
        comandos: ComandosApp {
            preparar: None,
            iniciar: vec!["./servidor".to_owned()],
        },
        saude: SaudeApp {
            caminho: "/saude".to_owned(),
            timeout_inicial_s: 30,
            intervalo_s: 30,
        },
        rotas_publicas: vec![],
        websocket: false,
        palco_permitido: true,
        cartoes_prefixos: vec![],
        coop_popups: false,
        cookies_proprios: vec![],
        pacotes_sistema: vec![],
        chaves: vec![],
        env_publico: Default::default(),
        recursos: RecursosApp::default(),
        tarefas_periodicas: vec![],
        mcp: None,
        roteador: None,
        dados_compartilhados_area: Some(true),
        privado: vec![],
    }
}

/// Publica `avisador` (no ar) com o segredo cifrado no escopo do app e dá acesso explícito a
/// `ana` (operador) e `soapps` (leitura).
async fn semear_app(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let c4 = &amb.nucleo.c4;
    c4.salvar_hospedagem_config(
        &EntradaHospedagemConfig {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: i2_comum::DOMINIO_APPS.to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
            modo_dev_loopback: false,
            bilhete_ttl_s: 45,
            previa_isolada_habilitada: false,
            previa_estado_habilitado: false,
            previa_segredo_enc: None,
            etag: "hc-i2l-1".to_owned(),
            ator_pessoa: "adm".to_owned(),
            mesmo_site_aceito: false,
            host_hospedagem: None,
        },
        agora,
    )
    .await
    .expect("salvar hospedagem_config");

    let escopo = escopo_cofre_app(APP).expect("escopo do app");
    let segredo_enc = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo, SEGREDO_APP)
        .expect("cifrar segredo do app");
    let man = manifesto(APP);
    c4.registrar_ou_atualizar_app(
        &EntradaAppHospedado {
            manifesto: man.clone(),
            area_id: Some("trabalho".to_owned()),
            pasta_rel: format!("apps/{APP}"),
            palco_liberado: true,
            segredo_hmac_enc: segredo_enc,
            etag: "app-av-1".to_owned(),
        },
        agora,
    )
    .await
    .expect("registrar app");
    let publicacao = c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-av-1".to_owned(),
                app_slug: APP.to_owned(),
                manifesto: man,
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-av-1".to_owned()),
                iniciado_por: "adm".to_owned(),
            },
            agora,
        )
        .await
        .expect("iniciar publicação");
    c4.concluir_publicacao_app(APP, &publicacao.id, agora + 1)
        .await
        .expect("concluir publicação");
    c4.definir_acesso_app_pessoa(APP, "ana", PapelBaseApp::Operador, None, "adm", agora + 2)
        .await
        .expect("acesso de ana");
    c4.definir_acesso_app_pessoa(APP, "soapps", PapelBaseApp::Leitura, None, "adm", agora + 2)
        .await
        .expect("acesso de soapps");
}

static SEQ_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn nonce_novo() -> String {
    let n = SEQ_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("nonce-i2l-{n:012}")
}

fn assinar(segredo: &str, t: i64, nonce: &str, corpo: &str) -> String {
    assinar_aviso_app(segredo.as_bytes(), t, nonce, corpo).expect("assinar aviso")
}

async fn aviso_app(amb: &Ambiente, slug: &str, assinatura: &str, corpo: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/apps/{slug}/avisos"),
        &[(CAB_ASSINATURA, assinatura.to_owned())],
        Some(corpo),
    )
    .await
}

/// Aviso assinado com o segredo certo, agora, nonce novo.
async fn aviso_app_ok(amb: &Ambiente, corpo: &Value) -> Resp {
    let c = corpo.to_string();
    let sig = assinar(SEGREDO_APP, servico::util::agora_unix(), &nonce_novo(), &c);
    aviso_app(amb, APP, &sig, &c).await
}

// ------------------------------------------------------------ 1. Por ti: dedupe e lidos

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_emitir_dedupe_por_chave_e_marcar_lidos_em_lote() {
    let amb = subir().await;

    // Mesma chave_dedupe: o segundo não cria aviso novo (200 + deduplicado + ocorrências 2).
    let r1 = emitir(
        &amb,
        TOK_ANA,
        json!({ "titulo": "Lembrete", "detalhe": "primeiro", "chave_dedupe": "lembrete:1" }),
    )
    .await;
    assert_eq!(r1.status, 201, "{:?}", r1.json());
    assert_eq!(r1.json()["deduplicado"], false);
    let r2 = emitir(
        &amb,
        TOK_ANA,
        json!({ "titulo": "Lembrete", "detalhe": "segundo", "chave_dedupe": "lembrete:1" }),
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["deduplicado"], true);
    assert_eq!(r2.json()["ocorrencias"], 2);
    assert_eq!(r2.json()["aviso_id"], r1.json()["aviso_id"]);

    // Sem chave_dedupe, a Idempotency-Key repetida também não duplica.
    let corpo = json!({ "titulo": "Outro" }).to_string();
    let cab = [
        bearer(TOK_ANA),
        origem(),
        acao(),
        ("Idempotency-Key", "idem-i2l-1".to_owned()),
    ];
    let a = pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &cab,
        Some(&corpo),
    )
    .await;
    let b = pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &cab,
        Some(&corpo),
    )
    .await;
    assert_eq!(a.status, 201, "{:?}", a.json());
    assert_eq!(b.status, 200, "{:?}", b.json());
    assert_eq!(a.json()["aviso_id"], b.json()["aviso_id"]);
    // A mesma chave com outro corpo: 409, e nada gravado por cima.
    let outro = json!({ "titulo": "Outro, mas diferente" }).to_string();
    let c = pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &cab,
        Some(&outro),
    )
    .await;
    assert_eq!(c.status, 409, "{:?}", c.json());
    assert_eq!(c.codigo(), "contrato.conflito_idempotencia");

    let l = por_ti(&amb, TOK_ANA, "?filtro=nao_lidos").await;
    assert_eq!(l.status, 200, "{:?}", l.json());
    assert_eq!(itens(&l).len(), 2);
    assert_eq!(nao_lidos(&l), 2);
    assert!(l.json()["proximo_cursor"].is_null());
    assert_eq!(l.h("cache-control"), Some("no-store"));

    // Detalhe por ref.
    let referencia = itens(&l)[0]["ref"].as_str().unwrap().to_owned();
    let d = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/avisos/{referencia}"),
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(d.status, 200, "{:?}", d.json());
    assert_eq!(d.json()["ref"], referencia.as_str());

    // Lote: sem ids, marca todos os não lidos.
    let m = marcar_lidos(&amb, TOK_ANA, json!({})).await;
    assert_eq!(m.status, 200, "{:?}", m.json());
    assert_eq!(m.json()["marcados"], 2);
    assert_eq!(m.json()["contadores"]["nao_lidos_total"], 0);
    let l = por_ti(&amb, TOK_ANA, "?filtro=nao_lidos").await;
    assert!(itens(&l).is_empty());

    // Lote por ids.
    let x = emitir(&amb, TOK_ANA, json!({ "titulo": "X" })).await;
    let y = emitir(&amb, TOK_ANA, json!({ "titulo": "Y" })).await;
    let ids = json!([x.json()["aviso_id"], y.json()["aviso_id"]]);
    let m = marcar_lidos(&amb, TOK_ANA, json!({ "ids": ids })).await;
    assert_eq!(m.status, 200, "{:?}", m.json());
    assert_eq!(m.json()["marcados"], 2);
}

// ------------------------------------------------------------ 2. IDOR

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_membro_nao_ve_nem_marca_aviso_de_outra_pessoa() {
    let amb = subir().await;
    let r = emitir(&amb, TOK_ANA, json!({ "titulo": "Só da Ana" })).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id_ana = r.json()["aviso_id"].as_str().unwrap().to_owned();
    let l = por_ti(&amb, TOK_ANA, "").await;
    let ref_ana = itens(&l)[0]["ref"].as_str().unwrap().to_owned();

    // Bob não vê na lista.
    let lb = por_ti(&amb, TOK_BOB, "").await;
    assert_eq!(lb.status, 200);
    assert!(itens(&lb).iter().all(|i| i["id"] != id_ana.as_str()));

    // Ref alheio e ref inexistente: o mesmo 404, mesmo corpo.
    let alheio = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/avisos/{ref_ana}"),
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    let inexistente = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/avisos/{}", "0".repeat(32)),
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    let malformado = pedir(
        amb.porta,
        "GET",
        "/api/v1/avisos/nao-e-ref",
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(alheio.status, 404);
    assert_eq!(alheio.codigo(), "aviso.nao_encontrado");
    assert_eq!(alheio.corpo, inexistente.corpo);
    assert_eq!(alheio.corpo, malformado.corpo);

    // Leitura de id alheio: 404 igual ao inexistente; o aviso da Ana segue não lido.
    let la = ler(&amb, TOK_BOB, &id_ana).await;
    let li = ler(&amb, TOK_BOB, "aviso_000000000000000000000000").await;
    assert_eq!(la.status, 404);
    assert_eq!(la.corpo, li.corpo);

    // Lote com id alheio: nada marcado.
    let m = marcar_lidos(&amb, TOK_BOB, json!({ "ids": [id_ana] })).await;
    assert_eq!(m.status, 200, "{:?}", m.json());
    assert_eq!(m.json()["marcados"], 0);
    let l = por_ti(&amb, TOK_ANA, "?filtro=nao_lidos").await;
    assert_eq!(nao_lidos(&l), 1);

    // A dona marca por /leituras.
    let ok = ler(&amb, TOK_ANA, &id_ana).await;
    assert_eq!(ok.status, 200, "{:?}", ok.json());
    assert_eq!(ok.json()["marcado"], true);
    assert_eq!(ok.json()["contadores"]["nao_lidos_total"], 0);
}

// ------------------------------------------------------------ 3. Permissões e entrada

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_permissoes_e_entrada_invalida() {
    let amb = subir().await;

    // Membro não emite para outra pessoa; administrador emite.
    let r = emitir(
        &amb,
        TOK_ANA,
        json!({ "destinatario": "bob", "titulo": "Oi" }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = emitir(
        &amb,
        TOK_ADM,
        json!({ "destinatario": "bob", "titulo": "Do adm" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let lb = por_ti(&amb, TOK_BOB, "").await;
    assert_eq!(itens(&lb).len(), 1);
    assert_eq!(itens(&lb)[0]["origem_tipo"], "pessoa");

    // Serviço sem o escopo `avisos:emitir` e so_apps não emitem (com o escopo:
    // `t6_avisos_servico.rs`).
    let r = emitir(&amb, TOK_SVC, json!({ "titulo": "Robô" })).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = emitir(&amb, TOK_SO_APPS, json!({ "titulo": "So apps" })).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.somente_apps");

    // so_apps não usa marcar-lidos (deve usar /leituras).
    let r = marcar_lidos(&amb, TOK_SO_APPS, json!({})).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Mutação sem X-Nucleo-Acao.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "titulo": "Sem ação" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/por-ti/avisos/marcar-lidos",
        &[bearer(TOK_ANA), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Sem login: 401 antes de tudo.
    let r = pedir(amb.porta, "GET", "/api/v1/por-ti/avisos", &[], None).await;
    assert_eq!(r.status, 401);

    // Entrada inválida.
    for corpo in [
        json!({ "titulo": "" }),
        json!({ "titulo": "x".repeat(141) }),
        json!({ "titulo": "ok", "detalhe": "y".repeat(301) }),
        json!({ "titulo": "ok", "categoria": "qualquer" }),
        json!({ "titulo": "ok", "campo_estranho": 1 }),
        json!({ "titulo": "ok", "rota_destino": "https://fora.invalid/" }),
        json!({ "titulo": "ok", "chave_dedupe": "supressao:x" }),
    ] {
        let r = emitir(&amb, TOK_ANA, corpo.clone()).await;
        assert_eq!(r.status, 400, "{corpo} → {:?}", r.json());
    }
    let r = por_ti(&amb, TOK_ANA, "?filtro=tudo").await;
    assert_eq!(r.status, 400);
    let r = marcar_lidos(&amb, TOK_ANA, json!({ "ids": [] })).await;
    assert_eq!(r.status, 400);
    let r = marcar_lidos(&amb, TOK_ANA, json!({ "ids": ["a"], "filtro": "todos" })).await;
    assert_eq!(r.status, 400);
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/leituras",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(&json!({ "recurso_tipo": "Aviso!", "recurso_id": "x" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ 4. Aviso de app (HMAC)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_aviso_de_app_assinatura_replay_e_destinatarios() {
    let amb = subir().await;
    semear_app(&amb).await;
    let agora = servico::util::agora_unix();

    let corpo = json!({
        "destino": { "pessoas": ["ana", "bob", "fantasma"] },
        "titulo": "Pedido novo",
        "detalhe": "Chegou um pedido.",
        "assunto_id": "pedido:42",
    })
    .to_string();

    // Assinatura errada (outro segredo) e app inexistente: a mesma 401, o mesmo corpo.
    let nonce = nonce_novo();
    let errada = aviso_app(
        &amb,
        APP,
        &assinar(OUTRO_SEGREDO, agora, &nonce, &corpo),
        &corpo,
    )
    .await;
    let sem_app = aviso_app(
        &amb,
        "nao-existe",
        &assinar(SEGREDO_APP, agora, &nonce_novo(), &corpo),
        &corpo,
    )
    .await;
    let sem_cab = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/apps/{APP}/avisos"),
        &[],
        Some(&corpo),
    )
    .await;
    assert_eq!(errada.status, 401, "{:?}", errada.json());
    assert_eq!(errada.codigo(), "app.aviso_assinatura_invalida");
    assert_eq!(errada.corpo, sem_app.corpo);
    assert_eq!(errada.corpo, sem_cab.corpo);

    // Corpo trocado depois de assinar: 401.
    let sig = assinar(SEGREDO_APP, agora, &nonce_novo(), &corpo);
    let r = aviso_app(&amb, APP, &sig, &corpo.replace("42", "43")).await;
    assert_eq!(r.status, 401);

    // Fora da janela de 5 min: 401.
    let velho = assinar(SEGREDO_APP, agora - 400, &nonce_novo(), &corpo);
    let r = aviso_app(&amb, APP, &velho, &corpo).await;
    assert_eq!(r.status, 401);

    // A assinatura errada não gastou o nonce: o mesmo nonce, assinado certo, passa.
    let sig_ok = assinar(SEGREDO_APP, agora, &nonce, &corpo);
    let r = aviso_app(&amb, APP, &sig_ok, &corpo).await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    // Sem oráculo: só `ok`, nem contagem de entregues.
    assert_eq!(r.json(), json!({ "ok": true }));

    // Replay do mesmo pedido: 409.
    let r = aviso_app(&amb, APP, &sig_ok, &corpo).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "app.aviso_repetido");

    // Só Ana (acesso explícito) recebeu; Bob (só membro da área) não.
    let la = por_ti(&amb, TOK_ANA, "").await;
    let da_app: Vec<Value> = itens(&la)
        .into_iter()
        .filter(|i| i["origem_tipo"] == "app")
        .collect();
    assert_eq!(da_app.len(), 1);
    assert_eq!(da_app[0]["origem_id"], APP);
    assert_eq!(da_app[0]["rota_destino"], format!("/apps/{APP}/abrir"));
    let lb = por_ti(&amb, TOK_BOB, "").await;
    assert!(itens(&lb).iter().all(|i| i["origem_tipo"] != "app"));

    // Mesmo assunto_id com nonce novo: deduplica (ocorrências 2), não cria outro.
    let r = aviso_app_ok(
        &amb,
        &json!({
            "destino": { "pessoa": "ana" },
            "titulo": "Pedido novo",
            "detalhe": "De novo.",
            "assunto_id": "pedido:42",
        }),
    )
    .await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    let la = por_ti(&amb, TOK_ANA, "").await;
    let da_app: Vec<Value> = itens(&la)
        .into_iter()
        .filter(|i| i["origem_tipo"] == "app")
        .collect();
    assert_eq!(da_app.len(), 1);
    assert_eq!(da_app[0]["ocorrencias"], 2);

    // Mais de 50 destinatários: 400 (assinatura válida).
    let muitos: Vec<String> = (0..51).map(|i| format!("p{i}")).collect();
    let r = aviso_app_ok(
        &amb,
        &json!({ "destino": { "pessoas": muitos }, "titulo": "Muitos" }),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Campo desconhecido: 400.
    let r = aviso_app_ok(
        &amb,
        &json!({ "destino": { "pessoa": "ana" }, "titulo": "x", "extra": true }),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Corpo acima do teto: 413 antes de olhar a assinatura.
    let enorme = format!(
        "{{\"destino\":{{\"pessoa\":\"ana\"}},\"titulo\":\"{}\"}}",
        "z".repeat(17 * 1024)
    );
    let r = aviso_app(&amb, APP, "t=1,n=nonce-qualquer-123,sig=00", &enorme).await;
    assert_eq!(r.status, 413, "{:?}", r.json());

    // Por papel: só quem tem aquele papel no app (soapps tem `leitura`).
    let r = aviso_app_ok(
        &amb,
        &json!({ "destino": { "papel_app": "leitura" }, "titulo": "Para leitores" }),
    )
    .await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    let ls = por_ti(&amb, TOK_SO_APPS, "").await;
    assert_eq!(ls.status, 200, "{:?}", ls.json());
    let do_so = itens(&ls);
    assert_eq!(do_so.len(), 1);
    assert_eq!(do_so[0]["titulo"], "Para leitores");
    let la = por_ti(&amb, TOK_ANA, "").await;
    assert!(itens(&la).iter().all(|i| i["titulo"] != "Para leitores"));

    // so_apps lê o aviso do app por /leituras (marcar-lidos é recusado para ele).
    let id = do_so[0]["id"].as_str().unwrap();
    let r = ler(&amb, TOK_SO_APPS, id).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["marcado"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_aviso_de_app_teto_de_60_por_hora() {
    let amb = subir().await;
    semear_app(&amb).await;
    let corpo = json!({ "destino": { "pessoa": "ana" }, "titulo": "Tique" });
    for i in 0..60 {
        let r = aviso_app_ok(&amb, &corpo).await;
        assert_eq!(r.status, 202, "aviso {i}: {:?}", r.json());
    }
    let r = aviso_app_ok(&amb, &corpo).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "app.limite_avisos");
    assert!(r.h("retry-after").is_some());
}

// ------------------------------------------------------------ 5. Revisão

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_por_ti_cursor_duas_paginas_disjuntas_e_cursor_malformado() {
    let amb = subir().await;
    for i in 0..5 {
        let r = emitir(&amb, TOK_ANA, json!({ "titulo": format!("Aviso {i}") })).await;
        assert_eq!(r.status, 201, "{:?}", r.json());
    }
    let p1 = por_ti(&amb, TOK_ANA, "?limite=2").await;
    assert_eq!(p1.status, 200, "{:?}", p1.json());
    let c1 = p1.json()["proximo_cursor"].as_str().unwrap().to_owned();
    let p2 = por_ti(&amb, TOK_ANA, &format!("?limite=2&cursor={c1}")).await;
    assert_eq!(p2.status, 200, "{:?}", p2.json());
    let c2 = p2.json()["proximo_cursor"].as_str().unwrap().to_owned();
    let p3 = por_ti(&amb, TOK_ANA, &format!("?limite=2&cursor={c2}")).await;
    assert_eq!(p3.status, 200, "{:?}", p3.json());
    assert!(p3.json()["proximo_cursor"].is_null());

    let ids = |r: &Resp| -> Vec<String> {
        itens(r)
            .iter()
            .map(|i| i["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (a, b, c) = (ids(&p1), ids(&p2), ids(&p3));
    assert_eq!((a.len(), b.len(), c.len()), (2, 2, 1));
    let mut todos: Vec<String> = a.iter().chain(&b).chain(&c).cloned().collect();
    todos.sort();
    todos.dedup();
    assert_eq!(todos.len(), 5, "páginas se cruzaram: {a:?} {b:?} {c:?}");

    for ruim in ["zz", "abc", "00", &"6".repeat(400)] {
        let r = por_ti(&amb, TOK_ANA, &format!("?cursor={ruim}")).await;
        assert_eq!(r.status, 400, "cursor {ruim}: {:?}", r.json());
    }
    // Cursor bem formado de outra pessoa não vaza nada: o filtro é sempre o destinatário.
    let r = por_ti(&amb, TOK_BOB, &format!("?cursor={c1}")).await;
    assert_eq!(r.status, 200);
    assert!(itens(&r).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_aviso_de_app_por_papel_alcanca_conta_depois_da_milesima() {
    let amb = subir().await;
    semear_app(&amb).await;
    // 1.100 contas ativas que vêm antes de `soapps` na ordem de `pessoa` (`a-…` < `ana` < `soapps`).
    let hash = sessao_web::derivar(i2_comum::SENHA).expect("derivar senha");
    let agora = servico::util::agora_unix();
    let pool = amb.srv.banco.pool_nucleo();
    let mut tx = pool.begin().await.unwrap();
    for i in 0..1_100 {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'usuario', 'completo', 'ativa', 'local', ?4, ?5, ?5)",
        )
        .bind(format!("a-{i:04}"))
        .bind(format!("a-{i:04}@exemplo.invalid"))
        .bind(format!("Conta {i}"))
        .bind(&hash)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let r = aviso_app_ok(
        &amb,
        &json!({ "destino": { "papel_app": "leitura" }, "titulo": "Depois do corte" }),
    )
    .await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    let ls = por_ti(&amb, TOK_SO_APPS, "").await;
    assert!(
        itens(&ls).iter().any(|i| i["titulo"] == "Depois do corte"),
        "{:?}",
        ls.json()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_aviso_de_app_balde_por_ip_nao_depende_do_slug() {
    let amb = subir().await;
    semear_app(&amb).await;
    // Slugs inventados e o app real, todos sem assinatura válida: a mesma 401 até o teto do IP,
    // depois 429 para qualquer slug (inclusive o real). Nada separa app que existe do que não.
    let mut primeira: Option<Vec<u8>> = None;
    for i in 0..120 {
        let slug = if i % 2 == 0 {
            format!("inventado-{i}")
        } else {
            APP.to_owned()
        };
        let r = aviso_app(&amb, &slug, "t=1,n=nonce-qualquer-123,sig=00", "{}").await;
        assert_eq!(r.status, 401, "pedido {i}: {:?}", r.json());
        match &primeira {
            None => primeira = Some(r.corpo.clone()),
            Some(c) => assert_eq!(&r.corpo, c),
        }
    }
    for slug in ["outro-inventado", APP] {
        let r = aviso_app(&amb, slug, "t=1,n=nonce-qualquer-123,sig=00", "{}").await;
        assert_eq!(r.status, 429, "{slug}: {:?}", r.json());
        assert_eq!(r.codigo(), "acesso.taxa_excedida");
        assert!(r.h("retry-after").is_some());
    }
}

// ------------------------------------------------------------ R2: sino do lembrete, host real

/// Avisos não lidos de `tok` cujo título é exatamente `titulo`.
async fn avisos_com_titulo(amb: &Ambiente, tok: &str, titulo: &str) -> Vec<Value> {
    let l = por_ti(amb, tok, "?filtro=nao_lidos").await;
    assert_eq!(l.status, 200, "{:?}", l.json());
    itens(&l)
        .into_iter()
        .filter(|i| i["titulo"] == titulo)
        .collect()
}

/// R2 (alto 2): o lembrete de uma vez que a pessoa deixa toca o sino central pelo host
/// **real** da agenda (`HostAgendaReal` do `NucleoDominio` → C6), ponta a ponta pela API: criar
/// pela tela, "mandar agora" e ler em "Por ti". Antes o host real herdava o `avisar_sino` vazio do
/// trait e só o host de teste (que captura) via o aviso. O agendado de uma vez do próprio agente
/// (`origem = 'agente'`), fechado pelo mesmo host, não toca.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_lembrete_de_uma_vez_da_pessoa_toca_o_sino_central_pelo_host_real() {
    let amb = subir().await;
    let agora_ms = servico::util::agora_unix() * 1000;
    let mutacao = [bearer(TOK_ANA), origem(), acao()];

    // 1) Agendado de uma vez do próprio agente, sem conversa: fecha pelo host real e NÃO toca.
    //    Vai primeiro: se ele tocasse, o aviso dele estaria gravado antes do da pessoa.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/agendados",
        &mutacao,
        Some(
            &json!({ "texto": "Semente da identidade", "quando": agora_ms + 7_200_000 })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let semente = r.json()["id"].as_i64().unwrap();
    let n = amb.nucleo.pool_nucleo();
    let email: String = sqlx::query_scalar("SELECT email FROM agendados WHERE id = ?1")
        .bind(semente)
        .fetch_one(n)
        .await
        .unwrap();
    let servidor = PessoaAgenda {
        email: email.clone(),
        nome: String::new(),
        via: "servidor".to_owned(),
        usuario: "ana".to_owned(),
        eh_ponte: false,
    };
    let do_agente = amb
        .nucleo
        .agendados
        .agendar_pela_tela(
            &servidor,
            &EntradaCriarAgendado {
                texto: "Conferir o deploy sozinho".to_owned(),
                quando: Some(agora_ms + 3_600_000),
                repetir: Some(0),
                area_trabalho: Some("trabalho".to_owned()),
                ..EntradaCriarAgendado::default()
            },
            "trabalho",
            agora_ms,
        )
        .await
        .expect("agendado do agente");
    let origem_agente: String = sqlx::query_scalar("SELECT origem FROM agendados WHERE id = ?1")
        .bind(do_agente)
        .fetch_one(n)
        .await
        .unwrap();
    assert_eq!(origem_agente, "agente");
    let res = amb
        .nucleo
        .agendados
        .mandar_agendado(
            &servidor,
            do_agente,
            OpcoesMandarAgendado {
                agora: true,
                forcar: false,
                so_pessoa: false,
            },
            agora_ms,
        )
        .await
        .expect("mandar o agendado do agente");
    assert!(
        matches!(
            res,
            ResultadoMandarAgendado::Caixa {
                de_agente: true,
                ..
            }
        ),
        "{res:?}"
    );

    // 2) Lembrete de uma vez da pessoa, criado e mandado pela API (tela com login).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/agendados",
        &mutacao,
        Some(&json!({ "texto": "Ligar pro contador", "quando": agora_ms + 3_600_000 }).to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id = r.json()["id"].as_i64().unwrap();
    assert!(
        avisos_com_titulo(&amb, TOK_ANA, "Lembrete: Ligar pro contador")
            .await
            .is_empty(),
        "criar o lembrete não toca o sino"
    );
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/agendados/{id}/mandar-agora"),
        &mutacao,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["via"], "caixa");
    assert_eq!(r.json()["de_agente"], false);

    // O host grava no C6 em tarefa própria: espera curta até o aviso aparecer em "Por ti".
    let mut achados = Vec::new();
    for _ in 0..100 {
        achados = avisos_com_titulo(&amb, TOK_ANA, "Lembrete: Ligar pro contador").await;
        if !achados.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        achados.len(),
        1,
        "o sino central não recebeu o lembrete: {achados:?}"
    );
    let aviso = &achados[0];
    assert_eq!(aviso["origem_tipo"], "sistema");
    assert_eq!(aviso["origem_id"], format!("agendado-entregue-{id}"));
    assert_eq!(aviso["rota_destino"], "/#agendados");
    assert_eq!(aviso["gravidade"], "info");
    assert_eq!(aviso["ocorrencias"], 1);
    assert!(
        aviso["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("Ligar pro contador"),
        "{aviso:?}"
    );

    // O do agente não tocou (o dele teria sido gravado antes do da pessoa), e Bob não recebe.
    let l = por_ti(&amb, TOK_ANA, "?filtro=nao_lidos").await;
    assert!(
        itens(&l).iter().all(|i| {
            !i["titulo"]
                .as_str()
                .unwrap_or_default()
                .contains("Conferir o deploy sozinho")
                && !i["origem_id"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(&format!("agendado-entregue-{do_agente}"))
        }),
        "{:?}",
        l.json()
    );
    assert!(
        avisos_com_titulo(&amb, TOK_BOB, "Lembrete: Ligar pro contador")
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2l_por_ti_enriquece_sessao_e_isola_dono() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo();
    let agora = servico::util::agora_unix();
    let agora_ms = agora * 1000;

    // 1) Semeia conversas + servico_sessoes de Ana (vivas) e de Bob (alheia), mais uma conversa
    // de Ana sem linha em servico_sessoes (histórico antigo que daria 404).
    let sessoes_seed = [
        (501_i64, "ana@exemplo.invalid", "sess-ana-duv", "ana", true),
        (502_i64, "ana@exemplo.invalid", "sess-ana-conc", "ana", true),
        (503_i64, "ana@exemplo.invalid", "sess-ana-ag", "ana", true),
        (504_i64, "ana@exemplo.invalid", "sess-ana-troca", "ana", true),
        (505_i64, "ana@exemplo.invalid", "sess-ana-morta", "ana", false),
        (601_i64, "bob@exemplo.invalid", "sess-bob-priv", "bob", true),
    ];
    for (cid, email, sid, dono, viva) in sessoes_seed {
        sqlx::query(
            "INSERT INTO conversas (id, email, agente, sessao, titulo, area, estado, aberta, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'claude', ?3, 'Teste', 'trabalho', 'ativa', 1, ?4, ?4)",
        )
        .bind(cid)
        .bind(email)
        .bind(sid)
        .bind(agora_ms)
        .execute(pool)
        .await
        .unwrap();
        if viva {
            sqlx::query(
                "INSERT INTO servico_sessoes (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
                 VALUES (?1, 'no-1', ?2, 'trabalho', 'livre', '{}', ?3)",
            )
            .bind(sid)
            .bind(dono)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    sqlx::query(
        "INSERT INTO duvidas (id, email, conversa_id, pergunta, estado, criado_em) \
         VALUES (701, 'ana@exemplo.invalid', 501, 'Pergunta Ana', 'aberta', ?1), \
                (702, 'bob@exemplo.invalid', 601, 'Pergunta Bob', 'aberta', ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO agendados (id, email, conversa_id, texto, quando, estado, criado_em, atualizado_em) \
         VALUES (801, 'ana@exemplo.invalid', 503, 'Lembrete chat', ?1, 'pendente', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO trocas (id, email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (901, 'ana@exemplo.invalid', 'pedido', 504, 0, 502, 'Troca', 'Oi', 'aberta', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    // 2) Insere avisos no formato real gravado pelo sistema (/#duvidas, /#agendados e rota vazia).
    let avisos_seed = [
        (
            "aviso_duv_000001",
            "00000000000000000000000000000001",
            "duvida-701",
            "/#duvidas",
            "Dúvida Ana",
        ),
        (
            "aviso_fisc_00002",
            "00000000000000000000000000000002",
            "fiscal-acao-701",
            "/#duvidas",
            "Fiscal Ana",
        ),
        (
            "aviso_conc_00003",
            "00000000000000000000000000000003",
            "concluida-502-1798058825",
            "/#duvidas",
            "Concluída Ana",
        ),
        (
            "aviso_ag_0000004",
            "00000000000000000000000000000004",
            "agendado-entregue-801",
            "/#agendados",
            "Agendado Ana",
        ),
        (
            "aviso_tr_0000005",
            "00000000000000000000000000000005",
            "espera-troca-901",
            "",
            "Troca Ana",
        ),
        (
            "aviso_morta_0006",
            "00000000000000000000000000000006",
            "concluida-505-1798058825",
            "/#duvidas",
            "Sessão sem servico_sessoes",
        ),
        (
            "aviso_bob_000007",
            "00000000000000000000000000000007",
            "duvida-702",
            "/#duvidas",
            "Tentativa cross-tenant",
        ),
    ];
    for (idx, (aid, rpush, orig, rota, tit)) in avisos_seed.iter().enumerate() {
        sqlx::query(
            "INSERT INTO avisos_central \
             (id, ref_push, destinatario, origem_tipo, origem_id, chave_dedupe, categoria_push, gravidade, \
              titulo, detalhe, rota_destino, sinais_texto_json, ocorrencias, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'ana', 'sistema', ?3, ?3, 'aviso', 'info', ?4, 'det', ?5, '[]', 1, ?6, ?6)",
        )
        .bind(aid)
        .bind(rpush)
        .bind(orig)
        .bind(tit)
        .bind(rota)
        .bind(agora + idx as i64)
        .execute(pool)
        .await
        .unwrap();
    }

    // 3) Listagem /api/v1/por-ti/avisos enriquece sessao + conversa_id preservando rota_destino
    let l = por_ti(&amb, TOK_ANA, "?filtro=nao_lidos").await;
    assert_eq!(l.status, 200, "{:?}", l.json());
    let por_id: std::collections::HashMap<String, Value> = itens(&l)
        .into_iter()
        .map(|it| (it["id"].as_str().unwrap().to_owned(), it))
        .collect();

    assert_eq!(por_id["aviso_duv_000001"]["sessao"], "sess-ana-duv");
    assert_eq!(por_id["aviso_duv_000001"]["conversa_id"], 501);
    assert_eq!(por_id["aviso_duv_000001"]["rota_destino"], "/#duvidas");

    assert_eq!(por_id["aviso_fisc_00002"]["sessao"], "sess-ana-duv");
    assert_eq!(por_id["aviso_fisc_00002"]["conversa_id"], 501);

    assert_eq!(por_id["aviso_conc_00003"]["sessao"], "sess-ana-conc");
    assert_eq!(por_id["aviso_conc_00003"]["conversa_id"], 502);

    assert_eq!(por_id["aviso_ag_0000004"]["sessao"], "sess-ana-ag");
    assert_eq!(por_id["aviso_ag_0000004"]["conversa_id"], 503);
    assert_eq!(por_id["aviso_ag_0000004"]["rota_destino"], "/#agendados");

    assert_eq!(por_id["aviso_tr_0000005"]["sessao"], "sess-ana-troca");
    assert_eq!(por_id["aviso_tr_0000005"]["conversa_id"], 504);

    // Sessão fora de servico_sessoes e sessão de outro usuário NÃO vazam
    assert!(
        por_id["aviso_morta_0006"].get("sessao").is_none(),
        "{:?}",
        por_id["aviso_morta_0006"]
    );
    assert!(
        por_id["aviso_bob_000007"].get("sessao").is_none(),
        "{:?}",
        por_id["aviso_bob_000007"]
    );

    // 4) Detalhe GET /api/v1/avisos/{ref} também traz sessao e conversa_id para conta completa
    let det = pedir(
        amb.porta,
        "GET",
        "/api/v1/avisos/00000000000000000000000000000001",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(det.status, 200, "{:?}", det.json());
    assert_eq!(det.json()["sessao"], "sess-ana-duv");
    assert_eq!(det.json()["conversa_id"], 501);
}
