//! I-2d: C4 administração de apps, atalhos e publicados (`crates/servico/src/c4_apps.rs`).
//!
//! **Escritos e não rodados** (regra: a fatia não roda cargo); a I-2·Z roda e corrige.
//! Cobrem: login e permissão (administrador, membro, `so_apps`, serviço), `X-Nucleo-Acao` e
//! `Idempotency-Key` nas mutações, entrada inválida, atalhos com a guarda R12, publicados
//! `aovivo` (pendente de liberação fora do `time`, senha nunca devolvida, `etag_base`),
//! bilhete `no-store` e as rotas que seguem em `501`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, DOMINIO_APPS, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer,
    concreto, origem, pedir, subir, subir_com,
};
use nucleo_subir::c4::repositorio::{EntradaAppHospedado, EntradaHospedagemConfig};
use serde_json::{Value, json};
use servico::c4_apps::{ROTAS, ROTAS_PUBLICAS};
use servico::config::AreaConfig;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";

/// Rotas que seguem em `501 servidor.nao_ligado` (ajudante, snapshot).
const AINDA_501: &[(&str, &str)] = &[];

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("i2d-{n}-0123456789"))
}

/// GET com bearer.
async fn ler(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

/// Mutação completa: bearer, Origin, `X-Nucleo-Acao: 1` e `Idempotency-Key`.
async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave: &str,
    corpo: Option<&Value>,
) -> Resp {
    let txt = corpo.map(Value::to_string);
    pedir(
        a.porta,
        metodo,
        caminho,
        &[bearer(tok), origem(), acao(), idem(chave)],
        txt.as_deref(),
    )
    .await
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
                etag: "et-hosp-1".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
}

/// App hospedado `demo` na área `trabalho`, com uma chave declarada.
async fn com_app_demo(a: &Ambiente) {
    com_app(a, "demo", "area", 18431).await;
}

/// App hospedado na área `trabalho` com o `acesso_padrao` dado.
async fn com_app(a: &Ambiente, slug: &str, acesso_padrao: &str, porta: u16) {
    let manifesto = serde_json::from_value(json!({
        "versao_manifesto": 1,
        "nome": slug,
        "titulo": "Demo",
        "acesso_padrao": acesso_padrao,
        "papeis": ["administrador", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": porta },
        "comandos": { "iniciar": ["./servidor"] },
        "saude": { "caminho": "/saude" },
        "chaves": [
            { "nome": "API_TOKEN", "obrigatoria": true, "descricao": "Token do serviço" }
        ]
    }))
    .expect("manifesto de teste");
    a.nucleo
        .c4
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto,
                area_id: Some("trabalho".to_owned()),
                pasta_rel: format!("apps/{slug}"),
                palco_liberado: false,
                segredo_hmac_enc: "v2:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=".to_owned(),
                etag: format!("et-{slug}-1"),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("registrar app de teste");
}

/// Pasta `docs/site` dentro da área, origem do publicado `aovivo`.
fn com_origem(a: &Ambiente) {
    std::fs::create_dir_all(a.raiz_trabalho.join("docs/site")).unwrap();
    std::fs::write(a.raiz_trabalho.join("docs/site/index.html"), "<p>oi</p>").unwrap();
}

fn corpo_publicado(slug: &str, visibilidade: &str, senha: Option<&str>) -> Value {
    let mut v = json!({
        "slug": slug,
        "titulo": "Relatório",
        "modo": "aovivo",
        "area_id": "trabalho",
        "origem_rel": "docs/site",
        "arquivos_permitidos": ["index.html"],
        "visibilidade": visibilidade,
    });
    if let Some(s) = senha {
        v["senha"] = json!(s);
    }
    v
}

// ------------------------------------------------------------ costura

#[tokio::test]
async fn i2d_sem_credencial_toda_rota_da_401() {
    let a = subir().await;
    assert!(ROTAS_PUBLICAS.is_empty());
    for (metodo, caminho) in ROTAS {
        let r = pedir(
            a.porta,
            metodo,
            &concreto(caminho),
            &[origem(), acao()],
            None,
        )
        .await;
        assert_eq!(r.status, 401, "{metodo} {caminho}: {:?}", r.json());
    }
}

#[tokio::test]
async fn i2d_rotas_nao_ligadas_seguem_501_para_quem_administra() {
    let a = subir().await;
    for (i, (metodo, caminho)) in AINDA_501.iter().enumerate() {
        let r = mudar(
            &a,
            TOK_ADM,
            metodo,
            &concreto(caminho),
            &format!("n{i}"),
            None,
        )
        .await;
        assert_eq!(r.status, 501, "{metodo} {caminho}");
        assert_eq!(r.codigo(), "servidor.nao_ligado", "{metodo} {caminho}");
    }
}

// ------------------------------------------------------------ apps

#[tokio::test]
async fn i2d_manifestos_so_quem_administra() {
    let a = subir().await;
    com_app_demo(&a).await;
    assert_eq!(
        ler(&a, TOK_ANA, "/api/v1/apps/manifestos").await.status,
        403
    );
    assert_eq!(
        ler(&a, TOK_SVC, "/api/v1/apps/manifestos").await.status,
        403
    );
    let r = ler(&a, TOK_ADM, "/api/v1/apps/manifestos").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["apps"][0]["slug"], "demo");
    // A pasta `apps/demo` não existe na área de teste.
    assert_eq!(v["apps"][0]["pasta_ausente"], true);
    assert!(v["apps_manuais"].is_array());
}

#[tokio::test]
async fn i2d_obter_app_por_papel_e_sem_oraculo_para_so_apps() {
    let a = subir().await;
    com_app_demo(&a).await;

    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["papel_app"], "administrador");
    assert_eq!(v["area_id"], "trabalho");
    assert!(v.get("segredo_hmac_enc").is_none());

    // `so_apps` sem concessão: 403 tanto no app que existe quanto no que não existe.
    let r = ler(&a, TOK_SO_APPS, "/api/v1/apps/demo").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");
    let r = ler(&a, TOK_SO_APPS, "/api/v1/apps/nao-existe").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    assert_eq!(
        ler(&a, TOK_ADM, "/api/v1/apps/nao-existe").await.status,
        404
    );
    assert_eq!(ler(&a, TOK_ADM, "/api/v1/apps/Nao_Vale").await.status, 400);
    assert_eq!(ler(&a, TOK_SVC, "/api/v1/apps/demo").await.status, 403);
}

#[tokio::test]
async fn i2d_publicacoes_e_chaves_so_nomes_para_quem_administra() {
    let a = subir().await;
    com_app_demo(&a).await;

    assert_eq!(
        ler(&a, TOK_ANA, "/api/v1/apps/demo/publicacoes")
            .await
            .status,
        403
    );
    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo/publicacoes?limite=5").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(r.json()["publicacoes"].as_array().unwrap().is_empty());
    assert_eq!(
        ler(&a, TOK_ADM, "/api/v1/apps/outro/publicacoes")
            .await
            .status,
        404
    );

    assert_eq!(
        ler(&a, TOK_ANA, "/api/v1/apps/demo/registros").await.status,
        403
    );
    assert_eq!(
        ler(&a, TOK_SVC, "/api/v1/apps/demo/registros").await.status,
        403
    );
    assert_eq!(
        ler(&a, TOK_ADM, "/api/v1/apps/nao-existe/registros")
            .await
            .status,
        404
    );
    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo/registros?linhas=50").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let vj = r.json();
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["slug"], "demo");
    assert!(vj["linhas"].is_array());
    assert!(vj["texto"].is_string());
    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo/registros?formato=texto").await;
    assert_eq!(r.status, 200);
    let ct = r.h("content-type").unwrap_or_default();
    assert!(
        ct.starts_with("text/plain"),
        "esperava text/plain, veio {ct}"
    );

    assert_eq!(
        ler(&a, TOK_BOB, "/api/v1/apps/demo/chaves").await.status,
        403
    );
    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo/chaves").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let chave = &r.json()["chaves"][0];
    assert_eq!(chave["nome"], "API_TOKEN");
    assert_eq!(chave["configurada"], false);
    // Nunca um campo de valor (C4-17.2).
    for proibido in ["valor", "valor_enc", "segredo"] {
        assert!(chave.get(proibido).is_none(), "{proibido}");
    }
}

// ------------------------------------------------------------ atalhos

#[tokio::test]
async fn i2d_atalhos_criar_repetir_alterar_remover() {
    let a = subir().await;
    let corpo =
        json!({ "nome": "Manual", "tipo": "pagina_estatica", "destino": "manual/inicio.html" });

    // Sem X-Nucleo-Acao: 403; sem Idempotency-Key: 400; membro: 403.
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/apps/atalhos",
        &[bearer(TOK_ADM), origem(), idem("a0")],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/apps/atalhos",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        mudar(
            &a,
            TOK_ANA,
            "POST",
            "/api/v1/apps/atalhos",
            "a1",
            Some(&corpo)
        )
        .await
        .status,
        403
    );

    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/atalhos",
        "a2",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id = r.json()["atalho"]["id"].as_str().unwrap().to_owned();
    // A mesma chave devolve a mesma resposta, sem criar outro.
    let r2 = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/atalhos",
        "a2",
        Some(&corpo),
    )
    .await;
    assert_eq!(r2.status, 201);
    assert_eq!(r2.json()["atalho"]["id"], id.as_str());

    let lista = ler(&a, TOK_ANA, "/api/v1/apps/atalhos").await;
    assert_eq!(lista.status, 200);
    assert_eq!(lista.json()["atalhos"].as_array().unwrap().len(), 1);
    assert_eq!(
        ler(&a, TOK_SO_APPS, "/api/v1/apps/atalhos").await.status,
        403
    );

    let r = mudar(
        &a,
        TOK_ADM,
        "PATCH",
        &format!("/api/v1/apps/atalhos/{id}"),
        "a3",
        Some(&json!({ "nome": "Manual novo", "ordem": 3 })),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["atalho"]["nome"], "Manual novo");
    assert_eq!(r.json()["atalho"]["ordem"], 3);

    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("/api/v1/apps/atalhos/{id}"),
        "a4",
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("/api/v1/apps/atalhos/{id}"),
        "a5",
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let r = mudar(
        &a,
        TOK_ADM,
        "PATCH",
        "/api/v1/apps/atalhos/nao-ha",
        "a6",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn i2d_atalho_externo_passa_pela_guarda_r12() {
    let a = subir().await;
    for (i, destino) in [
        "http://exemplo.com/",
        "https://127.0.0.1/",
        "https://169.254.169.254/latest",
        "https://portal.exemplo.invalid/",
        "https://exemplo.com:8443/",
        "https://localhost/",
    ]
    .iter()
    .enumerate()
    {
        let corpo = json!({ "nome": "Fora", "tipo": "url_externa", "destino": destino });
        let r = mudar(
            &a,
            TOK_ADM,
            "POST",
            "/api/v1/apps/atalhos",
            &format!("r{i}"),
            Some(&corpo),
        )
        .await;
        assert_eq!(r.status, 400, "{destino}: {:?}", r.json());
    }
    // Campo desconhecido: 400 antes do banco.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/apps/atalhos",
        "r9",
        Some(&json!({ "nome": "x", "tipo": "pagina_estatica", "destino": "a/b.html", "extra": 1 })),
    )
    .await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ publicados

#[tokio::test]
async fn i2d_publicado_aovivo_time_nasce_liberado_e_senha_fica_pendente() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "p1",
        Some(&corpo_publicado("relatorio", "time", None)),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    assert_eq!(r.json()["pendente_liberacao"], false);
    assert_eq!(r.json()["publicado"]["visibilidade_exibida"], "equipe");

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "p2",
        Some(&corpo_publicado(
            "com-senha",
            "senha",
            Some("senha-boa-123"),
        )),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    // Sem Nível 3 ligado, exposição fora do time espera o `liberar` (PUB-15).
    assert_eq!(r.json()["pendente_liberacao"], true);

    let lista = ler(&a, TOK_ANA, "/api/v1/publicados").await;
    assert_eq!(lista.status, 200);
    let txt = String::from_utf8_lossy(&lista.corpo).into_owned();
    assert!(!txt.contains("senha_hash"));
    assert!(!txt.contains("$argon2id$"));
    assert_eq!(lista.json()["publicados"].as_array().unwrap().len(), 2);

    let r = ler(&a, TOK_SO_APPS, "/api/v1/publicados").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");
}

#[tokio::test]
async fn i2d_publicado_entrada_invalida_e_modos_nao_ligados() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);

    // E1: foto ligada; pasta como arquivo principal não é extensão do caderno (C4-27.2).
    let mut foto = corpo_publicado("foto1", "time", None);
    foto["modo"] = json!("foto");
    let r = mudar(&a, TOK_ANA, "POST", "/api/v1/publicados", "q1", Some(&foto)).await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.codigo(), "publicado.extensao_nao_permitida");

    let mut sem_pasta = corpo_publicado("sem-pasta", "time", None);
    sem_pasta["origem_rel"] = json!("docs/nao-existe");
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "q2",
        Some(&sem_pasta),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "publicado.origem_invalida");

    let mut fuga = corpo_publicado("fuga", "time", None);
    fuga["origem_rel"] = json!("../../etc");
    let r = mudar(&a, TOK_ANA, "POST", "/api/v1/publicados", "q3", Some(&fuga)).await;
    assert_eq!(r.status, 400);

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "q4",
        Some(&corpo_publicado("curta", "senha", Some("123"))),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "publicado.senha_invalida");

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "q5",
        Some(&corpo_publicado(
            "time-com-senha",
            "time",
            Some("senha-boa-123"),
        )),
    )
    .await;
    assert_eq!(r.status, 400);

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "q6",
        Some(&corpo_publicado("Slug_Ruim", "time", None)),
    )
    .await;
    assert_eq!(r.status, 400);

    let mut outra_area = corpo_publicado("outra", "time", None);
    outra_area["area_id"] = json!("nao-existe");
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "q7",
        Some(&outra_area),
    )
    .await;
    assert_eq!(r.status, 403);

    assert_eq!(
        mudar(
            &a,
            TOK_SVC,
            "POST",
            "/api/v1/publicados",
            "q8",
            Some(&corpo_publicado("svc", "time", None))
        )
        .await
        .status,
        403
    );
}

#[tokio::test]
async fn i2d_patch_publicado_so_dono_ou_admin_com_etag() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "e1",
        Some(&corpo_publicado("rel", "time", None)),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();

    // Bob é da área, vê, mas não é dono nem administrador.
    let r = mudar(
        &a,
        TOK_BOB,
        "PATCH",
        "/api/v1/publicados/rel",
        "e2",
        Some(&json!({ "etag_base": etag, "permitir_indexacao": false })),
    )
    .await;
    assert_eq!(r.status, 403);

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "e3",
        Some(&json!({ "etag_base": "velho" })),
    )
    .await;
    assert_eq!(r.status, 409);

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "e4",
        Some(&json!({ "etag_base": etag, "titulo": "novo" })),
    )
    .await;
    // A3: título ligado (antes `501`); o CAS troca o `etag`.
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["publicado"]["titulo"], "novo");
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "e5",
        Some(&json!({ "etag_base": etag, "visibilidade": "senha", "senha": "outra-senha-456" })),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["pendente_liberacao"], true);
    assert_ne!(r.json()["publicado"]["etag"], etag.as_str());

    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/nao-ha",
        "e6",
        Some(&json!({ "etag_base": "x" })),
    )
    .await;
    assert_eq!(r.status, 404);
}

/// A3 (C4-34): `titulo`/`descricao` no `PATCH`. Dono e administrador trocam, no mesmo CAS de
/// `etag` (repetição com a mesma chave devolve a mesma resposta); o texto não entra no
/// `config_hash_sha256` (nem derruba a liberação); tamanho, controle e invisível (`M-73`) dão
/// `400 publicado.texto_invalido` sem gravar; `porta_local`/`hibernar_inativo` seguem em `501`.
#[tokio::test]
async fn a3_patch_publicado_titulo_e_descricao() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "t1",
        Some(&corpo_publicado("rel", "time", None)),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let p0 = r.json()["publicado"].clone();
    let etag0 = p0["etag"].as_str().unwrap().to_owned();
    let hash0 = p0["config_hash_sha256"].as_str().unwrap().to_owned();

    // Inválidos: nada gravado, o `etag` continua o mesmo.
    let ruins = [
        json!({ "etag_base": etag0, "titulo": "" }),
        json!({ "etag_base": etag0, "titulo": "   " }),
        json!({ "etag_base": etag0, "titulo": "a".repeat(81) }),
        json!({ "etag_base": etag0, "titulo": "com\u{7}sino" }),
        json!({ "etag_base": etag0, "titulo": "duas\nlinhas" }),
        json!({ "etag_base": etag0, "titulo": "invi\u{200B}sivel" }),
        json!({ "etag_base": etag0, "titulo": "dir\u{202E}eita" }),
        json!({ "etag_base": etag0, "descricao": "d".repeat(301) }),
        json!({ "etag_base": etag0, "descricao": "com\u{1}controle" }),
    ];
    for (i, corpo) in ruins.iter().enumerate() {
        let r = mudar(
            &a,
            TOK_ANA,
            "PATCH",
            "/api/v1/publicados/rel",
            &format!("t2-{i}"),
            Some(corpo),
        )
        .await;
        assert_eq!(r.status, 400, "{corpo}: {:?}", r.json());
        assert_eq!(r.codigo(), "publicado.texto_invalido", "{corpo}");
    }
    // Campo desconhecido: 400 (`deny_unknown_fields`).
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "t3",
        Some(&json!({ "etag_base": etag0, "nome": "x" })),
    )
    .await;
    assert_eq!(r.status, 400);

    // Limites exatos valem; as pontas são aparadas.
    let titulo80 = "t".repeat(80);
    let corpo = json!({
        "etag_base": etag0,
        "titulo": format!("  {titulo80}  "),
        "descricao": "d".repeat(300),
    });
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "t4",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let p1 = r.json()["publicado"].clone();
    assert_eq!(p1["titulo"], titulo80.as_str());
    assert_eq!(p1["descricao"].as_str().unwrap().chars().count(), 300);
    assert_eq!(
        p1["config_hash_sha256"],
        hash0.as_str(),
        "texto fora do hash"
    );
    assert_eq!(r.json()["pendente_liberacao"], false);
    let etag1 = p1["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag0);

    // Mesma chave e mesmo corpo: a mesma resposta, sem segundo CAS.
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "t4",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["publicado"]["etag"], etag1.as_str());

    // `etag_base` velho: 409, nada muda.
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/rel",
        "t5",
        Some(&json!({ "etag_base": etag0, "titulo": "Outro" })),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());

    // Bob vê (é da área), mas não é dono nem administrador: 403.
    let r = mudar(
        &a,
        TOK_BOB,
        "PATCH",
        "/api/v1/publicados/rel",
        "t6",
        Some(&json!({ "etag_base": etag1, "titulo": "Do Bob" })),
    )
    .await;
    assert_eq!(r.status, 403);

    // Administrador troca; descrição vazia apaga.
    let r = mudar(
        &a,
        TOK_ADM,
        "PATCH",
        "/api/v1/publicados/rel",
        "t7",
        Some(&json!({ "etag_base": etag1, "titulo": "Do Adm", "descricao": "" })),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["publicado"]["titulo"], "Do Adm");
    assert_eq!(r.json()["publicado"]["descricao"], "");
    let etag2 = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();

    // Inexistente: 404.
    let r = mudar(
        &a,
        TOK_ANA,
        "PATCH",
        "/api/v1/publicados/nao-ha",
        "t8",
        Some(&json!({ "etag_base": "x", "titulo": "y" })),
    )
    .await;
    assert_eq!(r.status, 404);

    // Porta e hibernação seguem em 501 (mexem em processo).
    for (i, corpo) in [
        json!({ "etag_base": etag2, "porta_local": 8080 }),
        json!({ "etag_base": etag2, "hibernar_inativo": true }),
    ]
    .iter()
    .enumerate()
    {
        let r = mudar(
            &a,
            TOK_ANA,
            "PATCH",
            "/api/v1/publicados/rel",
            &format!("t9-{i}"),
            Some(corpo),
        )
        .await;
        assert_eq!(r.status, 501, "{corpo}");
    }

    // A lista mostra o texto novo.
    let r = ler(&a, TOK_ANA, "/api/v1/publicados").await;
    assert_eq!(r.status, 200);
    assert!(
        texto_lista_tem(&r.json(), "rel", "Do Adm"),
        "{:?}",
        r.json()
    );
}

fn texto_lista_tem(v: &Value, slug: &str, titulo: &str) -> bool {
    v["publicados"]
        .as_array()
        .is_some_and(|l| l.iter().any(|p| p["slug"] == slug && p["titulo"] == titulo))
}

#[tokio::test]
async fn i2d_bilhete_de_publicado_no_store_e_fora_de_so_apps() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "b1",
        Some(&corpo_publicado("rel", "time", None)),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());

    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados/rel/bilhete",
        "b2",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v = r.json();
    assert!(v["bilhete"].as_str().is_some_and(|b| b.len() >= 32));
    assert_eq!(v["host_destino"], format!("rel.{DOMINIO_PUB}"));
    assert_eq!(
        v["url_troca"],
        format!("https://rel.{DOMINIO_PUB}/_nucleo/entrar")
    );

    // Dois pedidos, dois bilhetes (o bilhete não fica na idempotência).
    let r2 = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados/rel/bilhete",
        "b2",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r2.status, 200);
    assert_ne!(r2.json()["bilhete"], v["bilhete"]);

    let r = mudar(
        &a,
        TOK_SO_APPS,
        "POST",
        "/api/v1/publicados/rel/bilhete",
        "b3",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados/nao-ha/bilhete",
        "b4",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 404);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/publicados/rel/bilhete",
        &[bearer(TOK_ANA), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
}

// ------------------------------------------------------------ manutenção

#[tokio::test]
async fn i2d_dreno_do_c4_copia_eventos_do_publicado() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "d1",
        Some(&corpo_publicado("rel", "time", None)),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    // `criar_publicado` grava `publicado.estado` no outbox; o dreno (o mesmo da manutenção) leva.
    a.nucleo
        .c4
        .drenar_eventos_outbox(servico::util::agora_unix())
        .await
        .expect("drenar");
    let pendentes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
            .fetch_one(a.nucleo.c4.nucleo())
            .await
            .unwrap();
    assert_eq!(pendentes, 0);
}

// ------------------------------------------------------------

/// Mesmo status, código e corpo: sem oráculo de existência.
fn mesma_resposta(x: &Resp, y: &Resp) {
    assert_eq!(x.status, y.status);
    assert_eq!(x.codigo(), y.codigo());
    assert_eq!(x.corpo, y.corpo);
}

#[tokio::test]
async fn i2d_obter_app_mesma_resposta_para_existente_sem_acesso_e_inexistente() {
    let a = subir().await;
    com_app_demo(&a).await;
    com_app(&a, "restrito", "somente_admins", 18432).await;

    // `so_apps` sem concessão: 403 acesso.somente_apps igual nos dois.
    let existe = ler(&a, TOK_SO_APPS, "/api/v1/apps/demo").await;
    let nao = ler(&a, TOK_SO_APPS, "/api/v1/apps/nao-existe").await;
    assert_eq!(existe.status, 403);
    assert_eq!(existe.codigo(), "acesso.somente_apps");
    mesma_resposta(&existe, &nao);

    // Membro sem acesso (app só de admins): 404 igual ao do app que não existe.
    let existe = ler(&a, TOK_BOB, "/api/v1/apps/restrito").await;
    let nao = ler(&a, TOK_BOB, "/api/v1/apps/nao-existe").await;
    assert_eq!(existe.status, 404);
    assert_eq!(existe.codigo(), "recurso.nao_encontrado");
    mesma_resposta(&existe, &nao);

    // Quem administra vê o app e o 404 real.
    assert_eq!(ler(&a, TOK_ADM, "/api/v1/apps/restrito").await.status, 200);
    assert_eq!(
        ler(&a, TOK_ADM, "/api/v1/apps/nao-existe").await.status,
        404
    );
}

#[tokio::test]
async fn i2d_manifestos_e_chaves_recusam_quem_nao_administra() {
    let a = subir().await;
    com_app_demo(&a).await;
    for tok in [TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC] {
        let r = ler(&a, tok, "/api/v1/apps/manifestos").await;
        assert_eq!(r.status, 403, "{tok}");
        assert!(r.json().get("apps").is_none());
        let r = ler(&a, tok, "/api/v1/apps/demo/chaves").await;
        assert_eq!(r.status, 403, "{tok}");
        assert!(!String::from_utf8_lossy(&r.corpo).contains("API_TOKEN"));
    }
}

#[tokio::test]
async fn i2d_publicado_de_outra_area_nao_vaza_para_quem_nao_e_membro() {
    let a = subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().expect("raiz_areas");
        let caminho = raiz.join("outra");
        std::fs::create_dir_all(caminho.join("docs/site")).unwrap();
        std::fs::write(caminho.join("docs/site/index.html"), "<p>x</p>").unwrap();
        cfg.area.push(AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho,
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned()],
        });
    })
    .await;
    com_hospedagem(&a).await;

    let mut corpo = corpo_publicado("so-da-outra", "time", None);
    corpo["area_id"] = json!("outra");
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/publicados",
        "o1",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());

    // Ana e Bob não criaram, não são da área e não administram: não aparece nem abre.
    for (i, tok) in [TOK_ANA, TOK_BOB].iter().enumerate() {
        let lista = ler(&a, tok, "/api/v1/publicados").await;
        assert_eq!(lista.status, 200);
        assert!(!String::from_utf8_lossy(&lista.corpo).contains("so-da-outra"));
        let r = mudar(
            &a,
            tok,
            "POST",
            "/api/v1/publicados/so-da-outra/bilhete",
            &format!("o2{i}"),
            Some(&json!({})),
        )
        .await;
        assert_eq!(r.status, 404);
        let r = mudar(
            &a,
            tok,
            "PATCH",
            "/api/v1/publicados/so-da-outra",
            &format!("o3{i}"),
            Some(&json!({ "etag_base": "x" })),
        )
        .await;
        assert_eq!(r.status, 404);
    }
    let lista = ler(&a, TOK_ADM, "/api/v1/publicados").await;
    assert!(String::from_utf8_lossy(&lista.corpo).contains("so-da-outra"));
}

#[tokio::test]
async fn i2d_biblioteca_separa_apps_e_plugins_e_marca_instalados() {
    let a = subir().await;
    com_app_demo(&a).await;

    let so = ler(&a, TOK_SO_APPS, "/api/v1/biblioteca").await;
    assert_eq!(so.status, 403);
    assert_eq!(so.codigo(), "acesso.somente_apps");

    let r = ler(&a, TOK_ADM, "/api/v1/biblioteca").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["ok"], true);
    let apps = j["apps"].as_array().expect("apps array");
    let plugins = j["plugins"].as_array().expect("plugins array");
    assert!(!apps.is_empty());
    assert!(!plugins.is_empty());
    assert!(
        apps.iter()
            .all(|i| i["tipo"] == "app" && i["revisao_ia_obrigatoria"] == true)
    );
    assert!(
        plugins
            .iter()
            .all(|i| i["tipo"] == "plugin" && i["revisao_ia_obrigatoria"] == true)
    );
}

#[tokio::test]
async fn i2d_app_icone_le_svg_confinado_e_404_quando_ausente() {
    let a = subir().await;
    com_app_demo(&a).await;
    com_app(&a, "restrito", "somente_admins", 18432).await;

    let sem = ler(&a, TOK_ADM, "/api/v1/apps/demo/icone").await;
    assert_eq!(sem.status, 404);

    let pasta_demo = a.raiz_trabalho.join("apps/demo");
    std::fs::create_dir_all(&pasta_demo).unwrap();
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"></svg>";
    std::fs::write(pasta_demo.join("icone.svg"), svg).unwrap();

    let pasta_restrito = a.raiz_trabalho.join("apps/restrito");
    std::fs::create_dir_all(&pasta_restrito).unwrap();
    std::fs::write(pasta_restrito.join("icone.svg"), svg).unwrap();

    let ok = ler(&a, TOK_ADM, "/api/v1/apps/demo/icone").await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.h("content-type"), Some("image/svg+xml; charset=utf-8"));
    assert_eq!(ok.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(String::from_utf8_lossy(&ok.corpo), svg);

    // `so_apps` sem concessão recebe 403; Bob não administra o app restrito: 404 uniforme.
    assert_eq!(
        ler(&a, TOK_SO_APPS, "/api/v1/apps/demo/icone").await.status,
        403
    );
    assert_eq!(
        ler(&a, TOK_BOB, "/api/v1/apps/restrito/icone").await.status,
        404
    );
}

#[tokio::test]
async fn registros_app_normaliza_em_segundos_e_milissegundos() {
    let a = subir().await;
    com_app_demo(&a).await;

    for (detalhe, em) in [
        ("evento_segundos", 1_700_000_000_i64),
        ("evento_milissegundos", 1_700_000_005_000_i64),
    ] {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES ('adm@exemplo.invalid', 'sistema', 'app.teste', 'app:demo', ?1, ?2)",
        )
        .bind(detalhe)
        .bind(em)
        .execute(a.nucleo.pool_eventos())
        .await
        .unwrap();
    }

    let r = ler(&a, TOK_ADM, "/api/v1/apps/demo/registros?linhas=20").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    let texto = v["texto"].as_str().unwrap();
    assert!(
        texto.contains("2023-11-14T22:13:20"),
        "timestamp em segundos mal formatado: {texto}"
    );
    assert!(
        texto.contains("2023-11-14T22:13:25"),
        "timestamp em ms não foi normalizado para ISO válido: {texto}"
    );
}

#[tokio::test]
async fn post_publicados_valida_titulo_e_descricao_400_sem_500() {
    let a = subir().await;
    com_hospedagem(&a).await;
    com_origem(&a);

    let a81 = "a".repeat(81);
    let d301 = "d".repeat(301);
    let titulo_88 =
        "Estudo Antes × Depois — Módulo de Sincronização Fiscal V0078 e Pacote 29–31/12/2026 XXXX";
    assert_eq!(titulo_88.chars().count(), 88);
    let ruins = [
        ("", ""),
        ("   ", ""),
        (a81.as_str(), ""),
        (titulo_88, ""),
        ("com\u{7}sino", ""),
        ("duas\nlinhas", ""),
        ("invi\u{200B}sivel", ""),
        ("dir\u{202E}eita", ""),
        ("Título ok", d301.as_str()),
        ("Título ok", "com\u{1}controle"),
    ];
    for (i, (titulo, descricao)) in ruins.iter().enumerate() {
        let mut corpo = corpo_publicado(&format!("pub-ruim-{i}"), "time", None);
        corpo["titulo"] = json!(titulo);
        if !descricao.is_empty() {
            corpo["descricao"] = json!(descricao);
        }
        let r = mudar(
            &a,
            TOK_ANA,
            "POST",
            "/api/v1/publicados",
            &format!("pub-texto-ruim-{i}"),
            Some(&corpo),
        )
        .await;
        assert_eq!(r.status, 400, "caso {i}: {:?}", r.json());
        assert_eq!(r.codigo(), "publicado.texto_invalido", "caso {i}");
    }

    let lista = ler(&a, TOK_ANA, "/api/v1/publicados").await;
    assert_eq!(lista.status, 200);
    assert_eq!(
        lista.json()["publicados"].as_array().unwrap().len(),
        0,
        "nenhum publicado inválido pode entrar"
    );

    // Limites exatos (80 e 300) com espaços nas pontas são aceitos e aparados.
    let titulo_80 = "t".repeat(80);
    let desc_300 = "d".repeat(300);
    let mut corpo_ok = corpo_publicado("pub-texto-ok", "time", None);
    corpo_ok["titulo"] = json!(format!("  {titulo_80}  "));
    corpo_ok["descricao"] = json!(format!("  {desc_300}  "));
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/publicados",
        "pub-texto-ok-1",
        Some(&corpo_ok),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let pub_ok = &r.json()["publicado"];
    assert_eq!(pub_ok["titulo"], titulo_80.as_str());
    assert_eq!(pub_ok["descricao"], desc_300.as_str());
}
