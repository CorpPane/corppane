//! N3B Busca geral (`busca_v1.rs`): `GET /api/v1/busca` unificando conversas, tarefas,
//! Drive, Wiki, memórias e arquivos da área, com isolamento por pessoa, nó e área,
//! exclusão de arquivos sensíveis (`PS-A6`) e sessões substituídas por failover, além
//! dos bloqueios de ator (`401`, `403` serviço/`so_apps`) e validação de parâmetros.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashSet;

use i2_comum::*;
use serde_json::{Value, json};
use servico::banco::{self, NOS, SESSOES};
use servico::config::AreaConfig;

fn cab_get(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

fn cab_post(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn email_de(amb: &Ambiente, pessoa: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .unwrap()
        .email
}

fn gravar_no(amb: &Ambiente, no_id: &str, dono: &str, autorizados: &[&str]) {
    let no = servico::canal::No {
        no: no_id.to_owned(),
        chave_publica: "chave-pub-teste".to_owned(),
        impressao_digital: "sha256:teste".to_owned(),
        dono: dono.to_owned(),
        autorizados: autorizados.iter().map(|s| (*s).to_owned()).collect(),
        estado: "ativo".to_owned(),
        maquina: no_id.to_owned(),
        nome: Some(no_id.to_owned()),
        usuario: dono.to_owned(),
        motor: Some("0.1.0".to_owned()),
        ultimo_seq: 0,
        epoca: None,
        versao_incompativel: false,
        ultimo_no_estado: None,
        sinal_de_vida: None,
        criado_em: "2026-12-23T10:00:00Z".to_owned(),
    };
    amb.srv
        .banco
        .transacao(|tx| banco::gravar(tx, NOS, no_id, &no))
        .unwrap();
}

struct SeedSessao<'a> {
    sid: &'a str,
    dono: &'a str,
    no_id: &'a str,
    area: &'a str,
    titulo: &'a str,
    agente: &'a str,
    substituida_por: Option<&'a str>,
}

fn gravar_sessao(amb: &Ambiente, seed: SeedSessao<'_>) {
    let mut obj = json!({
        "sessao": seed.sid,
        "dono_sessao": seed.dono,
        "no": seed.no_id,
        "area": seed.area,
        "titulo": seed.titulo,
        "agente": seed.agente,
        "pasta": amb.raiz_trabalho.to_string_lossy(),
        "estado": if seed.substituida_por.is_some() { "fechada" } else { "ativa" },
        "criada_em": "2026-12-23T10:00:00Z",
        "atualizada_em": "2026-12-23T12:00:00Z",
    });
    if let Some(sub) = seed.substituida_por {
        obj["substituida_por"] = json!(sub);
    }
    amb.srv
        .banco
        .transacao(|tx| banco::gravar(tx, SESSOES, seed.sid, &obj))
        .unwrap();
}

struct SeedConversa<'a> {
    id: i64,
    email: &'a str,
    sid: &'a str,
    area_trab: &'a str,
    titulo: &'a str,
    resumo: &'a str,
    agente: &'a str,
}

async fn gravar_conversa(amb: &Ambiente, seed: SeedConversa<'_>) {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (id, email, agente, sessao, titulo, area, area_trabalho, resumo, \
         estado, orquestrada, situacao, cwd, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, 'ativa', 1, 'esperando', '/tmp', ?8, ?8, ?8)",
    )
    .bind(seed.id)
    .bind(seed.email)
    .bind(seed.agente)
    .bind(seed.sid)
    .bind(seed.titulo)
    .bind(seed.area_trab)
    .bind(seed.resumo)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

async fn definir_area_ativa(porta: u16, tok: &str, area: &str) {
    let r = pedir(
        porta,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        &cab_post(tok),
        Some(&json!({ "area": area }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "area-ativa {area}: {:?}", r.json());
}

async fn semear_conhecimento(porta: u16, tok: &str, area: &str, palavra: &str) {
    definir_area_ativa(porta, tok, area).await;

    let r = pedir(
        porta,
        "POST",
        "/api/orq/drive/arquivo",
        &cab_post(tok),
        Some(
            &json!({
                "caminho": format!("relatorios/{palavra}-plano.md"),
                "conteudo": format!("documento drive {palavra}"),
                "nota": "v1"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "drive {area}: {:?}", r.json());

    let r = pedir(
        porta,
        "POST",
        "/api/orq/memorias",
        &cab_post(tok),
        Some(
            &json!({
                "escopo": "global",
                "tipo": "regra",
                "titulo": format!("Regra {palavra}"),
                "conteudo": format!("decisao duradoura sobre {palavra}")
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "memoria {area}: {:?}", r.json());

    let slug = format!("wiki-{area}-{palavra}");
    let r = pedir(
        porta,
        "POST",
        "/api/orq/wiki/projetos",
        &cab_post(tok),
        Some(
            &json!({
                "nome": format!("Wiki {palavra}"),
                "slug": slug,
                "descricao": "",
                "template": "geral",
                "auto_ingerir": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "wiki projeto {area}: {:?}", r.json());

    let r = pedir(
        porta,
        "POST",
        "/api/orq/wiki/paginas",
        &cab_post(tok),
        Some(
            &json!({
                "projeto": slug,
                "caminho": format!("wiki/{palavra}.md"),
                "conteudo": format!("# Guia {palavra}\n\ndocumentacao wiki sobre {palavra}"),
                "nota": "v1"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "wiki pagina {area}: {:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busca_global_reune_todas_as_fontes_e_filtra_sensiveis_e_failover() {
    let amb = subir().await;
    let email_adm = email_de(&amb, "adm");
    gravar_no(&amb, "no-busca", "adm", &["bob"]);

    // 1. Conversa ativa + sessão substituída por failover (não deve aparecer).
    gravar_sessao(
        &amb,
        SeedSessao {
            sid: "ses-orcamento-ativa",
            dono: "adm",
            no_id: "no-busca",
            area: "trabalho",
            titulo: "@dev-infra · Revisão de orçamento",
            agente: "claude",
            substituida_por: None,
        },
    );
    gravar_conversa(
        &amb,
        SeedConversa {
            id: 9101,
            email: &email_adm,
            sid: "ses-orcamento-ativa",
            area_trab: "trabalho",
            titulo: "@dev-infra · Revisão de orçamento",
            resumo: "Planejamento do orçamento D1 e metas de latência",
            agente: "claude",
        },
    )
    .await;
    gravar_sessao(
        &amb,
        SeedSessao {
            sid: "ses-orcamento-velha",
            dono: "adm",
            no_id: "no-busca",
            area: "trabalho",
            titulo: "Orçamento antigo substituído",
            agente: "claude",
            substituida_por: Some("ses-orcamento-ativa"),
        },
    );

    // 2. Tarefas da área trabalho.
    let pasta_tar = amb.srv.cfg.pasta_dados.join("nucleo-n2").join("tarefas");
    std::fs::create_dir_all(&pasta_tar).unwrap();
    std::fs::write(
        pasta_tar.join("area-trabalho.json"),
        json!({
            "tipo": "retrato",
            "em": servico::nucleo::agora_ms(),
            "area": "trabalho",
            "tarefas": [{
                "id": "tar-orcamento-1",
                "titulo": "Fechar orçamento trimestral",
                "status": "prontas",
                "objetivo": "Consolidar custos mensais do orçamento",
                "atualizada": servico::nucleo::agora_ms()
            }],
            "concluidas": []
        })
        .to_string(),
    )
    .unwrap();

    // 3, 4, 5. Drive, Memória e Wiki.
    semear_conhecimento(amb.porta, TOK_ADM, "trabalho", "orcamento").await;

    // 6. Arquivos da VPS: regular visível, sensível trancado (.env), oculto (.git) e pasta.
    std::fs::write(amb.raiz_trabalho.join("docs/orcamento-q4.md"), "plano q4").unwrap();
    std::fs::write(amb.raiz_trabalho.join("orcamento.env"), "SEGREDO=123").unwrap();
    std::fs::create_dir_all(amb.raiz_trabalho.join(".git")).unwrap();
    std::fs::write(amb.raiz_trabalho.join(".git/orcamento"), "git-interno").unwrap();
    std::fs::create_dir_all(amb.raiz_trabalho.join("orcamento-pasta")).unwrap();

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=orcamento&limite=40&area=trabalho",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "busca geral: {:?}", r.json());
    let body = r.json();
    assert_eq!(body["ok"], true);
    let resultados = body["resultados"].as_array().unwrap();
    let tipos: HashSet<&str> = resultados
        .iter()
        .filter_map(|it| it["tipo"].as_str())
        .collect();
    for esperado in ["conversa", "tarefa", "drive", "wiki", "memoria", "arquivo"] {
        assert!(
            tipos.contains(esperado),
            "faltou tipo {esperado} em {resultados:?}"
        );
    }

    // Conversa devolve o UUID da sessão (abrível em GET /api/v1/sessoes/{id}) e omite failover.
    let convs: Vec<&Value> = resultados
        .iter()
        .filter(|it| it["tipo"] == "conversa")
        .collect();
    assert_eq!(convs.len(), 1, "convs={convs:?}");
    assert_eq!(convs[0]["id"], "ses-orcamento-ativa");
    let r_ses = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessoes/ses-orcamento-ativa",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_ses.status, 200, "sessão devolvida precisa abrir");

    // Arquivos não vazam .env (PS-A6), .git nem diretório.
    let arqs: Vec<&str> = resultados
        .iter()
        .filter(|it| it["tipo"] == "arquivo")
        .filter_map(|it| it["caminho"].as_str())
        .collect();
    assert!(arqs.contains(&"docs/orcamento-q4.md"), "arqs={arqs:?}");
    assert!(
        !arqs
            .iter()
            .any(|c| c.contains(".env") || c.contains(".git") || *c == "orcamento-pasta"),
        "vazou arquivo sensível ou pasta: {arqs:?}"
    );

    // Atalhos #conversa e @agente anunciados na dica da UI.
    let r_num = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=%239101&area=trabalho",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_num.status, 200);
    assert!(
        r_num.json()["resultados"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["tipo"] == "conversa" && it["id"] == "ses-orcamento-ativa"),
        "atalho #9101: {:?}",
        r_num.json()
    );

    let r_ag = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=%40dev-infra&area=trabalho",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_ag.status, 200);
    assert!(
        r_ag.json()["resultados"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["tipo"] == "conversa" && it["id"] == "ses-orcamento-ativa"),
        "atalho @dev-infra: {:?}",
        r_ag.json()
    );

    // Respeita limite curto.
    let r_lim = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=orcamento&limite=3&area=trabalho",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_lim.status, 200);
    assert!(r_lim.json()["resultados"].as_array().unwrap().len() <= 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busca_global_isola_pessoas_e_areas_e_bloqueia_atores_indevidos() {
    let amb = subir_com(|cfg| {
        let raiz_sigilo = cfg.raiz_areas.as_ref().unwrap().join("sigilo");
        std::fs::create_dir_all(raiz_sigilo.join("docs")).unwrap();
        std::fs::write(raiz_sigilo.join("docs/zebrasigilo.md"), "segredo").unwrap();
        cfg.area.push(AreaConfig {
            id: "sigilo".to_owned(),
            nome: "Sigilo".to_owned(),
            descricao: String::new(),
            caminho: raiz_sigilo,
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned()],
        });
    })
    .await;

    let email_adm = email_de(&amb, "adm");
    gravar_no(&amb, "no-sigilo", "adm", &["bob"]);

    // Sessão privada do adm na área trabalho (bob NÃO pode ver).
    gravar_sessao(
        &amb,
        SeedSessao {
            sid: "ses-adm-trab",
            dono: "adm",
            no_id: "no-sigilo",
            area: "trabalho",
            titulo: "Conversa zebrasigilo do adm",
            agente: "claude",
            substituida_por: None,
        },
    );
    gravar_conversa(
        &amb,
        SeedConversa {
            id: 9201,
            email: &email_adm,
            sid: "ses-adm-trab",
            area_trab: "trabalho",
            titulo: "Conversa zebrasigilo do adm",
            resumo: "Detalhe zebrasigilo exclusivo",
            agente: "claude",
        },
    )
    .await;

    // Conhecimento (Drive, Wiki, Memória) na área sigilo (só adm).
    semear_conhecimento(amb.porta, TOK_ADM, "sigilo", "zebrasigilo").await;

    // 1. Sem login -> 401.
    let r_401 = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo",
        &[origem()],
        None,
    )
    .await;
    assert_eq!(r_401.status, 401);

    // 2. Serviço -> 403.
    let r_svc = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo",
        &cab_get(TOK_SVC),
        None,
    )
    .await;
    assert_eq!(r_svc.status, 403);

    // 3. Conta so_apps -> 403.
    let r_soapps = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo",
        &cab_get(TOK_SO_APPS),
        None,
    )
    .await;
    assert_eq!(r_soapps.status, 403);

    // 4. Bob pedindo área sigilo -> 403.
    let r_bob_sigilo = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo&area=sigilo",
        &cab_get(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r_bob_sigilo.status, 403);

    // 5. Bob sem área ou em trabalho -> 200 vazio (zero vazamento de sigilo e de conversas do adm).
    for url in [
        "/api/v1/busca?q=zebrasigilo",
        "/api/v1/busca?q=zebrasigilo&area=trabalho",
    ] {
        let r = pedir(amb.porta, "GET", url, &cab_get(TOK_BOB), None).await;
        assert_eq!(r.status, 200, "{url}: {:?}", r.json());
        assert_eq!(
            r.json()["resultados"].as_array().unwrap().len(),
            0,
            "bob não deveria ver nada em {url}: {:?}",
            r.json()
        );
    }

    // 6. Adm pedindo ?area=trabalho -> vê apenas sua conversa de trabalho, sem dados da área sigilo.
    let r_adm_trab = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo&area=trabalho",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_adm_trab.status, 200);
    let itens_trab = r_adm_trab.json()["resultados"].as_array().unwrap().clone();
    assert_eq!(itens_trab.len(), 1, "adm em trabalho: {itens_trab:?}");
    assert_eq!(itens_trab[0]["tipo"], "conversa");
    assert_eq!(itens_trab[0]["id"], "ses-adm-trab");

    // 7. Adm pedindo ?area=sigilo -> vê Drive, Wiki, Memória e Arquivo de sigilo (sem a conversa de trabalho).
    let r_adm_sig = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo&area=sigilo",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_adm_sig.status, 200);
    let itens_sig = r_adm_sig.json()["resultados"].as_array().unwrap().clone();
    let tipos_sig: HashSet<&str> = itens_sig
        .iter()
        .filter_map(|it| it["tipo"].as_str())
        .collect();
    for esperado in ["drive", "wiki", "memoria", "arquivo"] {
        assert!(
            tipos_sig.contains(esperado),
            "faltou {esperado} em sigilo: {itens_sig:?}"
        );
    }
    assert!(
        !tipos_sig.contains("conversa"),
        "conversa de trabalho vazou para sigilo: {itens_sig:?}"
    );

    // 8. Admin pedindo área inexistente -> 404.
    let r_404 = pedir(
        amb.porta,
        "GET",
        "/api/v1/busca?q=zebrasigilo&area=nao-existe",
        &cab_get(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_404.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busca_global_valida_parametros_e_termo_curto() {
    let amb = subir().await;

    for url in ["/api/v1/busca", "/api/v1/busca?q=", "/api/v1/busca?q=a"] {
        let r = pedir(amb.porta, "GET", url, &cab_get(TOK_ADM), None).await;
        assert_eq!(r.status, 200, "{url}: {:?}", r.json());
        assert_eq!(r.json()["ok"], true);
        assert_eq!(r.json()["resultados"], json!([]));
    }

    let q_longa = "a".repeat(201);
    for url in [
        format!("/api/v1/busca?q={q_longa}"),
        "/api/v1/busca?q=teste&limite=0".to_owned(),
        "/api/v1/busca?q=teste&limite=101".to_owned(),
        "/api/v1/busca?q=teste&limite=abc".to_owned(),
    ] {
        let r = pedir(amb.porta, "GET", &url, &cab_get(TOK_ADM), None).await;
        assert_eq!(r.status, 400, "{url}: {:?}", r.json());
    }
}
