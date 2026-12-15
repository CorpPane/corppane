//! Publicados: ligar/desligar a cópia (`POST /api/v1/publicados/{slug}/ligar`) e republicar a
//! cópia (`POST /api/v1/publicados/{slug}/republicar`).
//!
//! **Escritos e não rodados** (sem cargo nesta fatia; quem compila é o chefe). Cobrem:
//! - dono desliga e liga com CAS por `etag`: estado, `etag` novo, lançador e conteúdo somem e
//!   voltam, sessão do publicado revogada, auditoria `publicado.desligar`/`publicado.ligar`;
//! - repetição com a mesma `Idempotency-Key` devolve a resposta guardada (mesmo com o `etag` já
//!   trocado); pedir o estado em que já está não grava nem audita;
//! - `etag_base` velho: `409 publicado.etag_conflito` com `detalhes.etag_atual`, nada gravado;
//! - duas chamadas ao mesmo tempo com o mesmo `etag_base`: uma `200`, a outra `409`, uma auditoria;
//! - permissões: membro que não é dono `403`; publicado de área alheia `404`; `so_apps` `403`;
//!   dona que perdeu a área não religa (`403`), mas desliga;
//! - `aovivo` liga e desliga como a cópia (CAS por `etag`, sessão revogada, conteúdo some e
//!   volta, a pasta fica); `docker` responde `501` com o motivo, sem mudar nada e sem pedir prova;
//! - religar publicado `publico` desligado: Nível 3 de administrador (`publicados.ligar`);
//! - `erro_manifesto` não liga (`409 publicado.estado_invalido`); campo a mais no corpo `400`.
//!
//! Republicar:
//! - dono republica: o host serve o conteúdo novo, a cópia antiga some do disco (sobra uma
//!   pasta, a do `origem_sha256` novo), `origem_alterada` zera, senha e liberação ficam, uma
//!   auditoria `publicado.republicado`; repetição com a mesma chave devolve a resposta guardada;
//! - corrida com o mesmo `etag_base`: um `200`, o outro `409` (`etag_conflito` ou `em_preparo`),
//!   sem cópia órfã;
//! - origem acima do teto (201 arquivos): `422`, linha e cópia atuais intactas;
//! - permissões: membro que não é dono `403`; área alheia `404`; `so_apps` `403`; dona que
//!   perdeu a área ou ficou `somente_leitura` `403` (exige escrita); administrador fora da lista
//!   da área `403`; `etag_base` velho `409`;
//! - transação que falha depois de uma cópia nova (gatilho de teste): a cópia nova sai, a atual
//!   fica; pasta de cópia incompleta que volta a ser pedida é refeita, não reaproveitada, e a
//!   completa é reaproveitada; cópia no ar refeita com o CAS perdido continua no disco servindo;
//! - `aovivo` `422 publicado.republicar_so_foto`; `docker` `501` com motivo; campo a mais `400`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{
    Ambiente, DOMINIO_APPS, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, acao, bearer, origem,
    pedir, subir, subir_com,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_subir::c4::repositorio::EntradaHospedagemConfig;
use serde_json::{Value, json};
use servico::config::AreaConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const HEX_APROVADO: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

// ------------------------------------------------------------ apoio HTTP

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("lr-{n}-0123456789"))
}

async fn mudar(a: &Ambiente, tok: &str, caminho: &str, chave: &str, corpo: &Value) -> Resp {
    let txt = corpo.to_string();
    pedir(
        a.porta,
        "POST",
        caminho,
        &[bearer(tok), origem(), acao(), idem(chave)],
        Some(&txt),
    )
    .await
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

/// `GET /` no host isolado do publicado: status e a resposta inteira (cabeçalhos e corpo).
async fn get_no_host(porta: u16, host: &str) -> (u16, String) {
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
        .unwrap();
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let st = txt
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    (st, txt)
}

async fn status_no_host(porta: u16, host: &str) -> u16 {
    get_no_host(porta, host).await.0
}

async fn status_lancador(a: &Ambiente, slug: &str) -> u16 {
    pedir(
        a.porta,
        "GET",
        &format!("/publicados/{slug}/abrir"),
        &[],
        None,
    )
    .await
    .status
}

// ------------------------------------------------------------ preparo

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
                etag: "et-hosp-lr".to_owned(),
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

/// Publicado `foto` criado pela rota por `tok` na `area` (principal `site/index.html` + `css`).
async fn foto_de(a: &Ambiente, tok: &str, area: &str, raiz: &std::path::Path, slug: &str) -> Value {
    std::fs::create_dir_all(raiz.join("site/css")).unwrap();
    std::fs::write(raiz.join("site/index.html"), "<p>versao-um</p>").unwrap();
    std::fs::write(raiz.join("site/css/a.css"), "p{color:red}").unwrap();
    let r = mudar(
        a,
        tok,
        "/api/v1/publicados",
        &format!("cria-{slug}"),
        &json!({
            "slug": slug,
            "titulo": "Relatório",
            "modo": "foto",
            "area_id": area,
            "origem_rel": "site/index.html",
            "arquivos_permitidos": ["css"],
            "visibilidade": "time",
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    r.json()["publicado"].clone()
}

async fn foto_da_ana(a: &Ambiente, slug: &str) -> Value {
    foto_de(a, TOK_ANA, "trabalho", &a.raiz_trabalho, slug).await
}

/// Abre o publicado ao público já liberado (`PUB-15`), direto no banco; o `etag` não muda.
async fn expor_publico_liberado(a: &Ambiente, slug: &str) {
    sqlx::query(
        "UPDATE publicados SET visibilidade = 'publico', config_hash_sha256 = ?1, \
         aprovacao_hash_sha256 = ?1, liberado_por = 'adm', liberado_em = ?2 WHERE slug = ?3",
    )
    .bind(HEX_APROVADO)
    .bind(servico::util::agora_unix())
    .bind(slug)
    .execute(a.nucleo.c4.nucleo())
    .await
    .expect("expor publicado");
    servico::c4_ponte::invalidar_dominios();
}

async fn linha(a: &Ambiente, slug: &str) -> nucleo_subir::c4::repositorio::PublicadoLinha {
    a.nucleo
        .c4
        .obter_publicado(slug)
        .await
        .unwrap()
        .expect("publicado existe")
}

async fn auditorias(a: &Ambiente, acao: &str, slug: &str) -> usize {
    a.nucleo
        .c4
        .listar_auditoria(500)
        .await
        .unwrap()
        .iter()
        .filter(|r| r.acao == acao && r.alvo == slug)
        .count()
}

fn ligar(ligado: bool, etag: &str) -> Value {
    json!({ "ligado": ligado, "etag_base": etag })
}

fn caminho(slug: &str) -> String {
    format!("/api/v1/publicados/{slug}/ligar")
}

// ------------------------------------------------------------ apoio Nível 3 (como z7_c4.rs)

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("lr-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

async fn confirmar_n3(amb: &Ambiente, acao: &str, alvo: &Value) -> String {
    let id = novo_id();
    let resumo = servico::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo: acao,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: agora,
        })
        .await
        .expect("criar desafio");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    id
}

// ------------------------------------------------------------ ligar e desligar

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_dono_desliga_e_liga_com_cas_e_auditoria() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    expor_publico_liberado(&a, "rel").await;
    let host = format!("rel.{DOMINIO_PUB}");
    assert_eq!(status_no_host(a.porta, &host).await, 200);
    assert_eq!(status_lancador(&a, "rel").await, 200);
    let etag0 = p["etag"].as_str().unwrap().to_owned();

    let r = mudar(&a, TOK_ANA, &caminho("rel"), "d1", &ligar(false, &etag0)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let v = r.json();
    assert_eq!(v["mudou"], true);
    assert_eq!(v["publicado"]["estado"], "desligado");
    let etag1 = v["publicado"]["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag0);
    // Desligar não mexe na liberação (estado fora do config_hash).
    assert_eq!(v["publicado"]["pendente_liberacao"], false);
    assert_eq!(status_no_host(a.porta, &host).await, 404);
    assert_eq!(status_lancador(&a, "rel").await, 404);
    assert_eq!(auditorias(&a, "publicado.desligar", "rel").await, 1);

    // Mesma chave, mesmo corpo: a resposta guardada, sem 409 pelo etag que já mudou.
    let r = mudar(&a, TOK_ANA, &caminho("rel"), "d1", &ligar(false, &etag0)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["publicado"]["etag"], etag1.as_str());
    assert_eq!(auditorias(&a, "publicado.desligar", "rel").await, 1);

    // Religar público desligado pede Nível 3 de administrador (ver o teste próprio); aqui
    // volta para `time` para a dona religar sozinha.
    sqlx::query("UPDATE publicados SET visibilidade = 'time' WHERE slug = 'rel'")
        .execute(a.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = mudar(&a, TOK_ANA, &caminho("rel"), "l1", &ligar(true, &etag1)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["publicado"]["estado"], "ativo");
    assert_eq!(linha(&a, "rel").await.estado, "ativo");
    assert_eq!(status_lancador(&a, "rel").await, 200);
    assert_eq!(auditorias(&a, "publicado.ligar", "rel").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_desligar_revoga_sessoes_e_bilhetes_do_publicado() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let r = mudar(
        &a,
        TOK_ANA,
        "/api/v1/publicados/rel/bilhete",
        "b1",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_ANA, &caminho("rel"), "d1", &ligar(false, etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let vivos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM bilhetes_app WHERE tipo_alvo = 'publicado' AND alvo_slug = 'rel' \
         AND consumido_em IS NULL AND revogado_em IS NULL",
    )
    .fetch_one(a.nucleo.c4.nucleo())
    .await
    .unwrap();
    assert_eq!(vivos, 0, "bilhete não usado revogado na mesma transação");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_estado_igual_nao_grava_nem_audita() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_ANA, &caminho("rel"), "l0", &ligar(true, etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["mudou"], false);
    assert_eq!(linha(&a, "rel").await.etag, etag);
    assert_eq!(auditorias(&a, "publicado.ligar", "rel").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_etag_velho_da_409_sem_gravar() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho("rel"),
        "v1",
        &ligar(false, "et-velho"),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.etag_conflito");
    assert_eq!(r.json()["erro"]["detalhes"]["etag_atual"], p["etag"]);
    let l = linha(&a, "rel").await;
    assert_eq!(l.estado, "ativo");
    assert_eq!(l.etag, p["etag"].as_str().unwrap());
    assert_eq!(auditorias(&a, "publicado.desligar", "rel").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ligar_corrida_um_grava_e_o_outro_recebe_409() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let etag = p["etag"].as_str().unwrap().to_owned();
    let corpo = ligar(false, &etag);
    let rota = caminho("rel");
    let (r1, r2) = tokio::join!(
        mudar(&a, TOK_ANA, &rota, "c1", &corpo),
        mudar(&a, TOK_ADM, &rota, "c2", &corpo),
    );
    let mut st = [r1.status, r2.status];
    st.sort_unstable();
    assert_eq!(st, [200, 409], "{} / {}", texto(&r1), texto(&r2));
    let perdedor = if r1.status == 409 { &r1 } else { &r2 };
    assert_eq!(perdedor.codigo(), "publicado.etag_conflito");
    assert_eq!(linha(&a, "rel").await.estado, "desligado");
    assert_eq!(auditorias(&a, "publicado.desligar", "rel").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_membro_que_nao_e_dono_recebe_403() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let etag = p["etag"].as_str().unwrap();
    // Bob é membro da área e vê o publicado, mas não o criou nem administra.
    let r = mudar(&a, TOK_BOB, &caminho("rel"), "m1", &ligar(false, etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(linha(&a, "rel").await.estado, "ativo");
    // Conta só de apps nem chega ao publicado.
    let r = mudar(&a, TOK_SO_APPS, &caminho("rel"), "m2", &ligar(false, etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.somente_apps");
    // Administrador pode.
    let r = mudar(&a, TOK_ADM, &caminho("rel"), "m3", &ligar(false, etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

/// Área `outra` só com `adm` e `bob`: Ana não é membro.
async fn subir_com_area_alheia() -> Ambiente {
    subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().unwrap().join("outra");
        std::fs::create_dir_all(&raiz).unwrap();
        cfg.area.push(AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho: raiz,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned(), "bob".to_owned()],
        });
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_publicado_de_area_alheia_da_404() {
    let a = subir_com_area_alheia().await;
    com_hospedagem(&a).await;
    let raiz = a.srv.cfg.raiz_areas.clone().unwrap().join("outra");
    let p = foto_de(&a, TOK_BOB, "outra", &raiz, "dobob").await;
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_ANA, &caminho("dobob"), "x1", &ligar(false, etag)).await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(linha(&a, "dobob").await.estado, "ativo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_dona_fora_da_area_desliga_mas_nao_religa() {
    let a = subir_com_area_alheia().await;
    com_hospedagem(&a).await;
    let raiz = a.srv.cfg.raiz_areas.clone().unwrap().join("outra");
    let p = foto_de(&a, TOK_BOB, "outra", &raiz, "dobob").await;
    // Bob sai da área (pela rota, com o Nível 3 dela): continua dono, desliga, mas não volta a
    // expor o conteúdo da área.
    let id = confirmar_n3(
        &a,
        "areas.membro_remover",
        &json!({ "area": "outra", "pessoa": "bob" }),
    )
    .await;
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/outra/membros/bob",
        &[bearer(TOK_ADM), origem(), acao(), idem("sai-bob")],
        Some(&json!({ "desafio_id": id }).to_string()),
    )
    .await;
    assert!(r.status == 200 || r.status == 202, "{}", texto(&r));
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_BOB, &caminho("dobob"), "f1", &ligar(false, etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();
    let r = mudar(&a, TOK_BOB, &caminho("dobob"), "f2", &ligar(true, &etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(linha(&a, "dobob").await.estado, "desligado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_aovivo_de_verdade_e_docker_501_com_motivo() {
    let a = subir().await;
    com_hospedagem(&a).await;
    std::fs::create_dir_all(a.raiz_trabalho.join("docs/site")).unwrap();
    std::fs::write(a.raiz_trabalho.join("docs/site/index.html"), "<p>oi</p>").unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        "/api/v1/publicados",
        "cria-vivo",
        &json!({
            "slug": "vivo",
            "titulo": "Ao vivo",
            "modo": "aovivo",
            "area_id": "trabalho",
            "origem_rel": "docs/site",
            "arquivos_permitidos": ["index.html"],
            "visibilidade": "time",
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    expor_publico_liberado(&a, "vivo").await;
    let host = format!("vivo.{DOMINIO_PUB}");
    let (st, txt) = get_no_host(a.porta, &host).await;
    assert_eq!(st, 200, "{txt}");
    assert!(txt.contains("<p>oi</p>"), "{txt}");
    let etag = linha(&a, "vivo").await.etag;

    // Desliga: 200, estado `desligado`, etag novo, conteúdo some (404), pasta intacta.
    let r = mudar(&a, TOK_ANA, &caminho("vivo"), "a1", &ligar(false, &etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["mudou"], true);
    assert_eq!(r.json()["publicado"]["estado"], "desligado");
    let l = linha(&a, "vivo").await;
    assert_eq!(l.estado, "desligado");
    assert_ne!(l.etag, etag);
    assert_eq!(status_no_host(a.porta, &host).await, 404);
    assert!(a.raiz_trabalho.join("docs/site/index.html").is_file());
    assert_eq!(auditorias(&a, "publicado.desligar", "vivo").await, 1);

    // `etag_base` velho: 409, nada muda.
    let r = mudar(&a, TOK_ANA, &caminho("vivo"), "a2", &ligar(true, &etag)).await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(linha(&a, "vivo").await.estado, "desligado");

    // Religar um `publico` liberado pede Nível 3 (como a foto); `time` liga direto.
    sqlx::query(
        "UPDATE publicados SET visibilidade = 'time', aprovacao_hash_sha256 = NULL, \
         liberado_por = NULL, liberado_em = NULL WHERE slug = 'vivo'",
    )
    .execute(a.nucleo.c4.nucleo())
    .await
    .expect("voltar a time");
    let r = mudar(&a, TOK_ANA, &caminho("vivo"), "a3", &ligar(true, &l.etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(linha(&a, "vivo").await.estado, "ativo");
    assert_eq!(auditorias(&a, "publicado.ligar", "vivo").await, 1);
    // `time` sem sessão: o host volta a responder (303 ao lançador), não 404.
    assert_eq!(status_no_host(a.porta, &host).await, 303);

    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, porta_local, \
         container_nome, estado, config_hash_sha256, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('prog', 'Programa', 'docker', 'trabalho', 'apps/prog', 18777, 'orq-prog', \
         'ativo', ?1, 'adm', ?2, ?2, 'et-prog')",
    )
    .bind("b".repeat(64))
    .bind(agora)
    .execute(a.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado docker");
    // Sem `desafio_id`: o 501 vem antes de qualquer prova.
    let r = mudar(
        &a,
        TOK_ADM,
        &caminho("prog"),
        "a2",
        &ligar(false, "et-prog"),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "publicado.modo_exige_ajudante"
    );
    assert_eq!(linha(&a, "prog").await.estado, "ativo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_publico_desligado_exige_nivel3_de_administrador() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    expor_publico_liberado(&a, "rel").await;
    // Desligar não pede prova.
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho("rel"),
        "n0",
        &ligar(false, p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();

    let r = mudar(&a, TOK_ANA, &caminho("rel"), "n1", &ligar(true, &etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_requer_administrador");
    let r = mudar(&a, TOK_ADM, &caminho("rel"), "n2", &ligar(true, &etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(linha(&a, "rel").await.estado, "desligado");

    let id = confirmar_n3(&a, "publicados.ligar", &json!({ "publicado": "rel" })).await;
    let r = mudar(
        &a,
        TOK_ADM,
        &caminho("rel"),
        "n3",
        &json!({ "ligado": true, "etag_base": etag, "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["publicado"]["estado"], "ativo");
    assert_eq!(r.json()["publicado"]["pendente_liberacao"], false);
    assert_eq!(
        status_no_host(a.porta, &format!("rel.{DOMINIO_PUB}")).await,
        200
    );

    // Hibernado também não serve no host estático: religar público hibernado exige Nível 3.
    let etag_ativo = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE publicados SET estado = 'hibernado' WHERE slug = 'rel'")
        .execute(a.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = mudar(
        &a,
        TOK_ADM,
        &caminho("rel"),
        "n4",
        &ligar(true, &etag_ativo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(linha(&a, "rel").await.estado, "hibernado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ligar_estado_de_erro_e_corpo_estranho_sao_recusados() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho("rel"),
        "e0",
        &json!({ "ligado": false, "etag_base": etag, "estado": "desligado" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    sqlx::query("UPDATE publicados SET estado = 'erro_manifesto' WHERE slug = 'rel'")
        .execute(a.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = mudar(&a, TOK_ANA, &caminho("rel"), "e1", &ligar(true, etag)).await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.estado_invalido");
    assert_eq!(linha(&a, "rel").await.estado, "erro_manifesto");
}

// ------------------------------------------------------------ republicar a cópia

fn republicar(etag: &str) -> Value {
    json!({ "etag_base": etag })
}

fn caminho_rep(slug: &str) -> String {
    format!("/api/v1/publicados/{slug}/republicar")
}

/// Pastas de cópia do publicado no disco (`<pasta_dados>/publicados/<slug>/<sha>`), em ordem.
fn copias_no_disco(a: &Ambiente, slug: &str) -> Vec<String> {
    let dir = a.srv.cfg.pasta_dados.join("publicados").join(slug);
    let mut v: Vec<String> = std::fs::read_dir(&dir)
        .map(|it| {
            it.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Nada de preparo esquecido na raiz das cópias (`.preparo-<slug>-*`).
fn preparos_soltos(a: &Ambiente) -> usize {
    std::fs::read_dir(a.srv.cfg.pasta_dados.join("publicados"))
        .map(|it| {
            it.filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".preparo-")
            })
            .count()
        })
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_dono_troca_a_copia_e_apaga_a_antiga() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    expor_publico_liberado(&a, "rel").await;
    sqlx::query("UPDATE publicados SET origem_alterada = 1 WHERE slug = 'rel'")
        .execute(a.nucleo.c4.nucleo())
        .await
        .unwrap();
    let antes = linha(&a, "rel").await;
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![antes.origem_sha256.clone()]
    );
    let host = format!("rel.{DOMINIO_PUB}");
    let (st, txt) = get_no_host(a.porta, &host).await;
    assert_eq!(st, 200);
    assert!(txt.contains("versao-um"), "{txt}");

    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    std::fs::write(a.raiz_trabalho.join("site/css/b.css"), "p{margin:0}").unwrap();
    let etag0 = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_ANA, &caminho_rep("rel"), "r1", &republicar(etag0)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let v = r.json();
    assert_eq!(v["foto"]["itens"], 3);
    assert_eq!(v["pendente_liberacao"], false);
    let etag1 = v["publicado"]["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag0);

    let depois = linha(&a, "rel").await;
    assert_ne!(depois.origem_sha256, antes.origem_sha256);
    assert_eq!(depois.origem_alterada, 0);
    assert_eq!(depois.itens_qtd, 3);
    assert_eq!(depois.estado, "ativo");
    // Senha, visibilidade e liberação PUB-15 ficam como estavam.
    assert_eq!(depois.visibilidade, "publico");
    assert_eq!(depois.versao_senha, antes.versao_senha);
    assert_eq!(depois.aprovacao_hash_sha256.as_deref(), Some(HEX_APROVADO));
    assert_eq!(depois.config_hash_sha256, antes.config_hash_sha256);
    // Só a cópia nova no disco, nenhum preparo esquecido.
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![depois.origem_sha256.clone()]
    );
    assert_eq!(preparos_soltos(&a), 0);
    let (st, txt) = get_no_host(a.porta, &host).await;
    assert_eq!(st, 200);
    assert!(txt.contains("versao-dois"), "{txt}");
    assert!(!txt.contains("versao-um"), "{txt}");
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 1);

    // Mesma chave, mesmo corpo: a resposta guardada, sem 409 pelo etag que já mudou.
    let r = mudar(&a, TOK_ANA, &caminho_rep("rel"), "r1", &republicar(etag0)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["publicado"]["etag"], etag1.as_str());
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 1);

    // Sem mudança na origem: grava (etag novo) e a cópia, a mesma, continua no disco.
    let r = mudar(&a, TOK_ANA, &caminho_rep("rel"), "r2", &republicar(&etag1)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(linha(&a, "rel").await.origem_sha256, depois.origem_sha256);
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![depois.origem_sha256.clone()]
    );
    assert_eq!(get_no_host(a.porta, &host).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn republicar_corrida_um_grava_e_o_outro_recebe_409_sem_orfa() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    let etag = p["etag"].as_str().unwrap().to_owned();
    let corpo = republicar(&etag);
    let rota = caminho_rep("rel");
    let (r1, r2) = tokio::join!(
        mudar(&a, TOK_ANA, &rota, "c1", &corpo),
        mudar(&a, TOK_ADM, &rota, "c2", &corpo),
    );
    let mut st = [r1.status, r2.status];
    st.sort_unstable();
    assert_eq!(st, [200, 409], "{} / {}", texto(&r1), texto(&r2));
    let perdedor = if r1.status == 409 { &r1 } else { &r2 };
    assert!(
        matches!(
            perdedor.codigo().as_str(),
            "publicado.etag_conflito" | "publicado.em_preparo"
        ),
        "{}",
        texto(perdedor)
    );
    let l = linha(&a, "rel").await;
    assert_eq!(copias_no_disco(&a, "rel"), vec![l.origem_sha256.clone()]);
    assert_eq!(preparos_soltos(&a), 0);
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_origem_acima_do_teto_nao_toca_na_copia_atual() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let antes = linha(&a, "rel").await;
    for i in 0..201 {
        std::fs::write(a.raiz_trabalho.join(format!("site/css/x{i}.css")), "p{}").unwrap();
    }
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "t1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 422, "{}", texto(&r));
    let depois = linha(&a, "rel").await;
    assert_eq!(depois, antes);
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![antes.origem_sha256.clone()]
    );
    assert_eq!(preparos_soltos(&a), 0);
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_permissoes_e_etag_velho() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let etag = p["etag"].as_str().unwrap();
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    // Bob é membro da área, mas não é dono nem administra.
    let r = mudar(&a, TOK_BOB, &caminho_rep("rel"), "p1", &republicar(etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = mudar(
        &a,
        TOK_SO_APPS,
        &caminho_rep("rel"),
        "p2",
        &republicar(etag),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.somente_apps");
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "p3",
        &republicar("et-velho"),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.etag_conflito");
    assert_eq!(r.json()["erro"]["detalhes"]["etag_atual"], p["etag"]);
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "p4",
        &json!({ "etag_base": etag, "origem_rel": "outro.html" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    let l = linha(&a, "rel").await;
    assert_eq!(l.etag, etag);
    assert_eq!(copias_no_disco(&a, "rel").len(), 1);
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 0);
    // Administrador pode.
    let r = mudar(&a, TOK_ADM, &caminho_rep("rel"), "p5", &republicar(etag)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_area_alheia_404_e_dona_fora_da_area_403() {
    let a = subir_com_area_alheia().await;
    com_hospedagem(&a).await;
    let raiz = a.srv.cfg.raiz_areas.clone().unwrap().join("outra");
    let p = foto_de(&a, TOK_BOB, "outra", &raiz, "dobob").await;
    let etag = p["etag"].as_str().unwrap();
    let r = mudar(&a, TOK_ANA, &caminho_rep("dobob"), "x1", &republicar(etag)).await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    let id = confirmar_n3(
        &a,
        "areas.membro_remover",
        &json!({ "area": "outra", "pessoa": "bob" }),
    )
    .await;
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/outra/membros/bob",
        &[bearer(TOK_ADM), origem(), acao(), idem("sai-bob-rep")],
        Some(&json!({ "desafio_id": id }).to_string()),
    )
    .await;
    assert!(r.status == 200 || r.status == 202, "{}", texto(&r));
    // Continua dono, mas não lê mais a área de origem: não copia de lá.
    let r = mudar(&a, TOK_BOB, &caminho_rep("dobob"), "x2", &republicar(etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(linha(&a, "dobob").await.etag, etag);
    assert_eq!(auditorias(&a, "publicado.republicado", "dobob").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_aovivo_422_e_docker_501() {
    let a = subir().await;
    com_hospedagem(&a).await;
    std::fs::create_dir_all(a.raiz_trabalho.join("docs/site")).unwrap();
    std::fs::write(a.raiz_trabalho.join("docs/site/index.html"), "<p>oi</p>").unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        "/api/v1/publicados",
        "cria-vivo-rep",
        &json!({
            "slug": "vivo",
            "titulo": "Ao vivo",
            "modo": "aovivo",
            "area_id": "trabalho",
            "origem_rel": "docs/site",
            "arquivos_permitidos": ["index.html"],
            "visibilidade": "time",
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let etag = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();
    let r = mudar(&a, TOK_ANA, &caminho_rep("vivo"), "v1", &republicar(&etag)).await;
    assert_eq!(r.status, 422, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.republicar_so_foto");
    assert_eq!(linha(&a, "vivo").await.etag, etag);

    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, porta_local, \
         container_nome, estado, config_hash_sha256, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('prog', 'Programa', 'docker', 'trabalho', 'apps/prog', 18777, 'orq-prog', \
         'ativo', ?1, 'adm', ?2, ?2, 'et-prog')",
    )
    .bind("b".repeat(64))
    .bind(agora)
    .execute(a.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado docker");
    let r = mudar(
        &a,
        TOK_ADM,
        &caminho_rep("prog"),
        "v2",
        &republicar("et-prog"),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "publicado.modo_exige_ajudante"
    );
    assert_eq!(linha(&a, "prog").await.etag, "et-prog");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_dona_somente_leitura_recebe_403_sem_tocar_na_copia() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let antes = linha(&a, "rel").await;
    let ana = a
        .nucleo
        .areas_srv
        .resolver_identidade_sync("ana")
        .expect("resolver identidade")
        .email;
    let mudou = sqlx::query(
        "UPDATE areas_membros SET papel_area = 'somente_leitura' \
         WHERE area_id = 'trabalho' AND pessoa IN ('ana', ?1)",
    )
    .bind(&ana)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap()
    .rows_affected();
    assert!(mudou >= 1, "ana em areas_membros de trabalho");
    // Colegas mudaram a origem; quem só lê não põe isso no ar.
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "sl1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(linha(&a, "rel").await, antes);
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![antes.origem_sha256.clone()]
    );
    assert_eq!(preparos_soltos(&a), 0);
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_admin_fora_da_lista_da_area_recebe_403() {
    // Área `dobob` só com o Bob: o administrador vê o publicado, mas não está na lista da área.
    let a = subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().unwrap().join("dobob");
        std::fs::create_dir_all(&raiz).unwrap();
        cfg.area.push(AreaConfig {
            id: "dobob".to_owned(),
            nome: "Do Bob".to_owned(),
            descricao: String::new(),
            caminho: raiz,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["bob".to_owned()],
        });
    })
    .await;
    com_hospedagem(&a).await;
    let raiz = a.srv.cfg.raiz_areas.clone().unwrap().join("dobob");
    let p = foto_de(&a, TOK_BOB, "dobob", &raiz, "pbob").await;
    let etag = p["etag"].as_str().unwrap();
    std::fs::write(raiz.join("site/index.html"), "<p>versao-dois</p>").unwrap();
    let r = mudar(&a, TOK_ADM, &caminho_rep("pbob"), "al1", &republicar(etag)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(linha(&a, "pbob").await.etag, etag);
    assert_eq!(copias_no_disco(&a, "pbob").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_transacao_falha_depois_da_copia_nova_nao_deixa_pasta() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let antes = linha(&a, "rel").await;
    // Conteúdo novo: a cópia é CRIADA por este pedido (`criada = true`).
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    // A troca da linha falha dentro da transação, depois da cópia pronta no disco.
    sqlx::query(
        "CREATE TRIGGER teste_falha_republicar BEFORE UPDATE OF origem_sha256 ON publicados \
         BEGIN SELECT RAISE(ABORT, 'falha de teste'); END",
    )
    .execute(a.nucleo.c4.nucleo())
    .await
    .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "tf1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    // `RAISE(ABORT)` cai no erro genérico do repositório (`mapear_erro_sqlx`).
    assert_eq!(r.status, 500, "{}", texto(&r));
    assert_eq!(r.codigo(), "hospedagem.erro_persistencia");
    assert_eq!(linha(&a, "rel").await, antes);
    // Só a cópia atual: a nova saiu (`desfazer_foto`) e nenhum preparo ficou.
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![antes.origem_sha256.clone()]
    );
    assert_eq!(preparos_soltos(&a), 0);
    assert_eq!(auditorias(&a, "publicado.republicado", "rel").await, 0);

    // Sem o gatilho, o mesmo republicar passa.
    sqlx::query("DROP TRIGGER teste_falha_republicar")
        .execute(a.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "tf2",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let depois = linha(&a, "rel").await;
    assert_eq!(
        copias_no_disco(&a, "rel"),
        vec![depois.origem_sha256.clone()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_refaz_copia_incompleta_que_volta_a_ser_pedida() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let sha_x = linha(&a, "rel").await.origem_sha256;
    // X -> Y.
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "ci1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag_y = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();
    // O apagar de X parou pela metade: a pasta X ficou só com o principal, sem `css/a.css`.
    let pasta_x = a
        .srv
        .cfg
        .pasta_dados
        .join("publicados")
        .join("rel")
        .join(&sha_x);
    // `0700` como as pastas do servidor: senão `pasta_em` recusaria a pasta antes da
    // conferência dos itens, e o teste passaria sem exercitá-la.
    std::fs::create_dir_all(&pasta_x).unwrap();
    std::fs::set_permissions(&pasta_x, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(pasta_x.join("index.html"), "<p>versao-um</p>").unwrap();
    std::fs::write(pasta_x.join("marca.txt"), "pasta velha").unwrap();
    // Volta para X: a pasta incompleta não é reaproveitada; a cópia é refeita (a marca some).
    std::fs::write(a.raiz_trabalho.join("site/index.html"), "<p>versao-um</p>").unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "ci2",
        &republicar(&etag_y),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let l = linha(&a, "rel").await;
    assert_eq!(l.origem_sha256, sha_x);
    assert_eq!(copias_no_disco(&a, "rel"), vec![sha_x.clone()]);
    assert_eq!(
        std::fs::read_to_string(pasta_x.join("css/a.css")).unwrap(),
        "p{color:red}"
    );
    assert_eq!(
        std::fs::read_to_string(pasta_x.join("index.html")).unwrap(),
        "<p>versao-um</p>"
    );
    assert!(
        !pasta_x.join("marca.txt").exists(),
        "pasta refeita, não reaproveitada"
    );
    assert_eq!(preparos_soltos(&a), 0);
}

/// Pasta `<slug>/<sha>` montada à mão, completa, `0700` (como as do servidor), com uma marca.
fn montar_copia_x(pasta_x: &std::path::Path) {
    std::fs::create_dir_all(pasta_x.join("css")).unwrap();
    std::fs::set_permissions(pasta_x, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(pasta_x.join("css"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(pasta_x.join("index.html"), "<p>versao-um</p>").unwrap();
    std::fs::write(pasta_x.join("css/a.css"), "p{color:red}").unwrap();
    std::fs::write(pasta_x.join("marca.txt"), "mesma pasta").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_reaproveita_copia_completa_que_volta_a_ser_pedida() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    let sha_x = linha(&a, "rel").await.origem_sha256;
    std::fs::write(
        a.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "cc1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let etag_y = r.json()["publicado"]["etag"].as_str().unwrap().to_owned();
    let pasta_x = a
        .srv
        .cfg
        .pasta_dados
        .join("publicados")
        .join("rel")
        .join(&sha_x);
    assert!(!pasta_x.exists());
    montar_copia_x(&pasta_x);
    // Volta para X: a pasta confere item a item e é reaproveitada (a marca fica).
    std::fs::write(a.raiz_trabalho.join("site/index.html"), "<p>versao-um</p>").unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "cc2",
        &republicar(&etag_y),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(linha(&a, "rel").await.origem_sha256, sha_x);
    assert_eq!(copias_no_disco(&a, "rel"), vec![sha_x.clone()]);
    assert_eq!(
        std::fs::read_to_string(pasta_x.join("marca.txt")).unwrap(),
        "mesma pasta"
    );
    assert_eq!(preparos_soltos(&a), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn republicar_copia_no_ar_refeita_e_cas_perdido_nao_apaga_a_copia_do_ar() {
    let a = subir().await;
    com_hospedagem(&a).await;
    let p = foto_da_ana(&a, "rel").await;
    expor_publico_liberado(&a, "rel").await;
    let antes = linha(&a, "rel").await;
    let sha_s = antes.origem_sha256.clone();
    let pasta_s = a
        .srv
        .cfg
        .pasta_dados
        .join("publicados")
        .join("rel")
        .join(&sha_s);
    // A cópia no ar perdeu um arquivo: a conferência dá `false` e a pasta é refeita.
    std::fs::remove_file(pasta_s.join("css/a.css")).unwrap();
    // A transação perde o CAS: `RAISE(IGNORE)` pula o UPDATE (0 linhas), como um PATCH que
    // trocou o etag entre a conferência e a gravação.
    sqlx::query(
        "CREATE TRIGGER teste_cas_perdido BEFORE UPDATE OF origem_sha256 ON publicados \
         BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(a.nucleo.c4.nucleo())
    .await
    .unwrap();
    let r = mudar(
        &a,
        TOK_ANA,
        &caminho_rep("rel"),
        "ar1",
        &republicar(p["etag"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.etag_conflito");
    assert_eq!(linha(&a, "rel").await, antes);
    // A pasta do ar continua lá (refeita e completa) e servindo.
    assert_eq!(copias_no_disco(&a, "rel"), vec![sha_s.clone()]);
    assert_eq!(
        std::fs::read_to_string(pasta_s.join("css/a.css")).unwrap(),
        "p{color:red}"
    );
    assert_eq!(preparos_soltos(&a), 0);
    let (st, txt) = get_no_host(a.porta, &format!("rel.{DOMINIO_PUB}")).await;
    assert_eq!(st, 200);
    assert!(txt.contains("versao-um"), "{txt}");
}
