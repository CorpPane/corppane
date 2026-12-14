//! I-2a: C3 pessoas, convites, política e desafios Nível 3/titular (PLANO-I2 §4, I-2a).
//!
//! - TC3 `so_apps` default-deny: conta `so_apps` e membro comum recebem `403` em toda rota de
//!   administração; `so_apps` ainda cria e lê o próprio desafio de titular;
//! - serviço recebe `403` em toda mutação;
//! - mutação sem `X-Nucleo-Acao` (`403`) e sem `Idempotency-Key` (`400`);
//! - Z6: ação com Nível 3 e desafio aberto mas não confirmado recusa (`403
//!   auth.desafio_expirado`) sem efeito (a sessão web de quem seria suspensa continua viva, a
//!   conta continua ativa); com o desafio confirmado, a suspensão roda a cascata;
//! - desafio Nível 3: criar, ler só pelo titular (outro titular ou inexistente: o mesmo `404`),
//!   vencido dá `410`; membro não cria; teto de 16 abertos por pessoa (`429` com `Retry-After`);
//! - convite (criado direto no C3, porque `POST /config/convites` é N3-PENDENTE): validar,
//!   aceitar uma vez só (`409` na segunda), entrar com a senha escolhida; token inventado `401`;
//! - entrada inválida (`400`) antes de qualquer efeito;
//! - teto de pedidos pré-login de convite por IP (`429`);
//! - as rotas que seguem em `501` por outro motivo (`resetar-2fa`, `PUT email-envio`).
//!
//! Testes escritos e não rodados (regra): a I-2·Z roda. Z6: o auxiliar de Nível 3 está
//! ligado; `suspensao_derruba_sessao_web_e_roda_a_cascata` confirma os desafios e voltou a valer.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, SENHA, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, concreto,
    origem, pedir, subir, subir_com,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::autenticacao_2fa::SegredoTexto;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::pessoas_e_areas::EntradaCriarConvite;
use nucleo_equipe::c3::repositorio::{NovoConvitePersistir, TipoConvite};
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};

fn idem(k: &str) -> (&'static str, String) {
    ("Idempotency-Key", k.to_owned())
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

/// Rotas desta fatia que seguem em `501` por motivo próprio (fora das varreduras de permissão).
const AINDA_501: &[(&str, &str)] = &[
    ("POST", "/api/v1/config/pessoas/{pessoa}/resetar-2fa"),
    ("PUT", "/api/v1/config/email-envio"),
];

/// Rotas que exigem administrador (todas menos as públicas, as de titular e as de `AINDA_501`).
fn rotas_admin() -> Vec<(&'static str, &'static str)> {
    servico::c3_pessoas::ROTAS
        .iter()
        .copied()
        .filter(|r| !servico::c3_pessoas::ROTAS_PUBLICAS.contains(r))
        .filter(|r| !AINDA_501.contains(r))
        .filter(|(_, c)| !c.starts_with("/api/v1/auth/titular/"))
        .collect()
}

fn corpo_de(m: &str) -> Option<&'static str> {
    if matches!(m, "POST" | "PUT" | "PATCH" | "DELETE") {
        Some("{}")
    } else {
        None
    }
}

/// Cria um desafio `admin_nivel3` de `adm` para `acao_codigo` e `alvo`; devolve o id.
async fn desafio_n3(amb: &Ambiente, acao_codigo: &str, alvo: Value) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio n3: {}", texto(&r));
    assert_eq!(r.json()["tipo"], "admin_nivel3");
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

/// Z6: confirma o desafio `admin_nivel3` `id` de `adm` pelo caminho do `/confirmar` depois da
/// Passkey (CAS do C3 com `UV` + `guardar_confirmacao`), lendo ação e resumo gravados.
async fn confirmar_n3(amb: &Ambiente, id: &str) {
    let (acao_codigo, resumo): (String, String) =
        sqlx::query_as("SELECT acao_codigo, resumo_canonico_json FROM auth_desafios WHERE id = ?1")
            .bind(id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .expect("desafio gravado");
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
    let agora = servico::util::agora_unix();
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: &acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
}

/// Entra como `ana` por senha e devolve o par `nome=valor` do cookie de sessão.
async fn cookie_ana(amb: &Ambiente) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "ana", "senha": SENHA }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "entrar ana: {}", texto(&r));
    r.h("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Estado de `pessoa` pela ficha.
async fn estado_de(amb: &Ambiente, pessoa: &str) -> Value {
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/config/pessoas/{pessoa}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    r.json()["pessoa"]["estado"].clone()
}

/// Convite gravado direto no C3 (a rota de criação é N3-PENDENTE).
async fn convite_direto(amb: &Ambiente, id: &str, email: &str, token: &str) {
    amb.nucleo
        .c3
        .criar_convite(&NovoConvitePersistir {
            id: id.to_owned(),
            tipo: TipoConvite::ConvitePessoa,
            entrada: EntradaCriarConvite {
                email: email.to_owned(),
                nome_sugerido: "Nova".to_owned(),
                papel: PapelContaS4::Usuario,
                escopo_acesso: EscopoAcesso::Completo,
                usuario_so_sugerido: None,
                areas: Vec::new(),
                apps: Vec::new(),
                validade_horas: Some(48),
                desafio_n3_hash: "a".repeat(64),
            },
            token_opaco: SegredoTexto::novo(token),
            desafio_n3_id: None,
            criado_por: "adm".to_owned(),
            agora_s: servico::util::agora_unix(),
        })
        .await
        .expect("criar convite no C3");
}

// ------------------------------------------------------------ permissão

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc3_so_apps_e_membro_recebem_403_na_administracao() {
    let amb = subir().await;
    for tok in [TOK_SO_APPS, TOK_BOB] {
        for (m, c) in rotas_admin() {
            let r = pedir(
                amb.porta,
                m,
                &concreto(c),
                &[bearer(tok), origem(), acao(), idem("k-tc3")],
                corpo_de(m),
            )
            .await;
            assert_eq!(r.status, 403, "{tok} {m} {c}: {}", texto(&r));
        }
    }
    // `so_apps` é pessoa: cria e lê o próprio desafio de titular (C3-12.2).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[bearer(TOK_SO_APPS), origem(), acao()],
        Some(r#"{"acao_codigo":"aparelhos.revogar_todos"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "titular so_apps: {}", texto(&r));
    let id = r.json()["desafio_id"].as_str().unwrap().to_owned();
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{id}"),
        &[bearer(TOK_SO_APPS), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["tipo"], "titular_reauth");
    // Outra pessoa não lê o desafio alheio: o mesmo 404 de um desafio inexistente (sem oráculo).
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{id}"),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let inexistente = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{}", "q".repeat(43)),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(inexistente.status, 404, "{}", texto(&inexistente));
    assert_eq!(texto(&r), texto(&inexistente), "corpo do 404 difere");
    // O desafio de titular não aparece na rota de Nível 3.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/nivel3/desafios/{id}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servico_recebe_403_em_toda_mutacao() {
    let amb = subir().await;
    for (m, c) in servico::c3_pessoas::ROTAS {
        if *m == "GET"
            || servico::c3_pessoas::ROTAS_PUBLICAS.contains(&(*m, *c))
            || AINDA_501.contains(&(*m, *c))
        {
            continue;
        }
        let r = pedir(
            amb.porta,
            m,
            &concreto(c),
            &[bearer(TOK_SVC), origem(), acao(), idem("k-svc")],
            corpo_de(m),
        )
        .await;
        assert_eq!(r.status, 403, "serviço {m} {c}: {}", texto(&r));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutacao_exige_cabecalho_de_acao_e_chave_de_idempotencia() {
    let amb = subir().await;
    let d = desafio_n3(&amb, "pessoas.suspender", json!({ "pessoa": "bob" })).await;
    let corpo = json!({ "desafio_id": d }).to_string();
    let url = "/api/v1/config/pessoas/bob/suspender";

    let r = pedir(
        amb.porta,
        "POST",
        url,
        &[bearer(TOK_ADM), origem(), idem("k-sem-acao")],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    let r = pedir(
        amb.porta,
        "POST",
        url,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert_eq!(estado_de(&amb, "bob").await, "ativa");
}

// ------------------------------------------------------------ Nível 3 sem confirmação

/// Z6: desafio aberto e não confirmado não vale prova (`403 auth.desafio_expirado`), sem efeito.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acoes_n3_sem_confirmacao_recusam_sem_efeito() {
    let amb = subir().await;
    let cookie = cookie_ana(&amb).await;
    let com_cookie = [("Cookie", cookie.clone()), origem()];

    // (método, caminho, ação, alvo, corpo sem desafio_id)
    let convite = json!({
        "email": "n3@exemplo.invalid",
        "nome_sugerido": "N3",
        "papel": "usuario",
        "escopo_acesso": "completo",
    });
    let politica = json!({
        "exigir_2fa_admin": true,
        "exigir_2fa_equipe": true,
        "permitir_lembrar_aparelho_admin": false,
    });
    let casos: Vec<(&str, &str, &str, Value, Value)> = vec![
        (
            "POST",
            "/api/v1/config/pessoas/ana/suspender",
            "pessoas.suspender",
            json!({ "pessoa": "ana" }),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/config/pessoas/ana/encerrar-sessoes",
            "pessoas.encerrar_sessoes",
            json!({ "pessoa": "ana" }),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/config/pessoas/ana/link-redefinicao",
            "pessoas.link_redefinicao",
            json!({ "pessoa": "ana" }),
            json!({}),
        ),
        (
            "PATCH",
            "/api/v1/config/pessoas/ana",
            "pessoas.editar",
            json!({ "pessoa": "ana", "nome": "Ana Nova" }),
            json!({ "nome": "Ana Nova" }),
        ),
        (
            "POST",
            "/api/v1/config/convites",
            "convites.criar",
            convite.clone(),
            convite,
        ),
        (
            "DELETE",
            "/api/v1/config/convites/convite-x1",
            "convites.cancelar",
            json!({ "convite_id": "convite-x1" }),
            json!({}),
        ),
        (
            "PUT",
            "/api/v1/config/seguranca/politica",
            "seguranca.politica",
            politica.clone(),
            politica,
        ),
        (
            "DELETE",
            "/api/v1/config/email-envio",
            "email_envio.remover",
            json!({}),
            json!({}),
        ),
    ];
    for (i, (m, c, acao_codigo, alvo, corpo)) in casos.into_iter().enumerate() {
        let d = desafio_n3(&amb, acao_codigo, alvo).await;
        let mut corpo = corpo;
        corpo["desafio_id"] = json!(d);
        let r = pedir(
            amb.porta,
            m,
            c,
            &[
                bearer(TOK_ADM),
                origem(),
                acao(),
                idem(&format!("k-n3-{i}")),
            ],
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, 403, "{m} {c}: {}", texto(&r));
        assert_eq!(r.codigo(), "auth.desafio_expirado", "{m} {c}");
    }
    // `reativar`: bob suspensa direto no C3, para a trava de estado deixar passar até a guarda;
    // 403 e bob continua suspensa.
    amb.nucleo
        .c3
        .alterar_papel_ou_estado_conta(
            "adm",
            "bob",
            PapelContaS4::Usuario,
            EstadoConta::Suspensa,
            servico::util::agora_unix(),
        )
        .await
        .expect("suspender bob no C3");
    assert_eq!(estado_de(&amb, "bob").await, "suspensa");
    let d = desafio_n3(&amb, "pessoas.reativar", json!({ "pessoa": "bob" })).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/pessoas/bob/reativar",
        &[bearer(TOK_ADM), origem(), acao(), idem("k-n3-reat")],
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");
    assert_eq!(estado_de(&amb, "bob").await, "suspensa");
    // GET do e-mail de envio: o caderno pede Nível 3 também na leitura (`?desafio_id=`).
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/email-envio",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // Nada aconteceu: ana segue ativa, com o mesmo nome, e a sessão dela segue viva
    // (403 por não ser administradora, não 401); nenhum convite novo.
    assert_eq!(estado_de(&amb, "ana").await, "ativa");
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas/ana",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_ne!(r.json()["pessoa"]["nome"], "Ana Nova");
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas",
        &com_cookie,
        None,
    )
    .await;
    assert_eq!(r.status, 403, "sessão de ana caiu: {}", texto(&r));
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/convites",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert!(
        !texto(&r).contains("n3@exemplo.invalid"),
        "convite criado sem prova"
    );
    // Os desafios não foram consumidos por ninguém.
    let consumidos: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auth_desafios WHERE estado = 'consumido'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(consumidos, 0);
}

// ------------------------------------------------------------ leitura

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lista_e_ficha_sem_segredos() {
    let amb = subir().await;
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let corpo = texto(&r);
    assert!(!corpo.contains("argon2"), "hash de senha na lista");
    assert!(!corpo.contains("senha_hash"), "campo de hash na lista");
    let pessoas = r.json()["pessoas"].as_array().unwrap().clone();
    for p in ["adm", "ana", "bob", "soapps"] {
        assert!(
            pessoas.iter().any(|x| x["pessoa"] == p),
            "{p} fora da lista: {corpo}"
        );
    }

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas/ana",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(!texto(&r).contains("argon2"));
    assert_eq!(r.json()["pessoa"]["pessoa"], "ana");

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas/ninguem",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas/ana/impacto-desativacao",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(r.json()["impacto"]["chaves_para_rotacionar"].is_array());
}

// ------------------------------------------------------------ desafios

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desafio_nivel3_lido_so_pelo_titular_e_vencido_da_410() {
    let amb = subir().await;
    let d = desafio_n3(&amb, "pessoas.suspender", json!({ "pessoa": "bob" })).await;
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/nivel3/desafios/{d}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let resumo: Value =
        serde_json::from_str(r.json()["resumo_canonico"].as_str().unwrap()).unwrap();
    assert_eq!(resumo["acao"], "pessoas.suspender");
    assert_eq!(resumo["alvo"]["pessoa"], "bob");

    // Envelhece o desafio (o CHECK de 120 s continua valendo).
    sqlx::query(
        "UPDATE auth_desafios SET criado_em = criado_em - 600, expira_em = expira_em - 600 \
          WHERE id = ?1",
    )
    .bind(&d)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/nivel3/desafios/{d}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 410, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");

    // Membro não cria desafio Nível 3; serviço não cria nenhum.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(r#"{"acao_codigo":"pessoas.suspender","alvo":{"pessoa":"bob"}}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[bearer(TOK_SVC), origem(), acao()],
        Some(r#"{"acao_codigo":"aparelhos.revogar_todos"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // Desafio inexistente: 404.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/nivel3/desafios/{}", "q".repeat(43)),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

/// Cria um desafio `titular_reauth` de `bob`.
async fn titular_de_bob(amb: &Ambiente) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[bearer(TOK_BOB), origem(), acao()],
        Some(r#"{"acao_codigo":"aparelhos.revogar_todos"}"#),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teto_de_desafios_abertos_da_429_e_vencidos_saem_da_conta() {
    let amb = subir().await;
    for i in 0..16 {
        let r = titular_de_bob(&amb).await;
        assert_eq!(r.status, 200, "desafio {i}: {}", texto(&r));
    }
    let r = titular_de_bob(&amb).await;
    assert_eq!(r.status, 429, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.limite_excedido");
    let espera: i64 = r.h("retry-after").expect("Retry-After").parse().unwrap();
    assert!((1..=120).contains(&espera), "Retry-After {espera}");

    // Vencidos (o CHECK de 120 s continua valendo) saem da conta e viram `expirado`.
    sqlx::query(
        "UPDATE auth_desafios SET criado_em = criado_em - 600, expira_em = expira_em - 600 \
          WHERE pessoa = 'bob'",
    )
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = titular_de_bob(&amb).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let expirados: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_desafios WHERE pessoa = 'bob' AND estado = 'expirado'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(expirados, 16);
}

// ------------------------------------------------------------ convites

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convite_aceito_uma_vez_so() {
    // Teto alto: o mapa do teto por IP é do processo e os testes correm juntos.
    let amb = subir_com(|cfg| cfg.cadernos.c3_pessoas.limite_convites_por_ip_15min = 1_000).await;
    let token = "tok-convite-i2a-0123456789abcdefghijklmnop";
    convite_direto(&amb, "convite-i2a-1", "nova@exemplo.invalid", token).await;

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/convites",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(!texto(&r).contains("token_hash"));
    assert!(
        r.json()["convites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "convite-i2a-1")
    );

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/convites/validar",
        &[origem()],
        Some(&json!({ "token": token }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["convite"]["email"], "nova@exemplo.invalid");

    let aceitar = json!({ "token": token, "senha": "senha-longa-da-nova-123" }).to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/convites/aceitar",
        &[origem()],
        Some(&aceitar),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pessoa"], "nova");

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/convites/aceitar",
        &[origem()],
        Some(&aceitar),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));

    // A conta nova entra pela senha escolhida.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "nova", "senha": "senha-longa-da-nova-123" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));

    // Token inventado: 401.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/convites/validar",
        &[origem()],
        Some(&json!({ "token": "x".repeat(43) }).to_string()),
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teto_de_convites_por_ip_da_429() {
    let amb = subir_com(|cfg| cfg.cadernos.c3_pessoas.limite_convites_por_ip_15min = 2).await;
    let mut ultimo = 0;
    for _ in 0..3 {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/convites/validar",
            &[origem()],
            Some(&json!({ "token": "y".repeat(43) }).to_string()),
        )
        .await;
        ultimo = r.status;
    }
    assert_eq!(ultimo, 429);
}

// ------------------------------------------------------------ entrada inválida

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrada_invalida_da_400_sem_efeito() {
    let amb = subir().await;
    let cab = |k: &str| vec![bearer(TOK_ADM), origem(), acao(), idem(k)];

    // Campo fora do contrato.
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/pessoas/bob",
        &cab("k-i1"),
        Some(r#"{"apelido":"x"}"#),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // Nada a alterar.
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/pessoas/bob",
        &cab("k-i2"),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // Pessoa com caractere proibido no caminho.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/pessoas/b%20b/suspender",
        &cab("k-i3"),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // Validade de convite fora de 24..=168 h.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/convites",
        &cab("k-i4"),
        Some(
            &json!({
                "email": "x@exemplo.invalid",
                "nome_sugerido": "X",
                "papel": "usuario",
                "escopo_acesso": "completo",
                "validade_horas": 5,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // Ação de desafio fora do formato.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(r#"{"acao_codigo":"Ação Livre!"}"#),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // Senha curta no aceite.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/convites/aceitar",
        &[origem()],
        Some(&json!({ "token": "z".repeat(43), "senha": "curta" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    // `areas` e troca de escopo seguem em 501 antes do Nível 3.
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/pessoas/bob",
        &cab("k-i5"),
        Some(r#"{"escopo_acesso":"so_apps"}"#),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));

    // Nenhum efeito: bob segue ativo.
    assert_eq!(estado_de(&amb, "bob").await, "ativa");
}

// ------------------------------------------------------------ 501 por motivo próprio

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotas_que_seguem_em_501() {
    let amb = subir().await;
    for (m, c) in AINDA_501 {
        let r = pedir(
            amb.porta,
            m,
            &concreto(c),
            &[bearer(TOK_ADM), origem(), acao(), idem("k-501")],
            corpo_de(m),
        )
        .await;
        assert_eq!(r.status, 501, "{m} {c}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
    }
}

// ------------------------------------------------------------ cascata (N3-PENDENTE)

/// Pede a suspensão de `pessoa` com o desafio `desafio` e a chave `chave`.
async fn suspender(amb: &Ambiente, pessoa: &str, desafio: &str, chave: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/config/pessoas/{pessoa}/suspender"),
        &[bearer(TOK_ADM), origem(), acao(), idem(chave)],
        Some(&json!({ "desafio_id": desafio }).to_string()),
    )
    .await
}

/// Caminho feliz da suspensão com a cascata (sessão web derrubada, C4/C5/C6/C7) e da
/// reativação sem ressuscitar sessão. Z6: cada desafio é confirmado antes da ação
/// (`confirmar_n3`, o caminho do `/confirmar` depois da Passkey).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suspensao_derruba_sessao_web_e_roda_a_cascata() {
    let amb = subir().await;
    let cookie = cookie_ana(&amb).await;
    let com_cookie = [("Cookie", cookie.clone()), origem()];

    // Antes: autenticada (403 por não ser administradora, não 401).
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas",
        &com_cookie,
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));

    let d = desafio_n3(&amb, "pessoas.suspender", json!({ "pessoa": "ana" })).await;
    confirmar_n3(&amb, &d).await;
    let r = suspender(&amb, "ana", &d, "k-ana-susp").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let v = r.json();
    assert_eq!(v["pessoa"]["estado"], "suspensa");
    let cascata = &v["cascata"];
    assert!(cascata["sessoes_web_derrubadas"].as_u64().unwrap() >= 1);
    for k in [
        "apps",
        "terminais",
        "navegador",
        "agenda",
        "pendencias",
        "ptys_encerrados",
    ] {
        assert!(cascata.get(k).is_some(), "cascata sem {k}: {v}");
    }

    // Depois: a sessão web caiu (versao_seguranca + estado na conta).
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas",
        &com_cookie,
        None,
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));

    // O mesmo desafio não serve outra vez (chave nova).
    let r = suspender(&amb, "ana", &d, "k-ana-susp-2").await;
    assert_ne!(r.status, 200, "{}", texto(&r));

    // Reativar com Nível 3 próprio: volta a `ativa`, sem ressuscitar a sessão antiga.
    let d2 = desafio_n3(&amb, "pessoas.reativar", json!({ "pessoa": "ana" })).await;
    confirmar_n3(&amb, &d2).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/pessoas/ana/reativar",
        &[bearer(TOK_ADM), origem(), acao(), idem("k-ana-reat")],
        Some(&json!({ "desafio_id": d2 }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pessoa"]["estado"], "ativa");
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/pessoas",
        &com_cookie,
        None,
    )
    .await;
    assert_eq!(r.status, 401, "sessão antiga ressuscitou: {}", texto(&r));
}
