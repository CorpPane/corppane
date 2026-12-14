//! I-2b: C3 a própria conta, pré-2FA no `entrar`, segundo passo e redefinição de senha
//! (PLANO-I2 §4, I-2b).
//!
//! - `entrar` sem 2FA: igual a antes (200 + cookie);
//! - `entrar` com TOTP ativo: desafio pré-2FA, SEM cookie; o cookie só sai no segundo passo;
//! - TOTP repetido é recusado (anti-replay do C3);
//! - código de recuperação vale uma vez só; os códigos só aparecem na confirmação, com `no-store`;
//! - o segredo TOTP não sai de novo depois de ativado (`iniciar` recusa sem reautenticação);
//! - 5 falhas queimam o desafio (e gastam o orçamento do par pessoa+IP: 401/429, nunca 200);
//! - desafio inexistente responde igual a código errado;
//! - recuperar senha não revela se a conta existe (404 igual com o e-mail de envio desligado);
//! - redefinir senha: token só no corpo, uso único, derruba as sessões e os fluxos ao vivo;
//! - sessões: listar (sem resumo) e encerrar uma, só da própria pessoa;
//! - `GET /config/conta` (A3: só a própria, `no-store`, sem segredo);
//! - `PATCH /config/conta` (nome), permissão negada (serviço, sem login, sem `X-Nucleo-Acao`) e
//!   entrada inválida;
//! - o que segue em `501` (WebAuthn desligado; a troca de senha saiu na Z13b).
//!
//! Testes escritos e não rodados (regra): a I-2·Z roda.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, SENHA, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, concreto, origem,
    pedir, subir, subir_com,
};
use nucleo_equipe::c3::autenticacao_2fa::{TokenRecuperacaoSenha, gerar_totp_c3};
use serde_json::{Value, json};

const NOVA_SENHA: &str = "senha-nova-bem-comprida-i2b";

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

/// Rotas desta fatia que seguem em `501` (com login): o cadastro de Passkey com
/// `[cadernos.c3_conta.webauthn]` vazio (o padrão daqui). Z6: sessões, desativar 2FA, regenerar
/// códigos e remover Passkey saíram da lista: pedem reautenticação do titular
/// (`tests/z6_c3.rs`). Z13b: a troca de senha também saiu (`tests/z6_c3.rs`).
const AINDA_501: &[(&str, &str)] = &[
    ("POST", "/api/v1/config/conta/passkeys/registrar/iniciar"),
    ("POST", "/api/v1/config/conta/passkeys/registrar/concluir"),
];

/// Rotas públicas que seguem em `501` (WebAuthn desligado, o padrão daqui).
const AINDA_501_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/sessao-web/passkey/iniciar"),
    ("POST", "/api/v1/sessao-web/passkey/concluir"),
];

/// Ambiente com `dois-passos/{iniciar,confirmar}` ligados (padrão: desligados, `501`).
async fn subir_2fa() -> Ambiente {
    subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await
}

/// `POST /sessao-web/entrar` de `ana` com `senha`.
async fn entrar(amb: &Ambiente, senha: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "ana", "senha": senha }).to_string()),
    )
    .await
}

/// O par `nome=valor` do `Set-Cookie`.
fn cookie_de(r: &Resp) -> String {
    r.h("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Entra como `ana` sem 2FA e devolve o cookie.
async fn cookie_ana(amb: &Ambiente, senha: &str) -> String {
    let r = entrar(amb, senha).await;
    assert_eq!(r.status, 200, "entrar ana: {}", texto(&r));
    cookie_de(&r)
}

/// Resumo guardado da sessão (o mesmo que `EstadoWeb::derrubar` usa).
fn resumo_do_cookie(cookie: &str) -> String {
    let id = cookie.split_once('=').unwrap().1;
    servico::util::sha256_hex(id.as_bytes())
}

async fn atual(amb: &Ambiente, cookie: &str) -> Resp {
    pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("Cookie", cookie.to_owned()), origem()],
        None,
    )
    .await
}

async fn verificar(amb: &Ambiente, corpo: Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/dois-passos/verificar",
        &[origem()],
        Some(&corpo.to_string()),
    )
    .await
}

/// Liga o TOTP de `ana` pelas rotas; devolve (segredo base32, códigos de recuperação).
async fn ativar_totp_ana(amb: &Ambiente) -> (String, Vec<String>) {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/iniciar",
        &[bearer(TOK_ANA), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "iniciar: {}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    let segredo = j["segredo_manual"].as_str().unwrap().to_owned();
    assert!(
        j["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    let codigo = gerar_totp_c3(&segredo, agora()).unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/confirmar",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(&json!({ "codigo": codigo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "confirmar: {}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let codigos: Vec<String> = r.json()["codigos_recuperacao"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codigos.len(), 10, "{}", texto(&r));
    (segredo, codigos)
}

/// `entrar` com TOTP ativo: desafio pré-2FA, sem cookie. Devolve o `desafio_id`.
async fn desafio_ana(amb: &Ambiente) -> String {
    let r = entrar(amb, SENHA).await;
    assert_eq!(r.status, 200, "entrar com 2FA: {}", texto(&r));
    assert!(r.h("set-cookie").is_none(), "cookie antes do segundo passo");
    let j = r.json();
    assert_eq!(j["requer_dois_passos"], true, "{j}");
    j["desafio_id"].as_str().unwrap().to_owned()
}

// ------------------------------------------------------------ entrar

#[tokio::test(flavor = "multi_thread")]
async fn entrar_sem_2fa_continua_igual() {
    let amb = subir().await;
    let r = entrar(&amb, SENHA).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(r.json().get("requer_dois_passos").is_none());
    let cookie = cookie_de(&r);
    assert_eq!(atual(&amb, &cookie).await.status, 200);
    // Senha errada segue 401 com o mesmo código.
    let r = entrar(&amb, "senha-errada-mas-comprida").await;
    assert_eq!(r.status, 401);
    assert_eq!(r.codigo(), "acesso.credenciais_invalidas");
}

#[tokio::test(flavor = "multi_thread")]
async fn entrar_com_2fa_so_da_cookie_no_segundo_passo() {
    let amb = subir_2fa().await;
    let (segredo, _codigos) = ativar_totp_ana(&amb).await;

    // Com 2FA ativo, `iniciar` não devolve segredo de novo (pede reautenticação do titular).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/iniciar",
        &[bearer(TOK_ANA), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    assert!(!texto(&r).contains(&segredo));

    let desafio = desafio_ana(&amb).await;
    // Passo seguinte ao da confirmação (o anti-replay exige passo maior).
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let r = verificar(
        &amb,
        json!({ "desafio_id": desafio, "codigo_totp": codigo }),
    )
    .await;
    assert_eq!(r.status, 200, "verificar: {}", texto(&r));
    let cookie = cookie_de(&r);
    let a = atual(&amb, &cookie).await;
    assert_eq!(a.status, 200, "{}", texto(&a));
    assert_eq!(a.json()["pessoa"], "ana");

    // O mesmo desafio não serve duas vezes.
    let r = verificar(
        &amb,
        json!({ "desafio_id": desafio, "codigo_totp": codigo }),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn totp_repetido_e_recusado() {
    let amb = subir_2fa().await;
    let (segredo, _) = ativar_totp_ana(&amb).await;
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let d1 = desafio_ana(&amb).await;
    let r = verificar(&amb, json!({ "desafio_id": d1, "codigo_totp": codigo })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let d2 = desafio_ana(&amb).await;
    let r = verificar(&amb, json!({ "desafio_id": d2, "codigo_totp": codigo })).await;
    assert_eq!(r.status, 401, "TOTP repetido aceito: {}", texto(&r));
    assert!(r.h("set-cookie").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn codigo_de_recuperacao_vale_uma_vez() {
    let amb = subir_2fa().await;
    let (_segredo, codigos) = ativar_totp_ana(&amb).await;
    let d1 = desafio_ana(&amb).await;
    let r = verificar(
        &amb,
        json!({ "desafio_id": d1, "codigo_recuperacao": codigos[0] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(r.h("set-cookie").is_some());
    let d2 = desafio_ana(&amb).await;
    let r = verificar(
        &amb,
        json!({ "desafio_id": d2, "codigo_recuperacao": codigos[0] }),
    )
    .await;
    assert_eq!(r.status, 401, "código reaproveitado: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.credenciais_invalidas");
    // Outro código do lote ainda vale.
    let d3 = desafio_ana(&amb).await;
    let r = verificar(
        &amb,
        json!({ "desafio_id": d3, "codigo_recuperacao": codigos[1] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread")]
async fn cinco_falhas_queimam_o_desafio() {
    let amb = subir_2fa().await;
    let (segredo, _) = ativar_totp_ana(&amb).await;
    let desafio = desafio_ana(&amb).await;
    for _ in 0..5 {
        let r = verificar(
            &amb,
            json!({ "desafio_id": desafio, "codigo_totp": "000000" }),
        )
        .await;
        assert!(matches!(r.status, 401 | 429), "{}", texto(&r));
    }
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let r = verificar(
        &amb,
        json!({ "desafio_id": desafio, "codigo_totp": codigo }),
    )
    .await;
    assert!(
        matches!(r.status, 401 | 429),
        "desafio queimado abriu sessão: {}",
        texto(&r)
    );
    assert!(r.h("set-cookie").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn desafio_inexistente_responde_como_codigo_errado() {
    let amb = subir().await;
    let r = verificar(
        &amb,
        json!({ "desafio_id": "x".repeat(43), "codigo_totp": "123456" }),
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.credenciais_invalidas");
    // Entrada inválida antes de qualquer coisa.
    for corpo in [
        json!({ "desafio_id": "curto", "codigo_totp": "123456" }),
        json!({ "desafio_id": "x".repeat(43) }),
        json!({ "desafio_id": "x".repeat(43), "codigo_totp": "123456", "codigo_recuperacao": "AAAA" }),
        json!({ "desafio_id": "x".repeat(43), "codigo_totp": "12ab56" }),
        json!({ "desafio_id": "x".repeat(43), "codigo_totp": "123456", "extra": 1 }),
    ] {
        let r = verificar(&amb, corpo.clone()).await;
        assert_eq!(r.status, 400, "{corpo}: {}", texto(&r));
    }
    // Sem `Origin`: o filtro recusa.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/dois-passos/verificar",
        &[],
        Some(&json!({ "desafio_id": "x".repeat(43), "codigo_totp": "123456" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
}

// ------------------------------------------------------------ recuperar e redefinir

#[tokio::test(flavor = "multi_thread")]
async fn recuperar_senha_nao_revela_conta() {
    let amb = subir().await;
    let mut corpos = Vec::new();
    for email in ["ana@exemplo.invalid", "ninguem@exemplo.invalid"] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/recuperar-senha",
            &[origem()],
            Some(&json!({ "email": email }).to_string()),
        )
        .await;
        // E-mail de envio desligado (padrão): 404 antes de olhar a conta.
        assert_eq!(r.status, 404, "{}", texto(&r));
        assert_eq!(r.codigo(), "auth.recuperacao_indisponivel");
        corpos.push(r.corpo);
    }
    assert_eq!(corpos[0], corpos[1], "resposta diferente por conta");
}

async fn criar_token_ana(amb: &Ambiente, token: &str) {
    let t = agora();
    amb.nucleo
        .c3
        .criar_token_recuperacao_senha(
            &TokenRecuperacaoSenha {
                id: format!("rec-{}", &servico::util::sha256_hex(token.as_bytes())[..12]),
                pessoa: "ana".to_owned(),
                token_hash: servico::util::sha256_hex(token.as_bytes()),
                origem: "link_admin".to_owned(),
                ip_solicitante: String::new(),
                criado_em: t,
                expira_em: t + 3600,
                consumido_em: None,
                revogado_em: None,
            },
            Some("adm"),
            true,
            t,
        )
        .await
        .expect("criar token de recuperação");
}

async fn redefinir(amb: &Ambiente, caminho: &str, corpo: Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        caminho,
        &[origem()],
        Some(&corpo.to_string()),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn redefinir_senha_uso_unico_e_derruba_sessoes() {
    let amb = subir().await;
    let cookie = cookie_ana(&amb, SENHA).await;
    let mut fluxo = amb.srv.web.assinar_derrubada(&resumo_do_cookie(&cookie));
    let token = format!("tok-rec-{}", "a1b2".repeat(12));
    criar_token_ana(&amb, &token).await;
    let caminho = "/api/v1/sessao-web/redefinir-senha";

    // Token na URL: 401 (CM-18), sem gastar o token.
    let r = redefinir(
        &amb,
        &format!("{caminho}?token={token}"),
        json!({ "token": token, "nova_senha": NOVA_SENHA }),
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    // Token inventado: 401.
    let r = redefinir(
        &amb,
        caminho,
        json!({ "token": "z".repeat(48), "nova_senha": NOVA_SENHA }),
    )
    .await;
    assert_eq!(r.status, 401);
    assert_eq!(r.codigo(), "auth.token_recuperacao_invalido");
    // Senha curta: 400.
    let r = redefinir(
        &amb,
        caminho,
        json!({ "token": token, "nova_senha": "curta" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    // A sessão ainda vale.
    assert_eq!(atual(&amb, &cookie).await.status, 200);

    let r = redefinir(
        &amb,
        caminho,
        json!({ "token": token, "nova_senha": NOVA_SENHA }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    // Sessão antiga cai, e o fluxo ao vivo dela recebe a derrubada.
    assert_eq!(atual(&amb, &cookie).await.status, 401);
    tokio::time::timeout(std::time::Duration::from_secs(2), fluxo.changed())
        .await
        .expect("derrubada em 2 s")
        .ok();
    assert!(*fluxo.borrow());
    // Uso único.
    let r = redefinir(
        &amb,
        caminho,
        json!({ "token": token, "nova_senha": "outra-senha-bem-comprida" }),
    )
    .await;
    assert_eq!(r.status, 401);
    // Senha nova entra; a antiga não.
    assert_eq!(entrar(&amb, NOVA_SENHA).await.status, 200);
    assert_eq!(entrar(&amb, SENHA).await.status, 401);
}

// ------------------------------------------------------------ sessões e conta

#[tokio::test(flavor = "multi_thread")]
async fn listar_e_encerrar_sessao_da_propria_pessoa() {
    let amb = subir().await;
    let a = cookie_ana(&amb, SENHA).await;
    let b = cookie_ana(&amb, SENHA).await;
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/sessoes",
        &[("Cookie", a.clone()), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let corpo = texto(&r);
    assert!(!corpo.contains(&resumo_do_cookie(&a)), "resumo exposto");
    assert!(!corpo.contains(&resumo_do_cookie(&b)), "resumo exposto");
    let sessoes = r.json()["sessoes"].as_array().unwrap().clone();
    assert_eq!(sessoes.len(), 2, "{corpo}");
    let outra = sessoes
        .iter()
        .find(|s| s["atual"] == false)
        .expect("sessão que não é a atual")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let caminho = format!("/api/v1/config/conta/sessoes/{outra}");
    // Sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        amb.porta,
        "DELETE",
        &caminho,
        &[("Cookie", a.clone()), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // Outra pessoa não acha a sessão de `ana`.
    let r = pedir(
        amb.porta,
        "DELETE",
        &caminho,
        &[bearer(TOK_BOB), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    // Id malformado: 400.
    let r = pedir(
        amb.porta,
        "DELETE",
        "/api/v1/config/conta/sessoes/nao-e-hex",
        &[("Cookie", a.clone()), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));

    let r = pedir(
        amb.porta,
        "DELETE",
        &caminho,
        &[("Cookie", a.clone()), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(atual(&amb, &b).await.status, 401, "sessão encerrada vale");
    assert_eq!(atual(&amb, &a).await.status, 200);
    // De novo: 404.
    let r = pedir(
        amb.porta,
        "DELETE",
        &caminho,
        &[("Cookie", a.clone()), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn alterar_nome_da_conta() {
    let amb = subir().await;
    let cookie = cookie_ana(&amb, SENHA).await;
    let com_cookie = |extra: bool| {
        let mut v = vec![("Cookie", cookie.clone()), origem()];
        if extra {
            v.push(acao());
        }
        v
    };
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/conta",
        &com_cookie(true),
        Some(&json!({ "nome": "Ana Nova" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(atual(&amb, &cookie).await.json()["nome"], "Ana Nova");
    for corpo in [
        json!({}),
        json!({ "nome": "" }),
        json!({ "nome": "a".repeat(121) }),
        json!({ "nome": "com\u{7}controle" }),
        json!({ "tema": "escuro" }),
    ] {
        let r = pedir(
            amb.porta,
            "PATCH",
            "/api/v1/config/conta",
            &com_cookie(true),
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, 400, "{corpo}: {}", texto(&r));
    }
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/conta",
        &com_cookie(false),
        Some(&json!({ "nome": "Sem Acao" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
}

/// A3: `GET /api/v1/config/conta` (C3:160): só a própria pessoa, `no-store`, sem segredo.
#[tokio::test(flavor = "multi_thread")]
async fn ler_a_propria_conta_sem_segredo() {
    let amb = subir().await;
    let cookie = cookie_ana(&amb, SENHA).await;
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[("Cookie", cookie.clone()), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    assert_eq!(j["pessoa"], "ana");
    assert_eq!(j["nome"], "Ana");
    assert_eq!(j["email_mascarado"], "a***@e***.invalid");
    assert_eq!(j["papel"], "usuario");
    assert_eq!(j["escopo_acesso"], "completo");
    assert_eq!(j["origem_auth"], "local");
    assert_eq!(
        j["dois_passos"],
        json!({ "ativo": false, "codigos_restantes": 0 })
    );
    assert_eq!(j["passkeys"], 0);
    let corpo = texto(&r);
    let resumo = resumo_do_cookie(&cookie);
    for proibido in [
        "argon2",
        "senha_hash",
        "totp_segredo",
        "totp_pendente",
        "versao_seguranca",
        "ana@exemplo.invalid",
        resumo.as_str(),
    ] {
        assert!(!corpo.contains(proibido), "{proibido} exposto: {corpo}");
    }

    // O nome trocado pelo `PATCH` aparece no `GET`.
    let r = pedir(
        amb.porta,
        "PATCH",
        "/api/v1/config/conta",
        &[("Cookie", cookie.clone()), origem(), acao()],
        Some(&json!({ "nome": "Ana Lida" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[("Cookie", cookie), origem()],
        None,
    )
    .await;
    assert_eq!(r.json()["nome"], "Ana Lida");

    // Cada um lê a sua: Bob não vê nada de Ana; `so_apps` lê a própria.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pessoa"], "bob");
    assert!(!texto(&r).contains("Ana"));
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[bearer(TOK_SO_APPS), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["escopo_acesso"], "so_apps");
    // Parâmetro de outra pessoa é ignorado (a conta sai da sessão, nunca do pedido).
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta?pessoa=ana",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert!(
        r.status != 200 || r.json()["pessoa"] == "bob",
        "{}",
        texto(&r)
    );
}

/// A3: com TOTP ativo, o `GET` diz `ativo` e quantos códigos restam, nunca o segredo nem os códigos.
#[tokio::test(flavor = "multi_thread")]
async fn ler_a_propria_conta_com_dois_passos() {
    let amb = subir_2fa().await;
    let (segredo, codigos) = ativar_totp_ana(&amb).await;
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(
        r.json()["dois_passos"],
        json!({ "ativo": true, "codigos_restantes": codigos.len() })
    );
    let corpo = texto(&r);
    assert!(!corpo.contains(&segredo), "segredo TOTP exposto");
    for c in &codigos {
        assert!(!corpo.contains(c.as_str()), "código de recuperação exposto");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn permissao_negada_servico_e_sem_login() {
    let amb = subir().await;
    let rotas_ligadas: Vec<(&str, &str)> = servico::c3_conta::ROTAS
        .iter()
        .copied()
        .filter(|r| !servico::c3_conta::ROTAS_PUBLICAS.contains(r))
        .filter(|r| !AINDA_501.contains(r))
        .collect();
    assert!(!rotas_ligadas.is_empty());
    for (m, c) in rotas_ligadas {
        let caminho = concreto(c);
        let corpo = if m == "GET" { None } else { Some("{}") };
        let r = pedir(
            amb.porta,
            m,
            &caminho,
            &[bearer(TOK_SVC), origem(), acao()],
            corpo,
        )
        .await;
        assert_eq!(r.status, 403, "{m} {c} serviço: {}", texto(&r));
        let r = pedir(amb.porta, m, &caminho, &[origem(), acao()], corpo).await;
        assert_eq!(r.status, 401, "{m} {c} sem login: {}", texto(&r));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn so_apps_gerencia_a_propria_conta() {
    let amb = subir().await;
    for c in [
        "/api/v1/config/conta/sessoes",
        "/api/v1/config/conta/passkeys",
    ] {
        let r = pedir(amb.porta, "GET", c, &[bearer(TOK_SO_APPS), origem()], None).await;
        assert_eq!(r.status, 200, "{c}: {}", texto(&r));
    }
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/passkeys",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r.json()["passkeys"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn rotas_ainda_em_501() {
    let amb = subir().await;
    for (m, c) in AINDA_501 {
        let corpo = if *m == "GET" { None } else { Some("{}") };
        let r = pedir(
            amb.porta,
            m,
            &concreto(c),
            &[bearer(TOK_ANA), origem(), acao()],
            corpo,
        )
        .await;
        assert_eq!(r.status, 501, "{m} {c}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
    }
    for (m, c) in AINDA_501_PUBLICAS {
        let r = pedir(amb.porta, m, c, &[origem()], Some("{}")).await;
        assert_eq!(r.status, 501, "{m} {c}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dois_passos_desligado_por_padrao() {
    let amb = subir().await;
    for c in [
        "/api/v1/config/conta/dois-passos/iniciar",
        "/api/v1/config/conta/dois-passos/confirmar",
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            c,
            &[bearer(TOK_ANA), origem(), acao()],
            Some(&json!({ "codigo": "123456" }).to_string()),
        )
        .await;
        assert_eq!(r.status, 501, "{c}: {}", texto(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn desafio_novo_fecha_o_anterior() {
    let amb = subir_2fa().await;
    let (segredo, _) = ativar_totp_ana(&amb).await;
    let d1 = desafio_ana(&amb).await;
    let d2 = desafio_ana(&amb).await;
    assert_ne!(d1, d2);
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let r = verificar(&amb, json!({ "desafio_id": d1, "codigo_totp": codigo })).await;
    assert_eq!(
        r.status,
        401,
        "desafio anterior ainda aberto: {}",
        texto(&r)
    );
    let r = verificar(&amb, json!({ "desafio_id": d2, "codigo_totp": codigo })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread")]
async fn metodos_do_desafio_refletem_os_codigos() {
    let amb = subir_2fa().await;
    ativar_totp_ana(&amb).await;
    let r = entrar(&amb, SENHA).await;
    assert_eq!(r.json()["metodos"], json!(["totp", "recuperacao"]));
    // Sem código ativo (revogados direto no banco): só TOTP.
    sqlx::query("UPDATE auth_codigos_recuperacao SET revogado_em = ?1 WHERE pessoa = 'ana'")
        .bind(agora())
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let r = entrar(&amb, SENHA).await;
    assert_eq!(r.json()["metodos"], json!(["totp"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn paralelo_nao_passa_do_teto_do_par() {
    let amb = subir_2fa().await;
    ativar_totp_ana(&amb).await;
    let desafio = desafio_ana(&amb).await;
    let mut h = Vec::new();
    for _ in 0..20 {
        let (porta, d) = (amb.porta, desafio.clone());
        h.push(tokio::spawn(async move {
            pedir(
                porta,
                "POST",
                "/api/v1/sessao-web/dois-passos/verificar",
                &[origem()],
                Some(&json!({ "desafio_id": d, "codigo_totp": "000000" }).to_string()),
            )
            .await
            .status
        }));
    }
    let mut verificadas = 0;
    for x in h {
        let st = x.await.unwrap();
        assert!(matches!(st, 401 | 429), "{st}");
        if st == 401 {
            verificadas += 1;
        }
    }
    // Reserva antes de verificar: no máximo 5 tentativas chegam ao fator (C3-04.3).
    assert!(verificadas <= 5, "{verificadas} tentativas passaram");
}
