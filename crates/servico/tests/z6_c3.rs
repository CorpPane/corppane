//! Z6 (PLANO-Z): módulos do C3 ligados à prova central.
//!
//! - `/auth/titular/desafios/{id}/confirmar` com senha + TOTP (Web, conta sem Passkey) libera
//!   `DELETE /config/conta/sessoes/outras` uma vez só;
//! - rota do titular sem `desafio_id`: `403 auth.reauth_titular_obrigatoria`;
//! - senha + TOTP não confirma Nível 3, nem fora do cookie Web;
//! - Passkey desligada (`[cadernos.c3_conta.webauthn]` vazio): `501`; ligada sem Passkey
//!   cadastrada: `409 auth.passkey_ausente`;
//! - Z13b, com autenticador ES256 de teste (`p256`, fixture copiada de
//!   `clientes-nativos/tests/transportes_e_webauthn.rs`): cadastro + login por Passkey; replay do
//!   mesmo challenge recusado; `/confirmar` de Nível 3 por Passkey (com `valido_ate` real) e
//!   replay recusado; asserção de outro desafio recusada sem queimar o desafio certo; UV ausente
//!   recusada (login e `/confirmar`);
//! - Z13b: `POST /config/conta/senha` com `titular_reauth`: senha curta não gasta a prova; troca
//!   preserva a sessão atual, derruba a outra, a senha velha deixa de entrar e a prova não repete;
//! - login por Passkey confere a origem antes de saber se a conta existe (sem enumerar);
//! - suspender com Nível 3 relata `cascata.ptys_encerrados` (K1);
//! - `entrar` tem teto por IP (`Taxa::contar_anonimo`, 30/min) com `Retry-After`;
//! - áreas: Nível 3 só com `areas_exigem_nivel3 = true` (Q5).
//!
//! Escritos e não rodados (regra das fatias): a integração da Z roda.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, SENHA, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir, subir_com,
};
use nucleo_clientes_nativos::b64url_codificar;
use nucleo_clientes_nativos::passkey_webauthn::{
    FLAG_AT, FLAG_UP, FLAG_UV, RespostaAutenticacaoPasskey, RespostaRegistroPasskey,
    codificar_attestation_object_none_cbor, codificar_cose_es256_cbor,
};
use nucleo_clientes_nativos::push_web::gerar_chave_secreta_p256_aleatoria;
use nucleo_equipe::c3::autenticacao_2fa::{PedidoConfirmarDesafio, gerar_totp_c3};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::ecdsa::signature::Signer as P256Signer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

fn idem(k: &str) -> (&'static str, String) {
    ("Idempotency-Key", k.to_owned())
}

fn cookie_de(r: &Resp) -> String {
    r.h("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn com_webauthn(c: &mut servico::config::Config) {
    c.cadernos.c3_conta.webauthn.rp_id = "portal.exemplo.invalid".to_owned();
    c.cadernos.c3_conta.webauthn.rp_name = "Portal de teste".to_owned();
    c.cadernos.c3_conta.webauthn.origem = i2_comum::ORIGEM_PORTAL.to_owned();
}

/// Liga o TOTP de `ana` (passo de ativação: o anterior a `agora()`); devolve o segredo.
///
/// C3-09.3: o anti-replay é estrito e um só para ativação, login e reautenticação
/// (`passo > totp_ultimo_passo`): ativação no passo -1, login no 0 e confirmação no +1.
async fn ativar_totp_ana(amb: &Ambiente) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/iniciar",
        &[bearer(TOK_ANA), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "iniciar: {}", texto(&r));
    let segredo = r.json()["segredo_manual"].as_str().unwrap().to_owned();
    let codigo = gerar_totp_c3(&segredo, agora() - 30).unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/confirmar",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(&json!({ "codigo": codigo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "confirmar: {}", texto(&r));
    segredo
}

/// `entrar` + segundo passo com o TOTP do passo atual (depois do da ativação); devolve o cookie.
async fn cookie_ana_2fa(amb: &Ambiente, segredo: &str) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "ana", "senha": SENHA }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "entrar: {}", texto(&r));
    let desafio = r.json()["desafio_id"].as_str().unwrap().to_owned();
    let codigo = gerar_totp_c3(segredo, agora()).unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/dois-passos/verificar",
        &[origem()],
        Some(&json!({ "desafio_id": desafio, "codigo_totp": codigo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "verificar: {}", texto(&r));
    cookie_de(&r)
}

/// `POST /auth/{tipo}/desafios`; devolve o `desafio_id`.
async fn criar_desafio(
    amb: &Ambiente,
    tipo: &str,
    cred: (&'static str, String),
    acao_codigo: &str,
    alvo: Value,
) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/{tipo}/desafios"),
        &[cred, origem(), acao()],
        Some(&json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio {tipo}: {}", texto(&r));
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

async fn confirmar(
    amb: &Ambiente,
    tipo: &str,
    cred: (&'static str, String),
    id: &str,
    corpo: Value,
) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/{tipo}/desafios/{id}/confirmar"),
        &[cred, origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await
}

/// Nível 3 de `adm` pelo caminho do C3 (Passkey `UV` simulada no CAS) + guarda central: o que o
/// `/confirmar` faz depois de verificar a asserção.
async fn n3_direto(amb: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    let id = servico::util::sha256_hex(
        format!("z6-{acao_codigo}-{}", servico::i2_comum::agora_ms()).as_bytes(),
    );
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let t = agora();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: t,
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
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&amb.nucleo, &d, t).expect("guardar confirmação");
    id
}

// ------------------------------------------------------------ titular

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn titular_com_senha_e_totp_libera_sessoes_outras_uma_vez() {
    let amb = subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await;
    let segredo = ativar_totp_ana(&amb).await;
    let cookie = cookie_ana_2fa(&amb, &segredo).await;
    let ck = || ("Cookie", cookie.clone());

    let d = criar_desafio(&amb, "titular", ck(), "conta.sessoes_outras", json!({})).await;
    // Passo seguinte (+30 s): a ativação usou o anterior e o login o atual (anti-replay estrito
    // do C3-09.3, um só para os três).
    let codigo = gerar_totp_c3(&segredo, agora() + 30).unwrap();
    let r = confirmar(
        &amb,
        "titular",
        ck(),
        &d,
        json!({ "metodo": "senha_totp", "senha": SENHA, "codigo_totp": codigo }),
    )
    .await;
    assert_eq!(r.status, 200, "confirmar: {}", texto(&r));
    assert_eq!(r.json()["confirmado"], true);
    assert_eq!(r.json()["acao_codigo"], "conta.sessoes_outras");

    let corpo = json!({ "desafio_id": d }).to_string();
    let r = pedir(
        amb.porta,
        "DELETE",
        "/api/v1/config/conta/sessoes/outras",
        &[ck(), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "sessoes/outras: {}", texto(&r));

    // Uso único.
    let r = pedir(
        amb.porta,
        "DELETE",
        "/api/v1/config/conta/sessoes/outras",
        &[ck(), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn titular_sem_desafio_e_recusado() {
    let amb = subir().await;
    // `desativar` confere o formato do corpo (código de 6 dígitos) antes da reautenticação: com
    // um código bem formado, a recusa que sobra é a do titular sem desafio.
    for (m, rota, corpo) in [
        ("DELETE", "/api/v1/config/conta/sessoes/outras", "{}"),
        (
            "POST",
            "/api/v1/config/conta/dois-passos/desativar",
            r#"{"codigo":"000000"}"#,
        ),
        (
            "POST",
            "/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar",
            "{}",
        ),
        ("DELETE", "/api/v1/config/conta/passkeys/pk-1", "{}"),
    ] {
        let r = pedir(
            amb.porta,
            m,
            rota,
            &[bearer(TOK_ANA), origem(), acao()],
            Some(corpo),
        )
        .await;
        assert_eq!(r.status, 403, "{m} {rota}: {}", texto(&r));
        assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria", "{m} {rota}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn senha_e_totp_nao_confirmam_nivel3() {
    let amb = subir().await;
    let d = criar_desafio(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        "pessoas.suspender",
        json!({ "pessoa": "bob" }),
    )
    .await;
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d,
        json!({ "metodo": "senha_totp", "senha": SENHA, "codigo_totp": "000000" }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.totp_proibido_nivel3");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn senha_e_totp_so_no_cookie_web() {
    let amb = subir().await;
    let d = criar_desafio(
        &amb,
        "titular",
        bearer(TOK_ANA),
        "conta.sessoes_outras",
        json!({}),
    )
    .await;
    let r = confirmar(
        &amb,
        "titular",
        bearer(TOK_ANA),
        &d,
        json!({ "metodo": "senha_totp", "senha": SENHA, "codigo_totp": "000000" }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_metodo_invalido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desafio_de_outra_pessoa_nao_aparece() {
    let amb = subir().await;
    let d = criar_desafio(
        &amb,
        "titular",
        bearer(TOK_ANA),
        "conta.sessoes_outras",
        json!({}),
    )
    .await;
    let r = confirmar(
        &amb,
        "titular",
        bearer(i2_comum::TOK_BOB),
        &d,
        json!({ "metodo": "passkey" }),
    )
    .await;
    // O desafio é lido antes de olhar o método: alheio responde como inexistente.
    assert_eq!(r.status, 404, "desafio alheio: {}", texto(&r));
    assert_eq!(r.codigo(), "recurso.nao_encontrado");
}

// ------------------------------------------------------------ Passkey

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_desligada_responde_501() {
    let amb = subir().await;
    let d = criar_desafio(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        "pessoas.suspender",
        json!({ "pessoa": "bob" }),
    )
    .await;
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d,
        json!({ "metodo": "passkey" }),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));

    for rota in [
        "/api/v1/sessao-web/passkey/iniciar",
        "/api/v1/sessao-web/passkey/concluir",
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            rota,
            &[origem()],
            Some(r#"{"pessoa":"ana"}"#),
        )
        .await;
        assert_eq!(r.status, 501, "{rota}: {}", texto(&r));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_ligada_sem_cadastro_responde_409() {
    let amb = subir_com(com_webauthn).await;
    let d = criar_desafio(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        "pessoas.suspender",
        json!({ "pessoa": "bob" }),
    )
    .await;
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d,
        json!({ "metodo": "passkey" }),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.passkey_ausente");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_por_passkey_sem_conta_devolve_opcoes_falsas() {
    let amb = subir_com(com_webauthn).await;
    // Conta inexistente e conta sem Passkey respondem igual (sem enumerar).
    let mut formas = Vec::new();
    for pessoa in ["ana", "ninguem"] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/passkey/iniciar",
            &[origem()],
            Some(&json!({ "pessoa": pessoa }).to_string()),
        )
        .await;
        assert_eq!(r.status, 200, "{pessoa}: {}", texto(&r));
        let j = r.json();
        let mut chaves: Vec<String> = j.as_object().unwrap().keys().cloned().collect();
        chaves.sort();
        formas.push(chaves);
    }
    assert_eq!(formas[0], formas[1]);
}

/// Revisão (1): a origem é conferida antes do ramo conta real × enfeite; com a origem do
/// RP diferente da do pedido, conta sem Passkey e conta inexistente recebem o mesmo `403`.
/// (A conta com Passkey cadastrada entra quando houver o autenticador de teste.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_por_passkey_confere_origem_antes_da_conta() {
    // O filtro aceita `ORIGEM_PORTAL`; o RP espera outra origem.
    let amb = subir_com(|c| {
        c.cadernos.c3_conta.webauthn.rp_id = "outra.exemplo.invalid".to_owned();
        c.cadernos.c3_conta.webauthn.rp_name = "Portal de teste".to_owned();
        c.cadernos.c3_conta.webauthn.origem = "https://outra.exemplo.invalid".to_owned();
    })
    .await;
    let mut respostas = Vec::new();
    for pessoa in ["ana", "ninguem"] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/passkey/iniciar",
            &[origem()],
            Some(&json!({ "pessoa": pessoa }).to_string()),
        )
        .await;
        assert_eq!(r.status, 403, "{pessoa}: {}", texto(&r));
        assert_eq!(r.codigo(), "passkey.origem_divergente", "{pessoa}");
        respostas.push(r.json());
    }
    assert_eq!(respostas[0], respostas[1], "resposta difere por conta");
}

// ------------------------------------------------------------ K1, IP, áreas

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suspender_com_nivel3_relata_ptys_encerrados() {
    let amb = subir().await;
    let d = n3_direto(&amb, "pessoas.suspender", &json!({ "pessoa": "bob" })).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/pessoas/bob/suspender",
        &[bearer(TOK_ADM), origem(), acao(), idem("z6-suspender-bob")],
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["pessoa"]["estado"], "suspensa", "{j}");
    assert!(
        j["cascata"]["ptys_encerrados"].is_u64(),
        "cascata sem ptys_encerrados: {j}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrar_tem_teto_por_ip_com_retry_after() {
    let amb = subir().await;
    let mut recusa = None;
    for i in 0..(servico::sessao_web::ENTRAR_POR_IP_MIN + 1) {
        // Corpo inválido: não gasta o limitador de falhas do par, só o teto por IP.
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/entrar",
            &[origem()],
            Some("{}"),
        )
        .await;
        if r.status == 429 {
            recusa = Some((i, r));
            break;
        }
    }
    let (i, r) = recusa.expect("o teto por IP não recusou");
    assert_eq!(i, servico::sessao_web::ENTRAR_POR_IP_MIN, "recusou cedo");
    let espera: u64 = r
        .h("retry-after")
        .expect("Retry-After")
        .parse()
        .expect("Retry-After numérico");
    assert!((1..=60).contains(&espera), "Retry-After {espera}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn areas_so_pedem_nivel3_com_a_chave_ligada() {
    // Desligada (padrão): desarquivar área ativa não pede prova.
    let amb = subir().await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/desarquivar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_ne!(r.codigo(), "auth.nivel3_obrigatorio", "{}", texto(&r));

    // Ligada: sem desafio, 403; com Nível 3 do alvo `{"area": id}`, passa da prova.
    let amb = subir_com(|c| c.cadernos.c3_admin.areas_exigem_nivel3 = true).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/desarquivar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    let d = n3_direto(&amb, "areas.desarquivar", &json!({ "area": "trabalho" })).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/desarquivar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert!(
        !r.codigo().starts_with("auth."),
        "prova recusada: {} {}",
        r.status,
        texto(&r)
    );
}

// ------------------------------------------------------------ Z13b: autenticador ES256 de teste

/// `rp_id` de `com_webauthn`.
const RP_ID: &str = "portal.exemplo.invalid";

/// Copiada de `clientes-nativos/tests/transportes_e_webauthn.rs` (`construir_auth_data_registro`).
fn construir_auth_data_registro(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    cose_key_cbor: &[u8],
) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(&rp_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out.extend_from_slice(&[0xAAu8; 16]); // AAGUID
    let len_u16 = u16::try_from(cred_id.len()).unwrap_or(0);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(cred_id);
    out.extend_from_slice(cose_key_cbor);
    out
}

/// Copiada de `clientes-nativos/tests/transportes_e_webauthn.rs` (`construir_auth_data_asserto`).
fn construir_auth_data_asserto(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&rp_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

/// Copiada de `clientes-nativos/tests/transportes_e_webauthn.rs` (`assinar_passkey_es256`).
#[allow(clippy::too_many_arguments)]
fn assinar_passkey_es256(
    sk: &P256SigningKey,
    cred_id: &[u8],
    rp_id: &str,
    origin: &str,
    challenge: &str,
    flags: u8,
    sign_count: u32,
    cross_origin: bool,
) -> RespostaAutenticacaoPasskey {
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": cross_origin,
    });
    let client_data_bytes = serde_json::to_vec(&client_data).unwrap();
    let auth_data = construir_auth_data_asserto(rp_id, flags, sign_count);
    let cd_hash = Sha256::digest(&client_data_bytes);

    let mut msg = Vec::with_capacity(auth_data.len() + 32);
    msg.extend_from_slice(&auth_data);
    msg.extend_from_slice(&cd_hash);

    let sig_raw: p256::ecdsa::Signature = sk.sign(&msg);
    let sig = sig_raw.to_der();
    RespostaAutenticacaoPasskey {
        credential_id_b64url: b64url_codificar(cred_id),
        client_data_json_b64url: b64url_codificar(&client_data_bytes),
        authenticator_data_b64url: b64url_codificar(&auth_data),
        signature_b64url: b64url_codificar(sig.as_bytes()),
    }
}

/// Autenticador de teste: chave ES256 e id de credencial.
struct Autenticador {
    sk: P256SigningKey,
    cred_id: Vec<u8>,
}

impl Autenticador {
    fn novo(rotulo: &str) -> Autenticador {
        let segredo = gerar_chave_secreta_p256_aleatoria().expect("chave P-256");
        Autenticador {
            sk: P256SigningKey::from(&segredo),
            cred_id: format!("cred-es256-{rotulo}").into_bytes(),
        }
    }

    /// Asserção do challenge com as `flags` e o contador dados, na origem do portal.
    fn assinar(&self, challenge: &str, flags: u8, sign_count: u32) -> Value {
        serde_json::to_value(assinar_passkey_es256(
            &self.sk,
            &self.cred_id,
            RP_ID,
            i2_comum::ORIGEM_PORTAL,
            challenge,
            flags,
            sign_count,
            false,
        ))
        .unwrap()
    }
}

/// Prova `titular_reauth` de `pessoa` pelo caminho do C3 + guarda central (como `n3_direto`):
/// o `/confirmar` do titular por Passkey precisaria de uma Passkey já cadastrada.
async fn titular_direto(
    amb: &Ambiente,
    pessoa: &str,
    papel: PapelContaS4,
    acao_codigo: &str,
    alvo: &Value,
) -> String {
    let id = servico::util::sha256_hex(
        format!(
            "z13b-{pessoa}-{acao_codigo}-{}",
            servico::i2_comum::agora_ms()
        )
        .as_bytes(),
    );
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let t = agora();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::TitularReauth,
            pessoa_titular: pessoa,
            acao_codigo,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio titular");
    let conta = EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel,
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
                tipo_exigido: TipoDesafioConfirmacao::TitularReauth,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio titular");
    servico::i2_comum::guardar_confirmacao(&amb.nucleo, &d, t).expect("guardar confirmação");
    id
}

/// Cadastra a Passkey do autenticador para quem `cred` autentica (`registrar/{iniciar,concluir}`,
/// com a prova do titular). O atestado sai com contador `1`.
async fn cadastrar_passkey(
    amb: &Ambiente,
    pessoa: &str,
    papel: PapelContaS4,
    cred: (&'static str, String),
    aut: &Autenticador,
) {
    let d = titular_direto(amb, pessoa, papel, "conta.passkey_registrar", &json!({})).await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/passkeys/registrar/iniciar",
        &[cred.clone(), origem(), acao()],
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "registrar/iniciar: {}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    let desafio = j["desafio_id"].as_str().unwrap().to_owned();
    let challenge = j["opcoes_webauthn"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(j["opcoes_webauthn"]["userVerification"], "required");

    let ponto = aut.sk.verifying_key().to_encoded_point(false);
    let cose = codificar_cose_es256_cbor(ponto.as_bytes()).unwrap();
    let auth_data =
        construir_auth_data_registro(RP_ID, FLAG_UP | FLAG_UV | FLAG_AT, 1, &aut.cred_id, &cose);
    let att = codificar_attestation_object_none_cbor(&auth_data).unwrap();
    let cd = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": i2_comum::ORIGEM_PORTAL,
        "crossOrigin": false,
    }))
    .unwrap();
    let resposta = RespostaRegistroPasskey {
        credential_id_b64url: b64url_codificar(&aut.cred_id),
        client_data_json_b64url: b64url_codificar(&cd),
        attestation_object_b64url: b64url_codificar(&att),
    };
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/passkeys/registrar/concluir",
        &[cred, origem(), acao()],
        Some(
            &json!({ "desafio_id": desafio, "resposta": resposta, "apelido": "Teste" }).to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "registrar/concluir: {}", texto(&r));
}

/// `sessao-web/passkey/iniciar` de `pessoa`; devolve (desafio_id, challenge).
async fn login_passkey_iniciar(amb: &Ambiente, pessoa: &str) -> (String, String) {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/passkey/iniciar",
        &[origem()],
        Some(&json!({ "pessoa": pessoa }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "passkey/iniciar: {}", texto(&r));
    let j = r.json();
    (
        j["desafio_id"].as_str().unwrap().to_owned(),
        j["opcoes_webauthn"]["challenge"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

async fn login_passkey_concluir(amb: &Ambiente, desafio: &str, resposta: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/passkey/concluir",
        &[origem()],
        Some(&json!({ "desafio_id": desafio, "resposta_webauthn": resposta }).to_string()),
    )
    .await
}

/// Etapa 1 do `/confirmar` por Passkey: devolve o challenge vinculado ao desafio.
async fn confirmar_etapa1(
    amb: &Ambiente,
    tipo: &str,
    cred: (&'static str, String),
    id: &str,
) -> String {
    let r = confirmar(amb, tipo, cred, id, json!({ "metodo": "passkey" })).await;
    assert_eq!(r.status, 200, "etapa 1: {}", texto(&r));
    assert_eq!(r.json()["etapa"], "webauthn");
    r.json()["opcoes_webauthn"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_cadastro_e_login_e_replay_recusado() {
    let amb = subir_com(com_webauthn).await;
    let aut = Autenticador::novo("ana");
    cadastrar_passkey(&amb, "ana", PapelContaS4::Usuario, bearer(TOK_ANA), &aut).await;

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/passkeys",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r.json()["passkeys"].as_array().map(Vec::len), Some(1));

    // Login feliz: contador 2 > 1, UP e UV.
    let (desafio, challenge) = login_passkey_iniciar(&amb, "ana").await;
    let resposta = aut.assinar(&challenge, FLAG_UP | FLAG_UV, 2);
    let r = login_passkey_concluir(&amb, &desafio, &resposta).await;
    assert_eq!(r.status, 200, "login por Passkey: {}", texto(&r));
    let cookie = cookie_de(&r);
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("Cookie", cookie), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "sessão aberta pela Passkey: {}", texto(&r));

    // Replay da mesma asserção no mesmo desafio: o CAS do C3 já consumiu; nada de cookie.
    let r = login_passkey_concluir(&amb, &desafio, &resposta).await;
    assert_eq!(r.status, 401, "replay: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.credenciais_invalidas");
    assert!(r.h("set-cookie").is_none(), "replay abriu sessão");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_por_passkey_sem_uv_e_recusado_sem_queimar_o_desafio() {
    let amb = subir_com(com_webauthn).await;
    let aut = Autenticador::novo("ana-uv");
    cadastrar_passkey(&amb, "ana", PapelContaS4::Usuario, bearer(TOK_ANA), &aut).await;

    let (desafio, challenge) = login_passkey_iniciar(&amb, "ana").await;
    // UP sem UV: o verificador recusa antes do CAS do C3.
    let sem_uv = aut.assinar(&challenge, FLAG_UP, 2);
    let r = login_passkey_concluir(&amb, &desafio, &sem_uv).await;
    assert_eq!(r.status, 401, "sem UV: {}", texto(&r));
    assert!(r.h("set-cookie").is_none());

    // O desafio segue aberto (validar não consome): a mesma cerimônia com UV entra.
    let com_uv = aut.assinar(&challenge, FLAG_UP | FLAG_UV, 3);
    let r = login_passkey_concluir(&amb, &desafio, &com_uv).await;
    assert_eq!(r.status, 200, "com UV depois da recusa: {}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmar_nivel3_por_passkey_e_replay_recusado() {
    let amb = subir_com(com_webauthn).await;
    let aut = Autenticador::novo("adm");
    cadastrar_passkey(
        &amb,
        "adm",
        PapelContaS4::Administrador,
        bearer(TOK_ADM),
        &aut,
    )
    .await;

    let alvo = json!({ "pessoa": "bob" });
    let d = criar_desafio(&amb, "nivel3", bearer(TOK_ADM), "pessoas.suspender", alvo).await;
    let challenge = confirmar_etapa1(&amb, "nivel3", bearer(TOK_ADM), &d).await;
    let resposta = aut.assinar(&challenge, FLAG_UP | FLAG_UV, 2);
    let antes = agora();
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d,
        json!({ "metodo": "passkey", "resposta_webauthn": resposta }),
    )
    .await;
    assert_eq!(r.status, 200, "confirmar por Passkey: {}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    assert_eq!(j["confirmado"], true);
    assert_eq!(j["acao_codigo"], "pessoas.suspender");
    // `valido_ate` é o prazo que a guarda guardou (120 s a partir do consumo, no máximo).
    let valido_ate = j["valido_ate"].as_i64().unwrap();
    assert!(valido_ate > antes, "valido_ate no passado: {j}");
    assert!(
        valido_ate <= agora() + servico::i2_comum::PRAZO_CONFIRMACAO_S,
        "valido_ate além do prazo: {j}"
    );

    // Replay da asserção: a cerimônia foi tirada e o desafio está consumido. O `/confirmar`
    // recusa desafio que não está mais aberto com `410 auth.desafio_expirado` (contrato S-44).
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d,
        json!({ "metodo": "passkey", "resposta_webauthn": resposta }),
    )
    .await;
    assert_eq!(r.status, 410, "replay: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");

    // A prova vale para a ação (uma vez).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/pessoas/bob/suspender",
        &[
            bearer(TOK_ADM),
            origem(),
            acao(),
            idem("z13b-suspender-bob"),
        ],
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "suspender com a prova: {}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmar_recusa_assercao_de_outro_desafio_e_sem_uv() {
    let amb = subir_com(com_webauthn).await;
    let aut = Autenticador::novo("adm-2");
    cadastrar_passkey(
        &amb,
        "adm",
        PapelContaS4::Administrador,
        bearer(TOK_ADM),
        &aut,
    )
    .await;

    // Dois desafios de ações diferentes; a asserção do primeiro apresentada ao segundo.
    let d1 = criar_desafio(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        "pessoas.suspender",
        json!({ "pessoa": "bob" }),
    )
    .await;
    let d2 = criar_desafio(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        "pessoas.encerrar_sessoes",
        json!({ "pessoa": "bob" }),
    )
    .await;
    let c1 = confirmar_etapa1(&amb, "nivel3", bearer(TOK_ADM), &d1).await;
    let _c2 = confirmar_etapa1(&amb, "nivel3", bearer(TOK_ADM), &d2).await;
    let de_d1 = aut.assinar(&c1, FLAG_UP | FLAG_UV, 2);
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d2,
        json!({ "metodo": "passkey", "resposta_webauthn": de_d1 }),
    )
    .await;
    assert_eq!(r.status, 403, "asserção de outro desafio: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.passkey_invalida");

    // UV ausente no desafio certo: recusada antes do CAS.
    let c2 = confirmar_etapa1(&amb, "nivel3", bearer(TOK_ADM), &d2).await;
    let sem_uv = aut.assinar(&c2, FLAG_UP, 3);
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d2,
        json!({ "metodo": "passkey", "resposta_webauthn": sem_uv }),
    )
    .await;
    assert_eq!(r.status, 403, "sem UV: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.passkey_invalida");

    // Nenhuma das recusas queimou o desafio: nova cerimônia, asserção certa, confirma.
    let c2 = confirmar_etapa1(&amb, "nivel3", bearer(TOK_ADM), &d2).await;
    let certa = aut.assinar(&c2, FLAG_UP | FLAG_UV, 4);
    let r = confirmar(
        &amb,
        "nivel3",
        bearer(TOK_ADM),
        &d2,
        json!({ "metodo": "passkey", "resposta_webauthn": certa }),
    )
    .await;
    assert_eq!(
        r.status,
        200,
        "desafio certo depois das recusas: {}",
        texto(&r)
    );
    assert_eq!(r.json()["acao_codigo"], "pessoas.encerrar_sessoes");
}

// ------------------------------------------------------------ Z13b: troca de senha do titular

async fn entrar_ana(amb: &Ambiente, senha: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": "ana", "senha": senha }).to_string()),
    )
    .await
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn troca_de_senha_preserva_a_sessao_atual_e_derruba_as_outras() {
    const NOVA: &str = "senha-nova-do-titular-z13b";
    let amb = subir().await;
    let r = entrar_ana(&amb, SENHA).await;
    assert_eq!(r.status, 200, "entrar 1: {}", texto(&r));
    let atual_ck = cookie_de(&r);
    let r = entrar_ana(&amb, SENHA).await;
    assert_eq!(r.status, 200, "entrar 2: {}", texto(&r));
    let outra_ck = cookie_de(&r);
    // Fluxo ao vivo da outra sessão (o resumo é o que `EstadoWeb::derrubar` usa).
    let resumo_outra = servico::util::sha256_hex(outra_ck.split_once('=').unwrap().1.as_bytes());
    let mut fluxo = amb.srv.web.assinar_derrubada(&resumo_outra);
    let ck = || ("Cookie", atual_ck.clone());
    let rota = "/api/v1/config/conta/senha";

    // Sem prova: 403 de titular.
    let r = pedir(
        amb.porta,
        "POST",
        rota,
        &[ck(), origem(), acao()],
        Some(&json!({ "senha_nova": NOVA }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "sem prova: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");

    let d = titular_direto(
        &amb,
        "ana",
        PapelContaS4::Usuario,
        "conta.senha_trocar",
        &json!({}),
    )
    .await;

    // Senha curta: 400 antes da prova (a prova segue valendo abaixo). A senha não volta no erro.
    let r = pedir(
        amb.porta,
        "POST",
        rota,
        &[ck(), origem(), acao()],
        Some(&json!({ "senha_nova": "curta", "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "senha curta: {}", texto(&r));
    assert!(!texto(&r).contains("curta"), "senha ecoada: {}", texto(&r));

    let r = pedir(
        amb.porta,
        "POST",
        rota,
        &[ck(), origem(), acao()],
        Some(&json!({ "senha_nova": NOVA, "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "trocar senha: {}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let j = r.json();
    assert_eq!(j["sessao_atual_preservada"], true, "{j}");
    assert!(j["sessoes_encerradas"].as_u64().unwrap() >= 1, "{j}");
    assert!(!texto(&r).contains(NOVA), "senha na resposta");

    // A sessão de onde veio o pedido segue; a outra caiu.
    assert_eq!(
        atual(&amb, &atual_ck).await.status,
        200,
        "sessão atual caiu"
    );
    assert_eq!(
        atual(&amb, &outra_ck).await.status,
        401,
        "a outra sessão seguiu viva"
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), fluxo.changed())
        .await
        .expect("derrubada em 2 s")
        .ok();
    assert!(*fluxo.borrow(), "fluxo da outra sessão não caiu");

    // A senha velha não entra mais; a nova entra.
    let r = entrar_ana(&amb, SENHA).await;
    assert_eq!(r.status, 401, "senha velha: {}", texto(&r));
    let r = entrar_ana(&amb, NOVA).await;
    assert_eq!(r.status, 200, "senha nova: {}", texto(&r));

    // Repetição com a mesma prova: uso único.
    let r = pedir(
        amb.porta,
        "POST",
        rota,
        &[ck(), origem(), acao()],
        Some(&json!({ "senha_nova": "outra-senha-bem-comprida", "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "repetição: {}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}
