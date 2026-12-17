//! Sec — achados #5 (Médio) e #6 (Médio):
//!
//! 1. Conta só com Passkey não entra apenas com senha (`entrar` devolve desafio pré-2FA com
//!    `metodos` contendo `"passkey"` e sem `"totp"`), e consegue concluir via pré-2FA com
//!    asserção WebAuthn/Passkey abrindo sessão com `mfa_metodo = "passkey"`.
//! 2. Política global `exigir_2fa_admin` / `exigir_2fa_equipe` ligada + conta sem fator recebe
//!    sessão restrita (`403 auth.dois_passos_obrigatorio` fora das rotas de setup, sair e estado
//!    da sessão) até configurar TOTP ou Passkey; política desligada preserva o fluxo normal.
//! 3. Login com TOTP ou Passkey persiste `mfa_verificado_em` e `mfa_metodo` em `sessoes_web`,
//!    exibidos em `GET /api/v1/config/conta/sessoes` e aceitos em `POST /api/v1/aparelhos/parear`.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, Resp, SENHA, TOK_SO_APPS, acao, bearer, origem, pedir, subir_com};
use nucleo_clientes_nativos::b64url_codificar;
use nucleo_clientes_nativos::passkey_webauthn::{
    FLAG_AT, FLAG_UP, FLAG_UV, RespostaAutenticacaoPasskey, RespostaRegistroPasskey,
    codificar_attestation_object_none_cbor, codificar_cose_es256_cbor,
};
use nucleo_clientes_nativos::push_web::gerar_chave_secreta_p256_aleatoria;
use nucleo_equipe::c3::autenticacao_2fa::{
    PedidoConfirmarDesafio, PoliticaDoisPassos, gerar_totp_c3,
};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::ecdsa::signature::Signer as P256Signer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RP_ID: &str = "portal.exemplo.invalid";

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

fn cookie_de(r: &Resp) -> String {
    r.h("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn resumo_do_cookie(cookie: &str) -> String {
    let id = cookie.split_once('=').unwrap().1;
    servico::util::sha256_hex(id.as_bytes())
}

fn com_webauthn_e_2fa(c: &mut servico::config::Config) {
    c.cadernos.c3_conta.dois_passos_habilitado = true;
    c.cadernos.c3_conta.webauthn.rp_id = RP_ID.to_owned();
    c.cadernos.c3_conta.webauthn.rp_name = "Portal de teste".to_owned();
    c.cadernos.c3_conta.webauthn.origem = i2_comum::ORIGEM_PORTAL.to_owned();
}

async fn entrar_pessoa(amb: &Ambiente, pessoa: &str, senha: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&json!({ "pessoa": pessoa, "senha": senha }).to_string()),
    )
    .await
}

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
    out.extend_from_slice(&[0xAAu8; 16]);
    let len_u16 = u16::try_from(cred_id.len()).unwrap_or(0);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(cred_id);
    out.extend_from_slice(cose_key_cbor);
    out
}

fn construir_auth_data_asserto(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&rp_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn assinar_passkey_es256(
    sk: &P256SigningKey,
    cred_id: &[u8],
    rp_id: &str,
    origin: &str,
    challenge: &str,
    flags: u8,
    sign_count: u32,
) -> RespostaAutenticacaoPasskey {
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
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

struct Autenticador {
    sk: P256SigningKey,
    cred_id: Vec<u8>,
}

impl Autenticador {
    fn novo(rotulo: &str) -> Self {
        let segredo = gerar_chave_secreta_p256_aleatoria().expect("chave P-256");
        Self {
            sk: P256SigningKey::from(&segredo),
            cred_id: format!("cred-sec-5986-{rotulo}").into_bytes(),
        }
    }

    fn asserto(&self, challenge: &str, sign_count: u32) -> Value {
        let r = assinar_passkey_es256(
            &self.sk,
            &self.cred_id,
            RP_ID,
            i2_comum::ORIGEM_PORTAL,
            challenge,
            FLAG_UP | FLAG_UV,
            sign_count,
        );
        serde_json::to_value(r).unwrap()
    }
}

async fn titular_direto(
    amb: &Ambiente,
    pessoa: &str,
    papel: PapelContaS4,
    acao_codigo: &str,
    alvo: &Value,
) -> String {
    let id = servico::util::sha256_hex(
        format!(
            "sec5986-{pessoa}-{acao_codigo}-{}",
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

async fn cadastrar_passkey(
    amb: &Ambiente,
    pessoa: &str,
    papel: PapelContaS4,
    cookie: &str,
    aut: &Autenticador,
) {
    let cred = ("cookie", cookie.to_owned());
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
    let j = r.json();
    let desafio = j["desafio_id"].as_str().unwrap().to_owned();
    let challenge = j["opcoes_webauthn"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();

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
            &json!({ "desafio_id": desafio, "resposta": resposta, "apelido": "Sec5986" })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "registrar/concluir: {}", texto(&r));
}

async fn ativar_totp(amb: &Ambiente, cookie: &str) -> String {
    let r_ini = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/iniciar",
        &[("cookie", cookie.to_owned()), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_ini.status, 200, "dois-passos/iniciar: {}", texto(&r_ini));
    let segredo = r_ini.json()["segredo_manual"]
        .as_str()
        .expect("segredo_manual")
        .to_owned();
    let codigo = gerar_totp_c3(&segredo, agora()).expect("totp");
    let r_conf = pedir(
        amb.porta,
        "POST",
        "/api/v1/config/conta/dois-passos/confirmar",
        &[("cookie", cookie.to_owned()), origem(), acao()],
        Some(&json!({ "codigo": codigo }).to_string()),
    )
    .await;
    assert_eq!(
        r_conf.status,
        200,
        "dois-passos/confirmar: {}",
        texto(&r_conf)
    );
    segredo
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conta_so_com_passkey_exige_pre_2fa_e_entra_via_passkey() {
    let amb = subir_com(com_webauthn_e_2fa).await;
    let r_ana = entrar_pessoa(&amb, "ana", SENHA).await;
    assert_eq!(r_ana.status, 200, "entrar inicial ana: {}", texto(&r_ana));
    let cookie_inicial = cookie_de(&r_ana);

    let aut = Autenticador::novo("ana-passkey");
    cadastrar_passkey(&amb, "ana", PapelContaS4::Usuario, &cookie_inicial, &aut).await;

    // Conta com Passkey ativa (e sem TOTP) não recebe cookie só com senha.
    let r_login = entrar_pessoa(&amb, "ana", SENHA).await;
    assert_eq!(r_login.status, 200, "entrar pré-2FA: {}", texto(&r_login));
    assert!(
        r_login.h("set-cookie").is_none(),
        "não pode emitir cookie só com senha quando há Passkey"
    );
    let j = r_login.json();
    assert_eq!(j["requer_dois_passos"], json!(true));
    let metodos: Vec<&str> = j["metodos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        metodos.contains(&"passkey"),
        "metodos deve listar passkey: {j}"
    );
    assert!(
        !metodos.contains(&"totp"),
        "conta só com Passkey não deve listar totp: {j}"
    );

    let desafio_id = j["desafio_id"].as_str().unwrap().to_owned();
    let webauthn_desafio_id = j["webauthn_desafio_id"].as_str().unwrap().to_owned();
    let challenge = j["opcoes_webauthn"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let resposta_wa = aut.asserto(&challenge, 2);

    let r_ver = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/dois-passos/verificar",
        &[origem()],
        Some(
            &json!({
                "desafio_id": desafio_id,
                "webauthn_desafio_id": webauthn_desafio_id,
                "resposta_webauthn": resposta_wa,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_ver.status,
        200,
        "dois-passos/verificar com Passkey: {}",
        texto(&r_ver)
    );
    let cookie_mfa = cookie_de(&r_ver);

    let r_atual = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("cookie", cookie_mfa.clone())],
        None,
    )
    .await;
    assert_eq!(r_atual.status, 200);
    assert_eq!(r_atual.json()["dois_fatores_pendente"], json!(false));

    let r_sess = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/sessoes",
        &[("cookie", cookie_mfa)],
        None,
    )
    .await;
    assert_eq!(r_sess.status, 200, "sessoes: {}", texto(&r_sess));
    let tem_passkey = r_sess.json()["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["atual"] == json!(true) && s["mfa_metodo"] == json!("passkey"));
    assert!(
        tem_passkey,
        "sessão atual deve registrar mfa_metodo = passkey: {}",
        texto(&r_sess)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn politica_global_2fa_restringe_conta_sem_fator_ate_configurar() {
    let amb = subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await;

    // 1) Política padrão: exigir_2fa_admin = true, exigir_2fa_equipe = false.
    // Admin sem fator recebe sessão restrita.
    let r_adm = entrar_pessoa(&amb, "adm", SENHA).await;
    assert_eq!(r_adm.status, 200, "entrar adm: {}", texto(&r_adm));
    let cookie_adm = cookie_de(&r_adm);

    let r_atual = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(r_atual.status, 200);
    assert_eq!(r_atual.json()["dois_fatores_pendente"], json!(true));

    let r_areas_adm = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(
        r_areas_adm.status,
        403,
        "rota comum deve bloquear admin sem 2FA: {}",
        texto(&r_areas_adm)
    );
    assert_eq!(r_areas_adm.codigo(), "auth.dois_passos_obrigatorio");

    // Usuário comum sem fator segue liberado enquanto exigir_2fa_equipe = false.
    let r_bob = entrar_pessoa(&amb, "bob", SENHA).await;
    assert_eq!(r_bob.status, 200);
    let cookie_bob = cookie_de(&r_bob);
    let r_areas_bob = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_bob.clone())],
        None,
    )
    .await;
    assert_eq!(
        r_areas_bob.status,
        200,
        "equipe sem política global não deve ser bloqueada: {}",
        texto(&r_areas_bob)
    );

    // Admin configura TOTP nas rotas de setup liberadas -> sessão é desbloqueada.
    let _ = ativar_totp(&amb, &cookie_adm).await;
    let r_atual_pos = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(r_atual_pos.status, 200);
    assert_eq!(r_atual_pos.json()["dois_fatores_pendente"], json!(false));

    let r_areas_pos = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_adm)],
        None,
    )
    .await;
    assert_eq!(
        r_areas_pos.status,
        200,
        "admin com TOTP deve acessar rotas normalmente: {}",
        texto(&r_areas_pos)
    );

    // 2) Liga exigir_2fa_equipe = true -> sessões antigas de contas sem 2FA são revogadas
    // (`401`), e ao entrar de novo bob (sem fator) recebe sessão restrita (`403`), podendo sair.
    amb.nucleo
        .c3
        .atualizar_politica_2fa(
            "adm",
            &PoliticaDoisPassos {
                exigir_2fa_admin: true,
                exigir_2fa_equipe: true,
                permitir_lembrar_aparelho_admin: false,
            },
            agora(),
        )
        .await
        .expect("atualizar política 2FA");
    let r_bob_rev = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_bob)],
        None,
    )
    .await;
    assert_eq!(
        r_bob_rev.status,
        401,
        "sessão anterior de bob deve ter sido revogada ao ligar exigir_2fa_equipe: {}",
        texto(&r_bob_rev)
    );

    let r_bob_novo = entrar_pessoa(&amb, "bob", SENHA).await;
    assert_eq!(r_bob_novo.status, 200);
    let cookie_bob_novo = cookie_de(&r_bob_novo);
    let r_bob_bloq = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_bob_novo.clone())],
        None,
    )
    .await;
    assert_eq!(r_bob_bloq.status, 403);
    assert_eq!(r_bob_bloq.codigo(), "auth.dois_passos_obrigatorio");

    let r_sair = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        &[("cookie", cookie_bob_novo), origem()],
        None,
    )
    .await;
    assert_eq!(
        r_sair.status,
        200,
        "sair deve continuar liberado: {}",
        texto(&r_sair)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_mfa_persiste_verificado_em_e_metodo_em_sessoes_web() {
    let amb = subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await;

    // 1) Conta sem MFA (bob): mfa_metodo = null e /aparelhos/parear recusa com 403 reautenticacao_necessaria.
    let r_bob = entrar_pessoa(&amb, "bob", SENHA).await;
    assert_eq!(r_bob.status, 200);
    let cookie_bob = cookie_de(&r_bob);
    let r_parear_bob = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear",
        &[("cookie", cookie_bob.clone()), origem(), acao()],
        Some(&json!({ "escopo_sugerido": "leitura" }).to_string()),
    )
    .await;
    assert_eq!(
        r_parear_bob.status,
        403,
        "sem MFA recente deve recusar pareamento: {}",
        texto(&r_parear_bob)
    );
    assert_eq!(r_parear_bob.codigo(), "reautenticacao_necessaria");

    // 2) Ana ativa TOTP e faz login com pré-2FA.
    let r_ana_ini = entrar_pessoa(&amb, "ana", SENHA).await;
    assert_eq!(r_ana_ini.status, 200);
    let segredo = ativar_totp(&amb, &cookie_de(&r_ana_ini)).await;

    let r_entrar = entrar_pessoa(&amb, "ana", SENHA).await;
    assert_eq!(r_entrar.status, 200);
    assert!(r_entrar.h("set-cookie").is_none());
    let desafio_id = r_entrar.json()["desafio_id"].as_str().unwrap().to_owned();
    let codigo = gerar_totp_c3(&segredo, agora() + 30).expect("totp segundo passo");

    let r_ver = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/dois-passos/verificar",
        &[origem()],
        Some(&json!({ "desafio_id": desafio_id, "codigo_totp": codigo }).to_string()),
    )
    .await;
    assert_eq!(
        r_ver.status,
        200,
        "dois-passos/verificar TOTP: {}",
        texto(&r_ver)
    );
    let cookie_ana = cookie_de(&r_ver);
    let hash_ana = resumo_do_cookie(&cookie_ana);

    // Confirma persistência direta em sessoes_web.
    let row: (Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT mfa_verificado_em, mfa_metodo FROM sessoes_web WHERE sessao_hash = ?1",
    )
    .bind(&hash_ana)
    .fetch_one(amb.nucleo.c3.pool_nucleo())
    .await
    .expect("ler sessoes_web");
    assert!(row.0.is_some(), "mfa_verificado_em deve estar preenchido");
    assert_eq!(row.1.as_deref(), Some("totp"));

    // Confirma exibição em GET /api/v1/config/conta/sessoes.
    let r_sess = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/sessoes",
        &[("cookie", cookie_ana.clone())],
        None,
    )
    .await;
    assert_eq!(r_sess.status, 200, "sessoes: {}", texto(&r_sess));
    let tem_totp = r_sess.json()["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["atual"] == json!(true) && s["mfa_metodo"] == json!("totp"));
    assert!(
        tem_totp,
        "GET /api/v1/config/conta/sessoes deve exibir mfa_metodo = totp: {}",
        texto(&r_sess)
    );

    // Confirma aceitação em POST /api/v1/aparelhos/parear.
    let r_parear_ana = pedir(
        amb.porta,
        "POST",
        "/api/v1/aparelhos/parear",
        &[("cookie", cookie_ana), origem(), acao()],
        Some(&json!({ "escopo_sugerido": "leitura" }).to_string()),
    )
    .await;
    assert_eq!(
        r_parear_ana.status,
        201,
        "parear com 2FA recente deve aceitar: {}",
        texto(&r_parear_ana)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f1_admin_sem_2fa_com_fatores_desligados_nao_fica_bloqueado() {
    let amb = subir_com(|c| {
        c.cadernos.c3_conta.dois_passos_habilitado = false;
        c.cadernos.c3_conta.webauthn = Default::default();
    })
    .await;

    let r_adm = entrar_pessoa(&amb, "adm", SENHA).await;
    assert_eq!(r_adm.status, 200, "entrar adm: {}", texto(&r_adm));
    let cookie_adm = cookie_de(&r_adm);

    let r_atual = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(r_atual.status, 200, "atual: {}", texto(&r_atual));
    assert_eq!(r_atual.json()["dois_fatores_pendente"], json!(false));

    let r_areas = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas",
        &[("cookie", cookie_adm)],
        None,
    )
    .await;
    assert_eq!(
        r_areas.status,
        200,
        "sem fator configurável no servidor, admin não deve ficar bloqueado: {}",
        texto(&r_areas)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f2_leitura_conta_e_passkeys_liberada_com_2fa_pendente() {
    let amb = subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await;

    let r_adm = entrar_pessoa(&amb, "adm", SENHA).await;
    assert_eq!(r_adm.status, 200, "entrar adm: {}", texto(&r_adm));
    let cookie_adm = cookie_de(&r_adm);

    let r_atual = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(r_atual.status, 200);
    assert_eq!(r_atual.json()["dois_fatores_pendente"], json!(true));

    let r_conta = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta",
        &[("cookie", cookie_adm.clone())],
        None,
    )
    .await;
    assert_eq!(
        r_conta.status,
        200,
        "GET /api/v1/config/conta deve liberar com 2FA pendente: {}",
        texto(&r_conta)
    );

    let r_passkeys = pedir(
        amb.porta,
        "GET",
        "/api/v1/config/conta/passkeys",
        &[("cookie", cookie_adm)],
        None,
    )
    .await;
    assert_eq!(
        r_passkeys.status,
        200,
        "GET /api/v1/config/conta/passkeys deve liberar com 2FA pendente: {}",
        texto(&r_passkeys)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m01_s2_orq_estado_bloqueia_com_2fa_pendente() {
    let amb = subir_com(|c| c.cadernos.c3_conta.dois_passos_habilitado = true).await;

    let r_adm = entrar_pessoa(&amb, "adm", SENHA).await;
    assert_eq!(r_adm.status, 200, "entrar adm: {}", texto(&r_adm));
    let cookie_adm = cookie_de(&r_adm);

    let r_orq = pedir(
        amb.porta,
        "GET",
        "/api/orq/estado",
        &[("cookie", cookie_adm)],
        None,
    )
    .await;
    assert_eq!(
        r_orq.status,
        403,
        "GET /api/orq/estado deve bloquear com 2FA pendente: {}",
        texto(&r_orq)
    );
    assert_eq!(r_orq.codigo(), "auth.dois_passos_obrigatorio");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m14_so_apps_bloqueado_em_pareamento_e_nos() {
    let amb = subir_com(|_| {}).await;

    let r_par = pedir(
        amb.porta,
        "POST",
        "/api/v1/nos/pareamento",
        &[bearer(TOK_SO_APPS), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(
        r_par.status,
        403,
        "POST /api/v1/nos/pareamento deve bloquear so_apps: {}",
        texto(&r_par)
    );
    assert_eq!(r_par.codigo(), "acesso.somente_apps");

    let r_lista_par = pedir(
        amb.porta,
        "GET",
        "/api/v1/nos/pareamentos",
        &[bearer(TOK_SO_APPS), origem()],
        None,
    )
    .await;
    assert_eq!(
        r_lista_par.status,
        403,
        "GET /api/v1/nos/pareamentos deve bloquear so_apps: {}",
        texto(&r_lista_par)
    );
    assert_eq!(r_lista_par.codigo(), "acesso.somente_apps");

    let r_nos = pedir(
        amb.porta,
        "GET",
        "/api/v1/nos",
        &[bearer(TOK_SO_APPS), origem()],
        None,
    )
    .await;
    assert_eq!(
        r_nos.status,
        403,
        "GET /api/v1/nos deve bloquear so_apps: {}",
        texto(&r_nos)
    );
    assert_eq!(r_nos.codigo(), "acesso.somente_apps");
}
