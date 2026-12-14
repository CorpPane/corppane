#![forbid(unsafe_code)]

//! M1-WIRE-1a: verificadores de produção da crate (`src/verificadores.rs`).
//!
//! - Prova de posse (fase 2): Ed25519 e P-256 (`r||s` e DER), recusando `s` alto, chave de outro
//!   aparelho, mensagem trocada e chave registrada malformada.
//! - DPoP: a `jwk` do cabeçalho tem de ser a chave registrada (`OKP`/`EC`), assinatura só em
//!   `r||s` (nunca DER no JWS) e conferida contra a chave registrada.
//! - Biometria do aparelho no Nível 3: assinatura de `montar_mensagem_nivel3_aparelho` presa ao
//!   `aparelho_id`, exige presença do usuário e recusa `passkey`/`totp`.
//! - Assinador do servidor: assinatura Ed25519 verificável com a chave pública anunciada e
//!   `chave_id` estável para a mesma semente.

use ed25519_dalek::{
    Signer as EdSigner, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use nucleo_clientes_nativos::nivel3::{FatorNivel3, ProvaFatorNivel3, VerificadorFatorNivel3};
use nucleo_clientes_nativos::pareamento::{AssinadorServidor, VerificadorProvaPosse};
use nucleo_clientes_nativos::sessao_e_dpop::VerificadorAssinaturaDpop;
use nucleo_clientes_nativos::verificadores::{
    AssinadorServidorEd25519, VerificadorBiometriaAparelho, VerificadorChavesAparelho,
    montar_mensagem_nivel3_aparelho,
};
use nucleo_clientes_nativos::{AlgoritmoChaveAparelho, b64url_codificar, b64url_decodificar};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use serde_json::json;

type Res = Result<(), Box<dyn std::error::Error>>;

/// Ordem `n` da curva P-256 (big-endian).
const ORDEM_P256: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// `n - s` em big-endian (vira a assinatura para a forma com `s` alto, igualmente válida em ECDSA).
fn negar_s(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut emprestimo = 0i16;
    for i in (0..32).rev() {
        let mut d = i16::from(ORDEM_P256[i]) - i16::from(s[i]) - emprestimo;
        if d < 0 {
            d += 256;
            emprestimo = 1;
        } else {
            emprestimo = 0;
        }
        out[i] = u8::try_from(d).unwrap_or_default();
    }
    out
}

fn chave_ed(semente: u8) -> (EdSigningKey, String) {
    let sk = EdSigningKey::from_bytes(&[semente; 32]);
    let pk = b64url_codificar(sk.verifying_key().as_bytes());
    (sk, pk)
}

fn chave_p256(
    semente: u8,
) -> Result<(P256SigningKey, String, String, String), Box<dyn std::error::Error>> {
    let sk = P256SigningKey::from_slice(&[semente; 32]).map_err(|e| e.to_string())?;
    let ponto = sk.verifying_key().to_encoded_point(false);
    let sec1 = b64url_codificar(ponto.as_bytes());
    let x = b64url_codificar(ponto.x().ok_or("sem x")?);
    let y = b64url_codificar(ponto.y().ok_or("sem y")?);
    Ok((sk, sec1, x, y))
}

#[test]
fn prova_de_posse_ed25519_e_p256() -> Res {
    let v = VerificadorChavesAparelho;
    let msg = b"pareamento-aparelho/reveal-posse/v1\0mensagem";

    // Ed25519: aceita a assinatura certa; recusa mensagem trocada, chave de outro aparelho e lixo.
    let (sk, pk) = chave_ed(0x11);
    let sig = sk.sign(msg).to_bytes();
    assert!(v.verificar_posse(AlgoritmoChaveAparelho::Ed25519, &pk, msg, &sig)?);
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::Ed25519, &pk, b"outra", &sig)?);
    let (_, pk_outro) = chave_ed(0x12);
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::Ed25519, &pk_outro, msg, &sig)?);
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::Ed25519, &pk, msg, &sig[..63])?);
    // Chave registrada malformada é erro de entrada (400 na fase 2), nunca `true`.
    assert!(
        v.verificar_posse(AlgoritmoChaveAparelho::Ed25519, "curta", msg, &sig)
            .is_err()
    );
    // Algoritmo trocado: a chave Ed25519 de 32 bytes não é SEC1 P-256.
    assert!(
        v.verificar_posse(AlgoritmoChaveAparelho::P256, &pk, msg, &sig)
            .is_err()
    );

    // P-256: `r||s` e DER valem na prova de posse; `s` alto é recusado.
    let (sk, sec1, _, _) = chave_p256(0x21)?;
    let sig: P256Signature = sk.sign(msg);
    let normalizada = sig.normalize_s().unwrap_or(sig);
    let bruta = normalizada.to_bytes();
    assert!(v.verificar_posse(AlgoritmoChaveAparelho::P256, &sec1, msg, &bruta)?);
    let der = normalizada.to_der();
    assert!(v.verificar_posse(AlgoritmoChaveAparelho::P256, &sec1, msg, der.as_bytes())?);
    let mut alta = bruta[..32].to_vec();
    alta.extend_from_slice(&negar_s(&bruta[32..]));
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::P256, &sec1, msg, &alta)?);
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::P256, &sec1, b"outra", &bruta)?);
    // SEC1 comprimido (33 bytes) também é chave registrada válida.
    let comprimida = b64url_codificar(sk.verifying_key().to_encoded_point(true).as_bytes());
    assert!(v.verificar_posse(AlgoritmoChaveAparelho::P256, &comprimida, msg, &bruta)?);
    Ok(())
}

#[test]
fn dpop_exige_jwk_igual_a_chave_registrada_e_assinatura_sem_der() -> Res {
    let v = VerificadorChavesAparelho;
    let entrada = b"cabecalho.carga";

    let (sk, pk) = chave_ed(0x31);
    let x = b64url_codificar(sk.verifying_key().as_bytes());
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": x});
    let sig = sk.sign(entrada).to_bytes();
    assert!(v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::Ed25519,
        &jwk,
        &pk,
        entrada,
        &sig
    )?);
    // `jwk` de outra chave, assinada por ela: recusa mesmo com assinatura coerente com a `jwk`.
    let (sk2, _) = chave_ed(0x32);
    let jwk2 = json!({"kty": "OKP", "crv": "Ed25519", "x": b64url_codificar(sk2.verifying_key().as_bytes())});
    let sig2 = sk2.sign(entrada).to_bytes();
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::Ed25519,
        &jwk2,
        &pk,
        entrada,
        &sig2
    )?);
    // `jwk` certa com assinatura de outra chave.
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::Ed25519,
        &jwk,
        &pk,
        entrada,
        &sig2
    )?);
    // `kty`/`crv` errados.
    let jwk_errada = json!({"kty": "EC", "crv": "Ed25519", "x": x});
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::Ed25519,
        &jwk_errada,
        &pk,
        entrada,
        &sig
    )?);
    // Chave registrada corrompida nunca autentica (sem erro que vire 400).
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::Ed25519,
        &jwk,
        "xx",
        entrada,
        &sig
    )?);

    let (sk, sec1, x, y) = chave_p256(0x41)?;
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
    let sig: P256Signature = sk.sign(entrada);
    let sig = sig.normalize_s().unwrap_or(sig);
    assert!(v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::P256,
        &jwk,
        &sec1,
        entrada,
        &sig.to_bytes()
    )?);
    // DER não vale no JWS.
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::P256,
        &jwk,
        &sec1,
        entrada,
        sig.to_der().as_bytes()
    )?);
    // `y` trocado.
    let (_, _, _, y_outro) = chave_p256(0x42)?;
    let jwk_y = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y_outro});
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::P256,
        &jwk_y,
        &sec1,
        entrada,
        &sig.to_bytes()
    )?);
    // `jwk` que não é objeto.
    assert!(!v.verificar_dpop_assinatura(
        AlgoritmoChaveAparelho::P256,
        &json!("x"),
        &sec1,
        entrada,
        &sig.to_bytes()
    )?);
    Ok(())
}

#[test]
fn biometria_do_aparelho_presa_ao_aparelho_e_ao_hash_da_acao() -> Res {
    let (sk, pk) = chave_ed(0x51);
    let v = VerificadorBiometriaAparelho::novo(
        "ap_admin_0123456789",
        AlgoritmoChaveAparelho::Ed25519,
        pk,
    );
    let hash = "a".repeat(64);
    let msg = montar_mensagem_nivel3_aparelho("desafio-1", &hash);
    let prova = |credencial: &str, sig: Vec<u8>, uv: bool| ProvaFatorNivel3 {
        credencial_id: credencial.to_owned(),
        assinatura_ou_codigo: sig,
        verificacao_usuario_presente: uv,
    };
    let sig = sk.sign(&msg).to_bytes().to_vec();
    let ok = prova("ap_admin_0123456789", sig.clone(), true);
    assert!(v.verificar_fator(
        "p",
        "desafio-1",
        &hash,
        FatorNivel3::BiometriaAparelho,
        &ok,
        0
    )?);
    // Outro desafio ou outro hash de ação.
    assert!(!v.verificar_fator(
        "p",
        "desafio-2",
        &hash,
        FatorNivel3::BiometriaAparelho,
        &ok,
        0
    )?);
    assert!(!v.verificar_fator(
        "p",
        "desafio-1",
        &"b".repeat(64),
        FatorNivel3::BiometriaAparelho,
        &ok,
        0
    )?);
    // Sem presença do usuário, credencial de outro aparelho ou fator diferente.
    let sem_uv = prova("ap_admin_0123456789", sig.clone(), false);
    assert!(!v.verificar_fator(
        "p",
        "desafio-1",
        &hash,
        FatorNivel3::BiometriaAparelho,
        &sem_uv,
        0
    )?);
    let outro = prova("ap_outro_0123456789", sig.clone(), true);
    assert!(!v.verificar_fator(
        "p",
        "desafio-1",
        &hash,
        FatorNivel3::BiometriaAparelho,
        &outro,
        0
    )?);
    assert!(!v.verificar_fator("p", "desafio-1", &hash, FatorNivel3::Totp, &ok, 0)?);
    assert!(!v.verificar_fator("p", "desafio-1", &hash, FatorNivel3::Passkey, &ok, 0)?);
    // A mensagem tem separação de domínio e comprimentos (não é só a concatenação).
    assert_ne!(
        montar_mensagem_nivel3_aparelho("ab", "c"),
        montar_mensagem_nivel3_aparelho("a", "bc")
    );
    Ok(())
}

#[test]
fn assinador_do_servidor_ed25519() -> Res {
    let a = AssinadorServidorEd25519::da_semente([0x61; 32]);
    let b = AssinadorServidorEd25519::da_semente([0x61; 32]);
    let c = AssinadorServidorEd25519::da_semente([0x62; 32]);
    assert_eq!(a.chave_id(), b.chave_id());
    assert_ne!(a.chave_id(), c.chave_id());
    assert_eq!(a.chave_id().len(), 16);
    let publica = b64url_decodificar(a.chave_publica_b64url()).ok_or("pub")?;
    let publica: [u8; 32] = publica.as_slice().try_into()?;
    let vk = EdVerifyingKey::from_bytes(&publica)?;
    let msg = b"pareamento-aparelho/commit-servidor/v1\0x";
    let sig = a.assinar_compromisso(msg)?;
    let sig: [u8; 64] = sig.as_slice().try_into()?;
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))?;
    // O `Debug` não vaza a chave privada.
    let dbg = format!("{a:?}");
    assert!(dbg.contains("chave_id"));
    assert!(!dbg.contains("chave:"));
    Ok(())
}

/// R5-1: vetor comum com as cascas (`mobile/android/app/src/test/.../Nivel3ContratoTest.kt`
/// e `mobile/ios/App/Tests/OrquestradorMobileBridgeTests/Nivel3ContratoTests.swift`). O
/// `portal-testes/nivel3-contrato.test.mjs` confere que os três trazem os mesmos valores; quem mudar
/// `montar_mensagem_nivel3_aparelho` tem de mudar as duas cascas junto.
#[test]
fn r5_1_vetor_comum_mensagem_nivel3_aparelho() -> Res {
    let desafio = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let hash = "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f";
    let msg = montar_mensagem_nivel3_aparelho(desafio, hash);
    assert_eq!(msg.len(), 133);
    assert_eq!(
        nucleo_clientes_nativos::calcular_sha256_hex(&msg),
        "216bff42560251a6bc4e3ba3536c997428cea54f36dfab798f6c3527ccc7cbbd"
    );
    Ok(())
}

/// R1-2: vetor de `s` alto comum com as cascas (`AssinaturaP256Test.kt` e
/// `Nivel3ContratoTests.swift`, que normalizam para `s` baixo). O verificador do servidor recusa a
/// forma alta e aceita a baixa da mesma assinatura, sobre a mensagem do vetor do Nível 3.
#[test]
fn r1_2_s_alto_recusado_s_baixo_aceito() -> Res {
    fn hex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0))
            .collect()
    }
    let chave =
        "BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk";
    let alto = hex(
        "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58acba07e916ec03eadba29e7c70adb2bef57d95448ecb1c0ce23c726397ba36dd57",
    );
    let baixo = hex(
        "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58ac45f816e813fc15255d61838f524d410a3f51b61edbfb91a2b747672b422c47fa",
    );
    let msg = montar_mensagem_nivel3_aparelho(
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f",
    );
    let v = VerificadorChavesAparelho;
    assert!(!v.verificar_posse(AlgoritmoChaveAparelho::P256, chave, &msg, &alto)?);
    assert!(v.verificar_posse(AlgoritmoChaveAparelho::P256, chave, &msg, &baixo)?);
    Ok(())
}
