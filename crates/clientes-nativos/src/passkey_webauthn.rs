//! Cerimônias WebAuthn Passkey W3C Level 2/3 com `userVerification: "required"` (`CM-10.4`, `CM-27`).
//!
//! Implementação 100% em crates de licença permissiva (`Apache-2.0`/`MIT`/`ISC`/`BSD` — sem
//! `MPL-2.0` ou `openssl-sys`), cobrindo integralmente o contrato de segurança do Nível 3 e do
//! pareamento de aparelhos `admin`:
//! - Registro e autenticação WebAuthn exigindo estritamente **`UP = 1` (0x01) e `UV = 1` (0x04)**
//!   no `authenticatorData`; qualquer resposta com `uv = false` é rejeitada com
//!   `403 passkey_uv_obrigatorio`.
//! - Verificação criptográfica real sobre `authenticatorData || SHA-256(clientDataJSON)` para
//!   chaves COSE **ES256 (`-7`, P-256 ASN.1 DER)**, **EdDSA (`-8`, Ed25519)** e **RS256 (`-257`,
//!   RSA-PKCS1-SHA256)** decodificadas de CBOR (`ciborium`).
//! - Conferência estrita de `clientDataJSON` (`type`, `challenge` em tempo constante, `origin`
//!   contra allowlist, `crossOrigin != true`), `rpIdHash == SHA-256(rp_id)` e detecção de clone
//!   por `signCount` monotônico.
//! - Estado transitório da cerimônia (`estado_webauthn_enc`) cifrado com [`Cofre`] no formato
//!   `v2:...` amarrado por AAD/HKDF ao escopo `("webauthn", pessoa)` (compatível com a constraint
//!   `estado_webauthn_enc LIKE 'v2:%'` da migração `049`).
//! - Adaptador [`VerificadorPasskeyNivel3`] implementando [`VerificadorFatorNivel3`] para consumo
//!   direto por [`crate::nivel3::confirmar_desafio_nivel3`] e [`crate::pareamento::confirmar_pareamento`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use nucleo_fundacao::{Cofre, EscopoCofre};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::nivel3::{
    FatorNivel3, ProvaFatorNivel3, ResultadoVerificacaoFator, VerificadorFatorNivel3,
};
use super::{
    ErroClienteNativo, anexar_campo_canonico, calcular_sha256_hex, codificar_b64url,
    decodificar_b64url, igual_tempo_constante_str, iniciar_tx_imediata, tem_controle_c0_c1,
};

/// TTL máximo permitido para uma cerimônia WebAuthn (`300 s`, padrão `120 s` alinhado ao Nível 3).
pub const WEBAUTHN_TTL_MAX_S: i64 = 300;
pub const WEBAUTHN_TTL_PADRAO_S: i64 = 120;

/// Flags W3C WebAuthn §6.1 no byte 32 do `authenticatorData`.
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_AT: u8 = 0x40;

/// Algoritmos COSE aceitos (IANA COSE Algorithms).
pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_RS256: i64 = -257;

/// Configuração do Relying Party WebAuthn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigWebAuthn {
    pub rp_id: String,
    pub rp_name: String,
    pub origens_permitidas: Vec<String>,
    pub ttl_cerimonia_s: i64,
}

impl ConfigWebAuthn {
    pub fn validar(&self) -> Result<(), ErroClienteNativo> {
        let rp = self.rp_id.trim();
        if rp.is_empty()
            || rp.len() > 253
            || rp.contains("://")
            || rp.contains('/')
            || tem_controle_c0_c1(rp)
        {
            return Err(ErroClienteNativo::entrada_invalida(
                "webauthn_rp_invalido",
                "rp_id WebAuthn inválido",
            ));
        }
        if self.rp_name.trim().is_empty()
            || self.rp_name.len() > 120
            || tem_controle_c0_c1(&self.rp_name)
        {
            return Err(ErroClienteNativo::entrada_invalida(
                "webauthn_rp_name_invalido",
                "rp_name WebAuthn inválido",
            ));
        }
        if self.origens_permitidas.is_empty() {
            return Err(ErroClienteNativo::entrada_invalida(
                "webauthn_origens_vazias",
                "ao menos uma origem permitida WebAuthn é obrigatória",
            ));
        }
        for origem in &self.origens_permitidas {
            let o = origem.trim();
            if o.is_empty()
                || !(o.starts_with("https://")
                    || o.starts_with("http://localhost")
                    || o.starts_with("http://127.0.0.1")
                    || o.starts_with("android:apk-key-hash:"))
                || tem_controle_c0_c1(o)
            {
                return Err(ErroClienteNativo::entrada_invalida(
                    "webauthn_origem_invalida",
                    format!("origem WebAuthn não permitida: '{o}'"),
                ));
            }
        }
        Ok(())
    }

    fn ttl_efetivo_s(&self) -> i64 {
        if self.ttl_cerimonia_s <= 0 {
            WEBAUTHN_TTL_PADRAO_S
        } else {
            self.ttl_cerimonia_s.min(WEBAUTHN_TTL_MAX_S)
        }
    }

    fn rp_id_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.rp_id.trim().as_bytes());
        h.finalize().into()
    }
}

/// Chave pública COSE decodificada e validada de uma Passkey registrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "snake_case")]
pub enum ChavePublicaPasskey {
    /// ECDSA P-256 SHA-256 (`COSE alg = -7`), ponto SEC1 não-comprimido de 65 bytes (`0x04 || x || y`).
    Es256 { ponto_sec1_b64url: String },
    /// Ed25519 (`COSE alg = -8`), 32 bytes.
    EdDsa { chave_pub_b64url: String },
    /// RSASSA-PKCS1-v1_5 SHA-256 (`COSE alg = -257`), módulo `n` e expoente `e` big-endian.
    Rs256 { n_b64url: String, e_b64url: String },
}

impl ChavePublicaPasskey {
    pub fn verificar_assinatura(
        &self,
        mensagem: &[u8],
        assinatura: &[u8],
    ) -> Result<(), ErroClienteNativo> {
        match self {
            Self::Es256 { ponto_sec1_b64url } => {
                let sec1 = decodificar_b64url(ponto_sec1_b64url)?;
                let vk = P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
                    ErroClienteNativo::entrada_invalida(
                        "passkey_chave_invalida",
                        "chave pública ES256 armazenada inválida",
                    )
                })?;
                let sig = P256Signature::from_der(assinatura).map_err(|_| {
                    ErroClienteNativo::nao_autenticado(
                        "passkey_assinatura_invalida",
                        "assinatura ES256 WebAuthn não é ASN.1 DER válido",
                    )
                })?;
                vk.verify(mensagem, &sig).map_err(|_| {
                    ErroClienteNativo::nao_autenticado(
                        "passkey_assinatura_invalida",
                        "assinatura ES256 WebAuthn inválida",
                    )
                })
            }
            Self::EdDsa { chave_pub_b64url } => {
                let raw = decodificar_b64url(chave_pub_b64url)?;
                let arr: [u8; 32] = raw.try_into().map_err(|_| {
                    ErroClienteNativo::entrada_invalida(
                        "passkey_chave_invalida",
                        "chave pública Ed25519 armazenada inválida",
                    )
                })?;
                let vk = EdVerifyingKey::from_bytes(&arr).map_err(|_| {
                    ErroClienteNativo::entrada_invalida(
                        "passkey_chave_invalida",
                        "ponto Ed25519 armazenado inválido",
                    )
                })?;
                let sig_arr: [u8; 64] = assinatura.try_into().map_err(|_| {
                    ErroClienteNativo::nao_autenticado(
                        "passkey_assinatura_invalida",
                        "assinatura Ed25519 deve ter 64 bytes",
                    )
                })?;
                let sig = EdSignature::from_bytes(&sig_arr);
                vk.verify_strict(mensagem, &sig).map_err(|_| {
                    ErroClienteNativo::nao_autenticado(
                        "passkey_assinatura_invalida",
                        "assinatura Ed25519 WebAuthn inválida",
                    )
                })
            }
            Self::Rs256 { n_b64url, e_b64url } => {
                let n = decodificar_b64url(n_b64url)?;
                let e = decodificar_b64url(e_b64url)?;
                let comps = RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                };
                comps
                    .verify(&RSA_PKCS1_2048_8192_SHA256, mensagem, assinatura)
                    .map_err(|_| {
                        ErroClienteNativo::nao_autenticado(
                            "passkey_assinatura_invalida",
                            "assinatura RS256 WebAuthn inválida",
                        )
                    })
            }
        }
    }
}

/// Passkey persistida para uma pessoa após conclusão do registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PasskeyRegistrada {
    pub pessoa: String,
    pub credencial_id_b64url: String,
    pub chave_publica: ChavePublicaPasskey,
    pub aaguid_hex: String,
    pub sign_count: u32,
    pub criada_em: i64,
}

/// Opções públicas de criação (`PublicKeyCredentialCreationOptions`) com `userVerification: "required"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpcoesRegistroPasskey {
    pub challenge: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub user_verification: String,
    pub resident_key: String,
    pub pub_key_cred_params: Vec<i64>,
    pub exclude_credential_ids: Vec<String>,
    pub timeout_ms: u64,
}

/// Opções públicas de autenticação (`PublicKeyCredentialRequestOptions`) com `userVerification: "required"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpcoesAutenticacaoPasskey {
    pub challenge: String,
    pub rp_id: String,
    pub user_verification: String,
    pub allow_credential_ids: Vec<String>,
    pub timeout_ms: u64,
}

/// Resposta de registro enviada pelo cliente (`AuthenticatorAttestationResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaRegistroPasskey {
    pub credential_id_b64url: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
}

/// Resposta de autenticação enviada pelo cliente (`AuthenticatorAssertionResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaAutenticacaoPasskey {
    pub credential_id_b64url: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
}

/// Vínculo opcional de uma autenticação Passkey a um desafio Nível 3 específico (`CM-27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VinculoNivel3Passkey {
    pub desafio_id: String,
    pub acao_hash_sha256: String,
}

/// Resultado verificado de autenticação Passkey (traz o novo `sign_count` para persistência).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoAutenticacaoPasskey {
    pub pessoa: String,
    pub credencial_id_b64url: String,
    pub novo_sign_count: u32,
    pub uv_verificado: bool,
    pub vinculo_nivel3: Option<VinculoNivel3Passkey>,
}

/// Envelope serializado dentro de [`ProvaFatorNivel3::assinatura_ou_codigo`] quando o fator é `Passkey`.
/// Não carrega relógio do cliente: a expiração da cerimônia usa exclusivamente `agora_s` do servidor (Achado C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProvaPasskeyNivel3Envelope {
    pub estado_webauthn_enc: String,
    pub resposta: RespostaAutenticacaoPasskey,
}

/// Controle em memória de uso único de challenges WebAuthn (anti-replay mesmo com `signCount = 0`).
#[derive(Debug, Default)]
pub struct RegistroChallengesWebAuthn {
    usados: RwLock<BTreeMap<String, i64>>,
}

impl RegistroChallengesWebAuthn {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Consome atomicamente um challenge WebAuthn. Devolve `409 webauthn_challenge_ja_usado` em replay.
    pub fn consumir_unico(
        &self,
        pessoa: &str,
        tipo: &str,
        challenge_b64url: &str,
        agora_s: i64,
        expira_em: i64,
    ) -> Result<(), ErroClienteNativo> {
        let hash = calcular_hash_challenge_webauthn(pessoa, tipo, challenge_b64url);
        let mut guarda = self.usados.write().map_err(|_| {
            ErroClienteNativo::erro_interno(
                "webauthn_lock",
                "trava de registro de challenges WebAuthn corrompida",
            )
        })?;
        guarda.retain(|_, exp| *exp >= agora_s);
        if guarda.contains_key(&hash) {
            return Err(ErroClienteNativo::conflito(
                "webauthn_challenge_ja_usado",
                "challenge WebAuthn já foi consumido (replay bloqueado)",
            ));
        }
        guarda.insert(hash, expira_em.max(agora_s));
        Ok(())
    }
}

fn calcular_hash_challenge_webauthn(pessoa: &str, tipo: &str, challenge_b64url: &str) -> String {
    let mut buf = Vec::with_capacity(64 + pessoa.len() + tipo.len() + challenge_b64url.len());
    buf.extend_from_slice(b"webauthn/challenge-uso-unico/v1\0");
    anexar_campo_canonico(&mut buf, pessoa.trim().as_bytes());
    anexar_campo_canonico(&mut buf, tipo.as_bytes());
    anexar_campo_canonico(&mut buf, challenge_b64url.as_bytes());
    calcular_sha256_hex(&buf)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct EstadoCerimoniaInterno {
    tipo: String,
    pessoa: String,
    rp_id: String,
    challenge_b64url: String,
    credenciais_permitidas: Vec<String>,
    vinculo_nivel3: Option<VinculoNivel3Passkey>,
    criado_em: i64,
    expira_em: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientDataJson {
    #[serde(rename = "type")]
    tipo: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
}

fn escopo_webauthn(pessoa: &str) -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "webauthn".to_owned(),
        id: pessoa.to_owned(),
    }
}

fn gerar_challenge_webauthn_b64url(
    vinculo_nivel3: Option<&VinculoNivel3Passkey>,
) -> Result<String, ErroClienteNativo> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| {
        ErroClienteNativo::erro_interno(
            "webauthn_csprng",
            format!("falha CSPRNG ao gerar challenge WebAuthn: {e}"),
        )
    })?;
    if let Some(v) = vinculo_nivel3 {
        // Vincula o challenge aleatório de 256 bits ao desafio_id + acao_hash_sha256 do Nível 3.
        let mut buf = Vec::with_capacity(96 + v.desafio_id.len() + v.acao_hash_sha256.len());
        buf.extend_from_slice(b"webauthn/nivel3/v1\0");
        anexar_campo_canonico(&mut buf, &nonce);
        anexar_campo_canonico(&mut buf, v.desafio_id.as_bytes());
        anexar_campo_canonico(&mut buf, v.acao_hash_sha256.as_bytes());
        let mut h = Sha256::new();
        h.update(&buf);
        let digest: [u8; 32] = h.finalize().into();
        return Ok(codificar_b64url(&digest));
    }
    Ok(codificar_b64url(&nonce))
}

/// Inicia uma cerimônia de registro de Passkey (`userVerification: "required"`), retornando as
/// opções públicas e o `estado_webauthn_enc` cifrado no formato `v2:...` via [`Cofre`].
#[allow(clippy::too_many_arguments)]
pub fn iniciar_registro_passkey(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    user_display_name: &str,
    credenciais_existentes: &[String],
    agora_s: i64,
) -> Result<(OpcoesRegistroPasskey, String), ErroClienteNativo> {
    config.validar()?;
    let pessoa_limpa = pessoa.trim();
    if pessoa_limpa.is_empty() || tem_controle_c0_c1(pessoa_limpa) {
        return Err(ErroClienteNativo::entrada_invalida(
            "webauthn_pessoa_invalida",
            "pessoa inválida para registro WebAuthn",
        ));
    }

    let challenge = gerar_challenge_webauthn_b64url(None)?;
    let ttl_s = config.ttl_efetivo_s();
    let estado = EstadoCerimoniaInterno {
        tipo: "registro".to_owned(),
        pessoa: pessoa_limpa.to_owned(),
        rp_id: config.rp_id.trim().to_owned(),
        challenge_b64url: challenge.clone(),
        credenciais_permitidas: credenciais_existentes.to_vec(),
        vinculo_nivel3: None,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(ttl_s),
    };
    let estado_enc = cifrar_estado_webauthn(cofre, pessoa_limpa, &estado)?;

    let user_id_hash = Sha256::digest(format!("webauthn-user:{pessoa_limpa}").as_bytes());
    let opcoes = OpcoesRegistroPasskey {
        challenge,
        rp_id: config.rp_id.trim().to_owned(),
        rp_name: config.rp_name.trim().to_owned(),
        user_id: codificar_b64url(user_id_hash.as_slice()),
        user_name: pessoa_limpa.to_owned(),
        user_display_name: user_display_name.trim().to_owned(),
        user_verification: "required".to_owned(),
        resident_key: "required".to_owned(),
        pub_key_cred_params: vec![COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_RS256],
        exclude_credential_ids: credenciais_existentes.to_vec(),
        timeout_ms: u64::try_from(ttl_s).unwrap_or(120).saturating_mul(1_000),
    };
    Ok((opcoes, estado_enc))
}

/// Conclui o registro de Passkey verificando `estado_webauthn_enc` (`v2:...`), `clientDataJSON`,
/// `rpIdHash`, **`UP = 1 && UV = 1 && AT = 1`** e extraindo a chave pública COSE do `attestationObject`.
pub fn concluir_registro_passkey(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    estado_webauthn_enc: &str,
    resposta: &RespostaRegistroPasskey,
    agora_s: i64,
) -> Result<PasskeyRegistrada, ErroClienteNativo> {
    config.validar()?;
    let estado = decifrar_e_validar_estado(
        cofre,
        pessoa,
        estado_webauthn_enc,
        "registro",
        config.rp_id.trim(),
        agora_s,
    )?;

    let client_data_bytes = decodificar_b64url(&resposta.client_data_json_b64url)?;
    validar_client_data_json(
        &client_data_bytes,
        "webauthn.create",
        &estado.challenge_b64url,
        &config.origens_permitidas,
    )?;

    let attestation_bytes = decodificar_b64url(&resposta.attestation_object_b64url)?;
    let auth_data = extrair_auth_data_de_attestation_cbor(&attestation_bytes)?;
    let parsed = parsear_auth_data_com_atestado(&auth_data, &config.rp_id_hash())?;

    let cred_id_b64url = codificar_b64url(&parsed.credential_id);
    if !resposta.credential_id_b64url.is_empty()
        && !igual_tempo_constante_str(&resposta.credential_id_b64url, &cred_id_b64url)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_credential_id_divergente",
            "credential_id informado diverge do atestado no authenticatorData",
        ));
    }
    if estado
        .credenciais_permitidas
        .iter()
        .any(|c| igual_tempo_constante_str(c, &cred_id_b64url))
    {
        return Err(ErroClienteNativo::conflito(
            "passkey_ja_registrada",
            "esta Passkey já está registrada para a conta",
        ));
    }

    Ok(PasskeyRegistrada {
        pessoa: estado.pessoa,
        credencial_id_b64url: cred_id_b64url,
        chave_publica: parsed.chave_publica,
        aaguid_hex: parsed.aaguid_hex,
        sign_count: parsed.sign_count,
        criada_em: agora_s,
    })
}

/// Inicia uma cerimônia de autenticação Passkey (`userVerification: "required"`), com vínculo
/// opcional a um desafio Nível 3 (`desafio_id` + `acao_hash_sha256`).
pub fn iniciar_autenticacao_passkey(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    credenciais_permitidas: &[String],
    vinculo_nivel3: Option<VinculoNivel3Passkey>,
    agora_s: i64,
) -> Result<(OpcoesAutenticacaoPasskey, String), ErroClienteNativo> {
    config.validar()?;
    let pessoa_limpa = pessoa.trim();
    if pessoa_limpa.is_empty() || tem_controle_c0_c1(pessoa_limpa) {
        return Err(ErroClienteNativo::entrada_invalida(
            "webauthn_pessoa_invalida",
            "pessoa inválida para autenticação WebAuthn",
        ));
    }
    if credenciais_permitidas.is_empty() {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_ausente",
            "nenhuma Passkey registrada disponível para autenticação",
        ));
    }

    let challenge = gerar_challenge_webauthn_b64url(vinculo_nivel3.as_ref())?;
    let ttl_s = config.ttl_efetivo_s();
    let estado = EstadoCerimoniaInterno {
        tipo: "autenticacao".to_owned(),
        pessoa: pessoa_limpa.to_owned(),
        rp_id: config.rp_id.trim().to_owned(),
        challenge_b64url: challenge.clone(),
        credenciais_permitidas: credenciais_permitidas.to_vec(),
        vinculo_nivel3,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(ttl_s),
    };
    let estado_enc = cifrar_estado_webauthn(cofre, pessoa_limpa, &estado)?;

    let opcoes = OpcoesAutenticacaoPasskey {
        challenge,
        rp_id: config.rp_id.trim().to_owned(),
        user_verification: "required".to_owned(),
        allow_credential_ids: credenciais_permitidas.to_vec(),
        timeout_ms: u64::try_from(ttl_s).unwrap_or(120).saturating_mul(1_000),
    };
    Ok((opcoes, estado_enc))
}

#[derive(Debug)]
struct AutenticacaoValidadaInterna {
    resultado: ResultadoAutenticacaoPasskey,
    challenge_b64url: String,
    expira_em: i64,
}

#[allow(clippy::too_many_arguments)]
fn validar_autenticacao_passkey_nucleo(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    estado_webauthn_enc: &str,
    passkeys_registradas: &[PasskeyRegistrada],
    resposta: &RespostaAutenticacaoPasskey,
    vinculo_nivel3_esperado: Option<&VinculoNivel3Passkey>,
    agora_s: i64,
) -> Result<AutenticacaoValidadaInterna, ErroClienteNativo> {
    config.validar()?;
    let estado = decifrar_e_validar_estado(
        cofre,
        pessoa,
        estado_webauthn_enc,
        "autenticacao",
        config.rp_id.trim(),
        agora_s,
    )?;

    if let Some(esperado) = vinculo_nivel3_esperado {
        let Some(gravado) = &estado.vinculo_nivel3 else {
            return Err(ErroClienteNativo::proibido(
                "passkey_vinculo_nivel3_ausente",
                "cerimônia WebAuthn não está vinculada ao desafio Nível 3",
            ));
        };
        if !igual_tempo_constante_str(&gravado.desafio_id, &esperado.desafio_id)
            || !igual_tempo_constante_str(&gravado.acao_hash_sha256, &esperado.acao_hash_sha256)
        {
            return Err(ErroClienteNativo::proibido(
                "passkey_vinculo_nivel3_divergente",
                "cerimônia WebAuthn vinculada a outro desafio ou ação Nível 3",
            ));
        }
    }

    if !estado
        .credenciais_permitidas
        .iter()
        .any(|c| igual_tempo_constante_str(c, &resposta.credential_id_b64url))
    {
        return Err(ErroClienteNativo::proibido(
            "passkey_credencial_nao_permitida",
            "credential_id não faz parte da cerimônia WebAuthn iniciada",
        ));
    }

    let Some(passkey) = passkeys_registradas.iter().find(|p| {
        p.pessoa == estado.pessoa
            && igual_tempo_constante_str(&p.credencial_id_b64url, &resposta.credential_id_b64url)
    }) else {
        return Err(ErroClienteNativo::nao_encontrado(
            "passkey_nao_encontrada",
            "Passkey informada não está registrada para esta conta",
        ));
    };

    let client_data_bytes = decodificar_b64url(&resposta.client_data_json_b64url)?;
    validar_client_data_json(
        &client_data_bytes,
        "webauthn.get",
        &estado.challenge_b64url,
        &config.origens_permitidas,
    )?;

    let auth_data = decodificar_b64url(&resposta.authenticator_data_b64url)?;
    let (flags, sign_count) = validar_cabecalho_auth_data(&auth_data, &config.rp_id_hash())?;
    let uv_verificado = (flags & FLAG_UV) != 0;

    // Ordem obrigatória W3C WebAuthn §7.2 (Achado B2): verificar a assinatura criptográfica ANTES
    // de comparar `signCount`, impedindo forjar `passkey_clone_detectado` sem possuir a chave.
    let sig_bytes = decodificar_b64url(&resposta.signature_b64url)?;
    let client_data_hash = Sha256::digest(&client_data_bytes);
    let mut mensagem_assinada = Vec::with_capacity(auth_data.len() + 32);
    mensagem_assinada.extend_from_slice(&auth_data);
    mensagem_assinada.extend_from_slice(client_data_hash.as_slice());

    passkey
        .chave_publica
        .verificar_assinatura(&mensagem_assinada, &sig_bytes)?;

    // Anti-clone W3C §7.2 passo 21 (executado somente após assinatura válida):
    // se ambos ou o anterior forem > 0, o novo contador deve crescer estritamente.
    if (passkey.sign_count > 0 || sign_count > 0) && sign_count <= passkey.sign_count {
        return Err(ErroClienteNativo::proibido(
            "passkey_clone_detectado",
            "signCount da Passkey não avançou (possível clonagem de autenticador)",
        ));
    }

    Ok(AutenticacaoValidadaInterna {
        resultado: ResultadoAutenticacaoPasskey {
            pessoa: estado.pessoa,
            credencial_id_b64url: passkey.credencial_id_b64url.clone(),
            novo_sign_count: sign_count,
            uv_verificado,
            vinculo_nivel3: estado.vinculo_nivel3,
        },
        challenge_b64url: estado.challenge_b64url,
        expira_em: estado.expira_em,
    })
}

/// Conclui e verifica criptograficamente uma autenticação Passkey com consumo atômico de uso único
/// do challenge em [`RegistroChallengesWebAuthn`] (anti-replay mesmo com `signCount = 0`, Achado D):
/// - decifra `estado_webauthn_enc` (`v2:...`) no escopo `("webauthn", pessoa)` e checa TTL contra `agora_s` do servidor;
/// - verifica `clientDataJSON` (`webauthn.get`, `challenge` em tempo constante, `origin`, `crossOrigin != true`);
/// - verifica `authenticatorData` (`rpIdHash`, **`UP = 1` e `UV = 1`** — rejeita `uv=false` com `403`);
/// - verifica assinatura real (`ES256`/`EdDSA`/`RS256`) **antes** do anti-clone `signCount` (W3C §7.2);
/// - consome o challenge de forma única no [`RegistroChallengesWebAuthn`].
#[allow(clippy::too_many_arguments)]
pub fn concluir_autenticacao_passkey(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    registro_challenges: &RegistroChallengesWebAuthn,
    pessoa: &str,
    estado_webauthn_enc: &str,
    passkeys_registradas: &[PasskeyRegistrada],
    resposta: &RespostaAutenticacaoPasskey,
    vinculo_nivel3_esperado: Option<&VinculoNivel3Passkey>,
    agora_s: i64,
) -> Result<ResultadoAutenticacaoPasskey, ErroClienteNativo> {
    let validada = validar_autenticacao_passkey_sem_consumir(
        config,
        cofre,
        pessoa,
        estado_webauthn_enc,
        passkeys_registradas,
        resposta,
        vinculo_nivel3_esperado,
        agora_s,
    )?;
    consumir_autenticacao_passkey(registro_challenges, validada, agora_s)
}

/// Autenticação Passkey já verificada (estado, `clientDataJSON`, `authenticatorData` com `UP`/`UV`,
/// assinatura e anti-clone), com o challenge **ainda não consumido**. Só nasce de
/// [`validar_autenticacao_passkey_sem_consumir`] (campos privados: ninguém forja uma) e só vira
/// resultado em [`consumir_autenticacao_passkey`], que a consome (move).
#[derive(Debug)]
pub struct AutenticacaoPasskeyValidada(AutenticacaoValidadaInterna);

impl AutenticacaoPasskeyValidada {
    /// O que a verificação apurou (pessoa, credencial, novo `signCount`, `UV`, vínculo Nível 3).
    /// Nada disso vale como prova antes de [`consumir_autenticacao_passkey`] dar certo.
    pub fn resultado(&self) -> &ResultadoAutenticacaoPasskey {
        &self.0.resultado
    }

    /// Fim da cerimônia (relógio do servidor): consumir depois disso é recusado.
    pub fn expira_em(&self) -> i64 {
        self.0.expira_em
    }
}

/// Primeira metade de [`concluir_autenticacao_passkey`] (Z12a item 7): faz toda a verificação
/// criptográfica e de estado, **sem** consumir o challenge, para quem chama aplicar antes a
/// política dele (no `servico`, a do C3: tipo do desafio, conta, vínculo) e só então consumir com
/// [`consumir_autenticacao_passkey`]. Recusa aqui não queima o challenge. Não tem efeito colateral.
#[allow(clippy::too_many_arguments)]
pub fn validar_autenticacao_passkey_sem_consumir(
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    estado_webauthn_enc: &str,
    passkeys_registradas: &[PasskeyRegistrada],
    resposta: &RespostaAutenticacaoPasskey,
    vinculo_nivel3_esperado: Option<&VinculoNivel3Passkey>,
    agora_s: i64,
) -> Result<AutenticacaoPasskeyValidada, ErroClienteNativo> {
    validar_autenticacao_passkey_nucleo(
        config,
        cofre,
        pessoa,
        estado_webauthn_enc,
        passkeys_registradas,
        resposta,
        vinculo_nivel3_esperado,
        agora_s,
    )
    .map(AutenticacaoPasskeyValidada)
}

/// Segunda metade de [`concluir_autenticacao_passkey`] (Z12a item 7): consome o challenge de uma
/// autenticação já validada em [`RegistroChallengesWebAuthn`] (uso único em memória; replay →
/// `409 webauthn_challenge_ja_usado`) e devolve o resultado. Se a cerimônia venceu entre validar
/// e consumir (`agora_s > expira_em`), recusa com `webauthn_cerimonia_expirada` sem consumir.
pub fn consumir_autenticacao_passkey(
    registro_challenges: &RegistroChallengesWebAuthn,
    validada: AutenticacaoPasskeyValidada,
    agora_s: i64,
) -> Result<ResultadoAutenticacaoPasskey, ErroClienteNativo> {
    let interna = validada.0;
    if agora_s > interna.expira_em {
        return Err(ErroClienteNativo::expirado(
            "webauthn_cerimonia_expirada",
            "cerimônia WebAuthn expirada",
        ));
    }
    registro_challenges.consumir_unico(
        &interna.resultado.pessoa,
        "autenticacao",
        &interna.challenge_b64url,
        agora_s,
        interna.expira_em,
    )?;
    Ok(interna.resultado)
}

/// Conclui uma autenticação Passkey com consumo atômico durável do challenge em SQLite
/// (`webauthn_challenges_consumidos`, `BEGIN IMMEDIATE` + `ON CONFLICT DO NOTHING` + poda de expirados),
/// garantindo proteção anti-replay resistente a reinício mesmo para passkeys sincronizadas (`signCount = 0`).
#[allow(clippy::too_many_arguments)]
pub async fn concluir_autenticacao_passkey_atomica(
    pool_nucleo: &SqlitePool,
    config: &ConfigWebAuthn,
    cofre: &Cofre,
    pessoa: &str,
    estado_webauthn_enc: &str,
    passkeys_registradas: &[PasskeyRegistrada],
    resposta: &RespostaAutenticacaoPasskey,
    vinculo_nivel3_esperado: Option<&VinculoNivel3Passkey>,
    agora_s: i64,
) -> Result<ResultadoAutenticacaoPasskey, ErroClienteNativo> {
    let validada = validar_autenticacao_passkey_nucleo(
        config,
        cofre,
        pessoa,
        estado_webauthn_enc,
        passkeys_registradas,
        resposta,
        vinculo_nivel3_esperado,
        agora_s,
    )?;

    gravar_challenge_autenticacao_consumido(
        pool_nucleo,
        &validada.resultado.pessoa,
        &validada.challenge_b64url,
        validada.expira_em,
        agora_s,
    )
    .await?;
    Ok(validada.resultado)
}

/// Variante durável de [`consumir_autenticacao_passkey`] (`M1-WIRE-1b-a`), para a ordem Z13b
/// "validar → política/CAS de quem chama → consumir": consome a autenticação já validada primeiro
/// em `registro_memoria` (como [`consumir_autenticacao_passkey`]) e depois, de forma durável, em
/// `webauthn_challenges_consumidos` (tabela oficial desde a `057`; `BEGIN IMMEDIATE` +
/// `ON CONFLICT DO NOTHING` + poda de vencidos), então o replay segue barrado depois de um
/// reinício. Replay em qualquer das duas → `409 webauthn_challenge_ja_usado`; cerimônia vencida
/// entre validar e consumir → `410 webauthn_cerimonia_expirada` sem consumir nada.
///
/// Diferente de [`concluir_autenticacao_passkey_atomica`], que valida e consome de uma vez (antes
/// da política de quem chama).
pub async fn consumir_autenticacao_passkey_atomica(
    pool_nucleo: &SqlitePool,
    registro_memoria: &RegistroChallengesWebAuthn,
    validada: AutenticacaoPasskeyValidada,
    agora_s: i64,
) -> Result<ResultadoAutenticacaoPasskey, ErroClienteNativo> {
    let interna = validada.0;
    if agora_s > interna.expira_em {
        return Err(ErroClienteNativo::expirado(
            "webauthn_cerimonia_expirada",
            "cerimônia WebAuthn expirada",
        ));
    }
    registro_memoria.consumir_unico(
        &interna.resultado.pessoa,
        "autenticacao",
        &interna.challenge_b64url,
        agora_s,
        interna.expira_em,
    )?;
    gravar_challenge_autenticacao_consumido(
        pool_nucleo,
        &interna.resultado.pessoa,
        &interna.challenge_b64url,
        interna.expira_em,
        agora_s,
    )
    .await?;
    Ok(interna.resultado)
}

/// Grava o challenge de autenticação como consumido em `webauthn_challenges_consumidos` (uso
/// único durável). Já gravado → `409 webauthn_challenge_ja_usado`.
async fn gravar_challenge_autenticacao_consumido(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    challenge_b64url: &str,
    expira_em: i64,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let challenge_hash = calcular_hash_challenge_webauthn(pessoa, "autenticacao", challenge_b64url);
    let expira_efetivo = expira_em.max(agora_s);

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    sqlx::query("DELETE FROM webauthn_challenges_consumidos WHERE expira_em < ?")
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_webauthn_chal", e.to_string()))?;

    let ins = sqlx::query(
        "INSERT INTO webauthn_challenges_consumidos \
         (challenge_hash, pessoa, tipo, consumido_em, expira_em) \
         VALUES (?, ?, 'autenticacao', ?, ?) \
         ON CONFLICT(challenge_hash) DO NOTHING",
    )
    .bind(&challenge_hash)
    .bind(pessoa)
    .bind(agora_s)
    .bind(expira_efetivo)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_webauthn_chal", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    if ins.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "webauthn_challenge_ja_usado",
            "challenge WebAuthn já foi consumido (replay bloqueado)",
        ));
    }
    Ok(())
}

/// Adaptador real de WebAuthn Passkey que implementa [`VerificadorFatorNivel3`] para consumo direto
/// por [`crate::nivel3::confirmar_desafio_nivel3`] e [`crate::pareamento::confirmar_pareamento`].
///
/// Mantém registro em memória protegido por `RwLock` (pronto para ser alimentado da tabela de
/// passkeys do banco em `M1-WIRE`), atualizando o `sign_count` monotônico a cada verificação bem-sucedida
/// e aplicando consumo único de challenges contra replay.
pub struct VerificadorPasskeyNivel3 {
    config: ConfigWebAuthn,
    cofre: Arc<Cofre>,
    passkeys: RwLock<BTreeMap<String, Vec<PasskeyRegistrada>>>,
    challenges: RegistroChallengesWebAuthn,
}

impl fmt::Debug for VerificadorPasskeyNivel3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificadorPasskeyNivel3")
            .field("config", &self.config)
            .field("cofre", &self.cofre)
            .finish()
    }
}

impl VerificadorPasskeyNivel3 {
    pub fn novo(config: ConfigWebAuthn, cofre: Arc<Cofre>) -> Result<Self, ErroClienteNativo> {
        config.validar()?;
        if !cofre.pronto() {
            return Err(ErroClienteNativo::entrada_invalida(
                "webauthn_cofre_inativo",
                "Cofre v2 precisa estar pronto com chave mestra >= 32 caracteres",
            ));
        }
        Ok(Self {
            config,
            cofre,
            passkeys: RwLock::new(BTreeMap::new()),
            challenges: RegistroChallengesWebAuthn::novo(),
        })
    }

    pub fn registrar_passkey(&self, passkey: PasskeyRegistrada) -> Result<(), ErroClienteNativo> {
        let mut mapa = self.passkeys.write().map_err(|_| {
            ErroClienteNativo::erro_interno("webauthn_lock", "trava de passkeys corrompida")
        })?;
        let lista = mapa.entry(passkey.pessoa.clone()).or_default();
        if let Some(existente) = lista.iter_mut().find(|p| {
            igual_tempo_constante_str(&p.credencial_id_b64url, &passkey.credencial_id_b64url)
        }) {
            *existente = passkey;
        } else {
            lista.push(passkey);
        }
        Ok(())
    }

    pub fn sign_count_atual(&self, pessoa: &str, credencial_id: &str) -> Option<u32> {
        let mapa = self.passkeys.read().ok()?;
        mapa.get(pessoa)?
            .iter()
            .find(|p| igual_tempo_constante_str(&p.credencial_id_b64url, credencial_id))
            .map(|p| p.sign_count)
    }
}

impl VerificadorFatorNivel3 for VerificadorPasskeyNivel3 {
    fn verificar_fator(
        &self,
        pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        agora_s: i64,
    ) -> Result<bool, ErroClienteNativo> {
        Ok(matches!(
            self.verificar_fator_detalhado(
                pessoa,
                desafio_id,
                acao_hash_sha256,
                fator,
                prova,
                agora_s,
            )?,
            ResultadoVerificacaoFator::Valido
        ))
    }

    fn verificar_fator_detalhado(
        &self,
        pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        agora_s: i64,
    ) -> Result<ResultadoVerificacaoFator, ErroClienteNativo> {
        if fator != FatorNivel3::Passkey {
            return Ok(ResultadoVerificacaoFator::Rejeitado {
                motivo: "nivel3_fator_nao_suportado".to_owned(),
            });
        }

        let envelope: ProvaPasskeyNivel3Envelope =
            serde_json::from_slice(&prova.assinatura_ou_codigo).map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "passkey_prova_malformada",
                    "assinatura_ou_codigo deve conter JSON ProvaPasskeyNivel3Envelope válido",
                )
            })?;

        if !igual_tempo_constante_str(
            &prova.credencial_id,
            &envelope.resposta.credential_id_b64url,
        ) {
            return Ok(ResultadoVerificacaoFator::Rejeitado {
                motivo: "passkey_credencial_divergente".to_owned(),
            });
        }

        let lista_snapshot = {
            let mapa = self.passkeys.read().map_err(|_| {
                ErroClienteNativo::erro_interno("webauthn_lock", "trava de passkeys corrompida")
            })?;
            mapa.get(pessoa).cloned().unwrap_or_default()
        };

        let vinculo = VinculoNivel3Passkey {
            desafio_id: desafio_id.to_owned(),
            acao_hash_sha256: acao_hash_sha256.to_owned(),
        };

        // Achado B + C: usa exclusivamente `agora_s` do servidor e devolve Rejeitado(motivo) em
        // toda falha de prova (para que `nivel3.rs` conte tentativas, queime em 5 e grave trilha).
        let res = match concluir_autenticacao_passkey(
            &self.config,
            &self.cofre,
            &self.challenges,
            pessoa,
            &envelope.estado_webauthn_enc,
            &lista_snapshot,
            &envelope.resposta,
            Some(&vinculo),
            agora_s,
        ) {
            Ok(r) => r,
            Err(erro) if erro.status >= 500 => return Err(erro),
            Err(erro) => {
                return Ok(ResultadoVerificacaoFator::Rejeitado {
                    motivo: erro.codigo,
                });
            }
        };

        if !res.uv_verificado {
            return Ok(ResultadoVerificacaoFator::Rejeitado {
                motivo: "passkey_uv_obrigatorio".to_owned(),
            });
        }

        // Atualiza signCount monotônico após verificação bem-sucedida.
        let mut mapa = self.passkeys.write().map_err(|_| {
            ErroClienteNativo::erro_interno("webauthn_lock", "trava de passkeys corrompida")
        })?;
        if let Some(lista) = mapa.get_mut(pessoa)
            && let Some(pk) = lista.iter_mut().find(|p| {
                igual_tempo_constante_str(&p.credencial_id_b64url, &res.credencial_id_b64url)
            })
        {
            pk.sign_count = res.novo_sign_count;
        }

        Ok(ResultadoVerificacaoFator::Valido)
    }
}

fn cifrar_estado_webauthn(
    cofre: &Cofre,
    pessoa: &str,
    estado: &EstadoCerimoniaInterno,
) -> Result<String, ErroClienteNativo> {
    if !cofre.pronto() {
        return Err(ErroClienteNativo::erro_interno(
            "webauthn_cofre_inativo",
            "Cofre v2 inativo ao cifrar estado WebAuthn",
        ));
    }
    let json = serde_json::to_string(estado)
        .map_err(|e| ErroClienteNativo::erro_interno("webauthn_serializar", e.to_string()))?;
    let cifrado = cofre
        .cifrar_no_escopo(&escopo_webauthn(pessoa), &json)
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "webauthn_cifrar_estado",
                format!("falha ao cifrar estado WebAuthn no Cofre v2: {e}"),
            )
        })?;
    if !cifrado.starts_with("v2:") {
        return Err(ErroClienteNativo::erro_interno(
            "webauthn_cifrar_versao",
            "estado WebAuthn cifrado não iniciou com prefixo obrigatório v2:",
        ));
    }
    Ok(cifrado)
}

fn decifrar_e_validar_estado(
    cofre: &Cofre,
    pessoa: &str,
    estado_enc: &str,
    tipo_esperado: &str,
    rp_id_esperado: &str,
    agora_s: i64,
) -> Result<EstadoCerimoniaInterno, ErroClienteNativo> {
    if !estado_enc.starts_with("v2:") {
        return Err(ErroClienteNativo::entrada_invalida(
            "webauthn_estado_invalido",
            "estado_webauthn_enc deve estar cifrado no formato Cofre v2:",
        ));
    }
    let claro = cofre
        .abrir_no_escopo(&escopo_webauthn(pessoa), estado_enc)
        .ok_or_else(|| {
            ErroClienteNativo::nao_autenticado(
                "webauthn_estado_invalido",
                "falha ao decifrar estado_webauthn_enc no escopo da pessoa",
            )
        })?;
    let estado: EstadoCerimoniaInterno = serde_json::from_str(&claro).map_err(|_| {
        ErroClienteNativo::nao_autenticado(
            "webauthn_estado_corrompido",
            "JSON de estado WebAuthn inválido",
        )
    })?;
    if estado.tipo != tipo_esperado
        || estado.pessoa != pessoa.trim()
        || estado.rp_id != rp_id_esperado
    {
        return Err(ErroClienteNativo::proibido(
            "webauthn_estado_divergente",
            "estado WebAuthn pertence a outro tipo, pessoa ou RP",
        ));
    }
    if agora_s > estado.expira_em {
        return Err(ErroClienteNativo::expirado(
            "webauthn_cerimonia_expirada",
            "cerimônia WebAuthn expirada",
        ));
    }
    Ok(estado)
}

fn validar_client_data_json(
    client_data_bytes: &[u8],
    tipo_esperado: &str,
    challenge_esperado: &str,
    origens_permitidas: &[String],
) -> Result<(), ErroClienteNativo> {
    let cd: ClientDataJson = serde_json::from_slice(client_data_bytes).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "passkey_client_data_invalido",
            "clientDataJSON WebAuthn inválido",
        )
    })?;
    if cd.tipo != tipo_esperado {
        return Err(ErroClienteNativo::proibido(
            "passkey_tipo_invalido",
            format!("clientDataJSON.type esperado '{tipo_esperado}'"),
        ));
    }
    if !igual_tempo_constante_str(&cd.challenge, challenge_esperado) {
        return Err(ErroClienteNativo::proibido(
            "passkey_challenge_divergente",
            "challenge do clientDataJSON diverge da cerimônia ativa",
        ));
    }
    if cd.cross_origin == Some(true) {
        return Err(ErroClienteNativo::proibido(
            "passkey_cross_origin_proibido",
            "cerimônia WebAuthn crossOrigin não é permitida",
        ));
    }
    if !origens_permitidas
        .iter()
        .any(|o| o.trim() == cd.origin.as_str())
    {
        return Err(ErroClienteNativo::proibido(
            "passkey_origem_nao_permitida",
            "origin do clientDataJSON fora da lista permitida do RP",
        ));
    }
    Ok(())
}

fn validar_cabecalho_auth_data(
    auth_data: &[u8],
    rp_id_hash_esperado: &[u8; 32],
) -> Result<(u8, u32), ErroClienteNativo> {
    if auth_data.len() < 37 {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_auth_data_curto",
            "authenticatorData WebAuthn deve ter ao menos 37 bytes",
        ));
    }
    let mut diff = 0u8;
    for (a, b) in auth_data[0..32].iter().zip(rp_id_hash_esperado.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(ErroClienteNativo::proibido(
            "passkey_rp_id_divergente",
            "rpIdHash no authenticatorData diverge do rp_id configurado",
        ));
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(ErroClienteNativo::proibido(
            "passkey_up_obrigatorio",
            "flag UP (User Present) ausente no authenticatorData",
        ));
    }
    if (flags & FLAG_UV) == 0 {
        return Err(ErroClienteNativo::proibido(
            "passkey_uv_obrigatorio",
            "flag UV (User Verified) ausente no authenticatorData — userVerification=required",
        ));
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok((flags, sign_count))
}

struct DadosAtestadoParseados {
    aaguid_hex: String,
    credential_id: Vec<u8>,
    chave_publica: ChavePublicaPasskey,
    sign_count: u32,
}

fn extrair_auth_data_de_attestation_cbor(
    attestation_bytes: &[u8],
) -> Result<Vec<u8>, ErroClienteNativo> {
    let valor: CborValue = ciborium::de::from_reader(attestation_bytes).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "passkey_attestation_cbor_invalido",
            "attestationObject CBOR inválido",
        )
    })?;
    let CborValue::Map(entradas) = valor else {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_attestation_cbor_invalido",
            "attestationObject CBOR deve ser um mapa",
        ));
    };
    for (k, v) in entradas {
        if matches!(k, CborValue::Text(ref s) if s == "authData")
            && let CborValue::Bytes(bytes) = v
        {
            return Ok(bytes);
        }
    }
    Err(ErroClienteNativo::entrada_invalida(
        "passkey_auth_data_ausente",
        "campo authData ausente no attestationObject CBOR",
    ))
}

fn parsear_auth_data_com_atestado(
    auth_data: &[u8],
    rp_id_hash_esperado: &[u8; 32],
) -> Result<DadosAtestadoParseados, ErroClienteNativo> {
    let (flags, sign_count) = validar_cabecalho_auth_data(auth_data, rp_id_hash_esperado)?;
    if (flags & FLAG_AT) == 0 {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_at_ausente",
            "flag AT (Attested Credential Data) ausente no registro WebAuthn",
        ));
    }
    // 37 bytes cabeçalho + 16 bytes AAGUID + 2 bytes credIdLen = 55 bytes mínimos
    if auth_data.len() < 55 {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_at_truncado",
            "attestedCredentialData truncado no authenticatorData",
        ));
    }

    let aaguid = &auth_data[37..53];
    let aaguid_hex = super::codificar_hex(aaguid);
    let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_len == 0 || cred_len > 1023 || auth_data.len() < 55 + cred_len {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_cred_id_invalido",
            "comprimento de credentialId inválido no authenticatorData",
        ));
    }

    let credential_id = auth_data[55..55 + cred_len].to_vec();
    let cose_slice = &auth_data[55 + cred_len..];
    let chave_publica = decodificar_chave_cose_cbor(cose_slice)?;

    Ok(DadosAtestadoParseados {
        aaguid_hex,
        credential_id,
        chave_publica,
        sign_count,
    })
}

fn decodificar_chave_cose_cbor(
    cose_bytes: &[u8],
) -> Result<ChavePublicaPasskey, ErroClienteNativo> {
    let valor: CborValue = ciborium::de::from_reader(cose_bytes).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "passkey_cose_invalido",
            "chave pública COSE CBOR inválida",
        )
    })?;
    let CborValue::Map(entradas) = valor else {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_cose_invalido",
            "chave pública COSE deve ser um mapa CBOR",
        ));
    };

    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut param_m1_bytes: Option<Vec<u8>> = None;
    let mut param_m2_bytes: Option<Vec<u8>> = None;
    let mut param_m3_bytes: Option<Vec<u8>> = None;

    for (k, v) in entradas {
        let Some(chave_i64) = cbor_como_i64(&k) else {
            continue;
        };
        match chave_i64 {
            1 => kty = cbor_como_i64(&v),
            3 => alg = cbor_como_i64(&v),
            -1 => {
                if let Some(n) = cbor_como_i64(&v) {
                    crv = Some(n);
                } else if let CborValue::Bytes(b) = v {
                    param_m1_bytes = Some(b);
                }
            }
            -2 => {
                if let CborValue::Bytes(b) = v {
                    param_m2_bytes = Some(b);
                }
            }
            -3 => {
                if let CborValue::Bytes(b) = v {
                    param_m3_bytes = Some(b);
                }
            }
            _ => {}
        }
    }

    match (kty, alg) {
        // EC2 (2) + ES256 (-7) + P-256 (1)
        (Some(2), Some(COSE_ALG_ES256)) if crv == Some(1) => {
            let (Some(x), Some(y)) = (param_m2_bytes, param_m3_bytes) else {
                return Err(ErroClienteNativo::entrada_invalida(
                    "passkey_cose_es256_incompleto",
                    "coordenadas x/y ausentes na chave COSE ES256",
                ));
            };
            if x.len() != 32 || y.len() != 32 {
                return Err(ErroClienteNativo::entrada_invalida(
                    "passkey_cose_es256_invalido",
                    "coordenadas x/y da chave ES256 devem ter 32 bytes cada",
                ));
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let _ = P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "passkey_cose_es256_invalido",
                    "ponto P-256 inválido na chave COSE ES256",
                )
            })?;
            Ok(ChavePublicaPasskey::Es256 {
                ponto_sec1_b64url: codificar_b64url(&sec1),
            })
        }
        // OKP (1) + EdDSA (-8) + Ed25519 (6)
        (Some(1), Some(COSE_ALG_EDDSA)) if crv == Some(6) => {
            let Some(x) = param_m2_bytes else {
                return Err(ErroClienteNativo::entrada_invalida(
                    "passkey_cose_ed25519_incompleto",
                    "coordenada x ausente na chave COSE Ed25519",
                ));
            };
            let arr: [u8; 32] = x.clone().try_into().map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "passkey_cose_ed25519_invalido",
                    "chave COSE Ed25519 deve ter 32 bytes",
                )
            })?;
            let _ = EdVerifyingKey::from_bytes(&arr).map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "passkey_cose_ed25519_invalido",
                    "chave COSE Ed25519 não é ponto válido",
                )
            })?;
            Ok(ChavePublicaPasskey::EdDsa {
                chave_pub_b64url: codificar_b64url(&x),
            })
        }
        // RSA (3) + RS256 (-257)
        (Some(3), Some(COSE_ALG_RS256)) => {
            let (Some(n), Some(e)) = (param_m1_bytes, param_m2_bytes) else {
                return Err(ErroClienteNativo::entrada_invalida(
                    "passkey_cose_rs256_incompleto",
                    "parâmetros n/e ausentes na chave COSE RS256",
                ));
            };
            if n.len() < 256 || e.is_empty() {
                return Err(ErroClienteNativo::entrada_invalida(
                    "passkey_cose_rs256_invalido",
                    "chave RSA COSE deve ter módulo >= 2048 bits",
                ));
            }
            Ok(ChavePublicaPasskey::Rs256 {
                n_b64url: codificar_b64url(&n),
                e_b64url: codificar_b64url(&e),
            })
        }
        _ => Err(ErroClienteNativo::entrada_invalida(
            "passkey_algoritmo_nao_suportado",
            "algoritmo COSE da Passkey não suportado (aceitos: ES256, EdDSA, RS256)",
        )),
    }
}

fn cbor_como_i64(valor: &CborValue) -> Option<i64> {
    if let CborValue::Integer(int) = valor {
        i128::from(*int).try_into().ok()
    } else {
        None
    }
}

/// Helper canônico para codificar uma chave pública P-256 SEC1 (65 B) em COSE CBOR (`ES256`).
pub fn codificar_cose_es256_cbor(ponto_sec1_65: &[u8]) -> Result<Vec<u8>, ErroClienteNativo> {
    if ponto_sec1_65.len() != 65 || ponto_sec1_65[0] != 0x04 {
        return Err(ErroClienteNativo::entrada_invalida(
            "passkey_cose_es256_invalido",
            "ponto SEC1 P-256 deve ter 65 bytes não-comprimidos",
        ));
    }
    let mapa = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer(COSE_ALG_ES256.into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(1.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(ponto_sec1_65[1..33].to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(ponto_sec1_65[33..65].to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&mapa, &mut out)
        .map_err(|e| ErroClienteNativo::erro_interno("cbor_ser", e.to_string()))?;
    Ok(out)
}

/// Helper canônico para codificar uma chave pública Ed25519 (32 B) em COSE CBOR (`EdDSA`).
pub fn codificar_cose_ed25519_cbor(chave_pub_32: &[u8; 32]) -> Result<Vec<u8>, ErroClienteNativo> {
    let mapa = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer(COSE_ALG_EDDSA.into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(6.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(chave_pub_32.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&mapa, &mut out)
        .map_err(|e| ErroClienteNativo::erro_interno("cbor_ser", e.to_string()))?;
    Ok(out)
}

/// Helper canônico para empacotar `authData` em um `attestationObject` CBOR (`fmt: "none"`).
pub fn codificar_attestation_object_none_cbor(
    auth_data: &[u8],
) -> Result<Vec<u8>, ErroClienteNativo> {
    let mapa = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_owned()),
            CborValue::Text("none".to_owned()),
        ),
        (
            CborValue::Text("attStmt".to_owned()),
            CborValue::Map(vec![]),
        ),
        (
            CborValue::Text("authData".to_owned()),
            CborValue::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&mapa, &mut out)
        .map_err(|e| ErroClienteNativo::erro_interno("cbor_ser", e.to_string()))?;
    Ok(out)
}
