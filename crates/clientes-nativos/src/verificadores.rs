//! Verificadores e assinador de produção dos Clientes Nativos (`M1-WIRE-1a`, `CM-10`, `CM-11`).
//!
//! Até o `M1-WIRE` a crate só tinha os traços ([`AssinadorServidor`], [`VerificadorProvaPosse`],
//! [`VerificadorAssinaturaDpop`]) e os falsos HMAC dos testes. Aqui ficam as implementações reais:
//! - **Chave pública do aparelho** (`sessoes_dispositivo.chave_publica`, Base64URL sem padding):
//!   `ed25519` = os 32 bytes crus; `p256` = SEC1 (65 bytes não comprimido ou 33 comprimido).
//! - **Prova de posse (fase 2 do pareamento):** `ed25519` = assinatura de 64 bytes; `p256` = ECDSA
//!   P-256/SHA-256 em `r||s` (64 bytes, como o JWS) ou DER.
//! - **DPoP (RFC 9449):** a `jwk` do cabeçalho precisa ser **a mesma chave** registrada no
//!   pareamento (`OKP`/`Ed25519` com `x`; `EC`/`P-256` com `x` e `y`), e a assinatura JWS
//!   (`EdDSA` 64 bytes; `ES256` `r||s` 64 bytes, nunca DER) é conferida contra a chave registrada,
//!   nunca contra a `jwk` enviada.
//! - **Assinador do servidor (fase 1):** Ed25519 com semente de 32 bytes derivada fora daqui (o
//!   `servico` deriva de um segredo `0600` da pasta de dados); `chave_id` = 16 hex do SHA-256 da
//!   chave pública.
//! - **Biometria do aparelho no Nível 3 (`CM-27`):** o aparelho `admin` assina, com a mesma chave
//!   do pareamento, a mensagem canônica [`montar_mensagem_nivel3_aparelho`] (`desafio_id` +
//!   `acao_hash_sha256`) depois do desbloqueio biométrico/Windows Hello; o servidor confere contra
//!   a chave registrada de `aparelho_confirmador_id`, nunca contra chave enviada no pedido.
//!   [`carregar_confirmador_aparelho`] (`M1-WIRE-1b-a`) lê essa chave só de aparelho pareado, não
//!   revogado, da mesma pessoa, com as épocas em dia e conta ativa: é o que o método `aparelho` do
//!   `/confirmar` do C3 usa antes de conferir a assinatura.

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey, VerifyingKey as EdVerifyingKey,
};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use zeroize::Zeroize;

use super::nivel3::{FatorNivel3, ProvaFatorNivel3, VerificadorFatorNivel3};
use super::pareamento::{AssinadorServidor, VerificadorProvaPosse};
use super::sessao_e_dpop::VerificadorAssinaturaDpop;
use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, anexar_campo_canonico,
    b64url_codificar, b64url_decodificar, calcular_sha256_hex, igual_tempo_constante,
    igual_tempo_constante_str, tem_controle_c0_c1,
};
use sqlx::{Row, SqlitePool};

/// Chave pública do aparelho já decodificada e validada como ponto da curva.
enum ChaveAparelho {
    Ed25519(EdVerifyingKey),
    P256(Box<P256VerifyingKey>),
}

fn chave_invalida(m: &str) -> ErroClienteNativo {
    ErroClienteNativo::entrada_invalida("chave_publica_invalida", m)
}

/// Decodifica a chave pública registrada (`Base64URL` sem padding) para o algoritmo do aparelho.
fn decodificar_chave_registrada(
    algoritmo: AlgoritmoChaveAparelho,
    chave_b64url: &str,
) -> Result<ChaveAparelho, ErroClienteNativo> {
    let bytes = b64url_decodificar(chave_b64url.trim())
        .ok_or_else(|| chave_invalida("chave pública do aparelho não é Base64URL válido"))?;
    match algoritmo {
        AlgoritmoChaveAparelho::Ed25519 => {
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| chave_invalida("chave Ed25519 deve ter 32 bytes"))?;
            let vk = EdVerifyingKey::from_bytes(&arr)
                .map_err(|_| chave_invalida("chave Ed25519 não é ponto válido"))?;
            Ok(ChaveAparelho::Ed25519(vk))
        }
        AlgoritmoChaveAparelho::P256 => {
            if bytes.len() != 65 && bytes.len() != 33 {
                return Err(chave_invalida(
                    "chave P-256 deve estar em SEC1 (65 ou 33 bytes)",
                ));
            }
            let vk = P256VerifyingKey::from_sec1_bytes(&bytes)
                .map_err(|_| chave_invalida("chave P-256 não é ponto válido"))?;
            Ok(ChaveAparelho::P256(Box::new(vk)))
        }
    }
}

/// Bytes SEC1 não comprimidos (`0x04 || x || y`) de uma chave P-256.
fn sec1_nao_comprimido(vk: &P256VerifyingKey) -> Vec<u8> {
    vk.to_encoded_point(false).as_bytes().to_vec()
}

/// Confere se a `jwk` pública do cabeçalho DPoP é exatamente a chave registrada do aparelho.
fn jwk_igual_a_registrada(
    jwk: &serde_json::Value,
    chave: &ChaveAparelho,
) -> Result<bool, ErroClienteNativo> {
    let Some(obj) = jwk.as_object() else {
        return Ok(false);
    };
    let texto = |campo: &str| obj.get(campo).and_then(serde_json::Value::as_str);
    match chave {
        ChaveAparelho::Ed25519(vk) => {
            if texto("kty") != Some("OKP") || texto("crv") != Some("Ed25519") {
                return Ok(false);
            }
            let Some(x) = texto("x").and_then(b64url_decodificar) else {
                return Ok(false);
            };
            Ok(igual_tempo_constante(&x, vk.as_bytes()))
        }
        ChaveAparelho::P256(vk) => {
            if texto("kty") != Some("EC") || texto("crv") != Some("P-256") {
                return Ok(false);
            }
            let (Some(x), Some(y)) = (
                texto("x").and_then(b64url_decodificar),
                texto("y").and_then(b64url_decodificar),
            ) else {
                return Ok(false);
            };
            if x.len() != 32 || y.len() != 32 {
                return Ok(false);
            }
            let mut enviado = Vec::with_capacity(65);
            enviado.push(0x04);
            enviado.extend_from_slice(&x);
            enviado.extend_from_slice(&y);
            Ok(igual_tempo_constante(&enviado, &sec1_nao_comprimido(vk)))
        }
    }
}

/// Confere uma assinatura com a chave do aparelho. `aceita_der` só vale fora do JWS.
fn verificar_com_chave(
    chave: &ChaveAparelho,
    mensagem: &[u8],
    assinatura: &[u8],
    aceita_der: bool,
) -> bool {
    match chave {
        ChaveAparelho::Ed25519(vk) => {
            let Ok(arr) = <[u8; 64]>::try_from(assinatura) else {
                return false;
            };
            vk.verify_strict(mensagem, &EdSignature::from_bytes(&arr))
                .is_ok()
        }
        ChaveAparelho::P256(vk) => {
            let sig = if assinatura.len() == 64 {
                P256Signature::from_slice(assinatura).ok()
            } else if aceita_der {
                P256Signature::from_der(assinatura).ok()
            } else {
                None
            };
            // Assinatura com `s` alto é recusada (maleabilidade), como no WebAuthn da crate.
            sig.filter(|s| s.normalize_s().is_none())
                .is_some_and(|s| vk.verify(mensagem, &s).is_ok())
        }
    }
}

/// ECDSA P-256 em `r||s` (64 bytes, nunca DER) com `s` baixo, contra a chave SEC1 registrada
/// (Base64URL). É a asserção da chave atestada do Android (`crate::atestacao_android`).
pub(crate) fn verificar_p256_rs_s_baixo(
    chave_b64url: &str,
    mensagem: &[u8],
    assinatura: &[u8],
) -> bool {
    assinatura.len() == 64
        && decodificar_chave_registrada(AlgoritmoChaveAparelho::P256, chave_b64url)
            .is_ok_and(|chave| verificar_com_chave(&chave, mensagem, assinatura, false))
}

/// Verificador real de prova de posse (fase 2) e de DPoP para chaves `ed25519` e `p256`.
#[derive(Debug, Default, Clone, Copy)]
pub struct VerificadorChavesAparelho;

impl VerificadorProvaPosse for VerificadorChavesAparelho {
    fn verificar_posse(
        &self,
        algoritmo: AlgoritmoChaveAparelho,
        chave_publica_b64url: &str,
        mensagem_canonica: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo> {
        let chave = decodificar_chave_registrada(algoritmo, chave_publica_b64url)?;
        Ok(verificar_com_chave(
            &chave,
            mensagem_canonica,
            assinatura,
            true,
        ))
    }
}

impl VerificadorAssinaturaDpop for VerificadorChavesAparelho {
    fn verificar_dpop_assinatura(
        &self,
        algoritmo: AlgoritmoChaveAparelho,
        jwk_json: &serde_json::Value,
        chave_publica_registrada: &str,
        entrada_assinada: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo> {
        let Ok(chave) = decodificar_chave_registrada(algoritmo, chave_publica_registrada) else {
            // Chave registrada corrompida nunca autentica (401 no chamador, sem 400 que vaze forma).
            return Ok(false);
        };
        if !jwk_igual_a_registrada(jwk_json, &chave)? {
            return Ok(false);
        }
        Ok(verificar_com_chave(
            &chave,
            entrada_assinada,
            assinatura,
            false,
        ))
    }
}

/// Assinador Ed25519 da identidade do servidor no pareamento (fase 1, `CM-10.3`).
pub struct AssinadorServidorEd25519 {
    chave: SigningKey,
    chave_id: String,
    chave_publica_b64url: String,
}

impl std::fmt::Debug for AssinadorServidorEd25519 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssinadorServidorEd25519")
            .field("chave_id", &self.chave_id)
            .finish_non_exhaustive()
    }
}

impl AssinadorServidorEd25519 {
    /// Cria o assinador a partir de uma semente de 32 bytes (zerada aqui depois do uso).
    pub fn da_semente(mut semente: [u8; 32]) -> Self {
        let chave = SigningKey::from_bytes(&semente);
        semente.zeroize();
        let publica = chave.verifying_key().to_bytes();
        let chave_id = calcular_sha256_hex(&publica)[..16].to_owned();
        Self {
            chave,
            chave_id,
            chave_publica_b64url: b64url_codificar(&publica),
        }
    }
}

impl AssinadorServidor for AssinadorServidorEd25519 {
    fn chave_id(&self) -> &str {
        &self.chave_id
    }

    fn chave_publica_b64url(&self) -> &str {
        &self.chave_publica_b64url
    }

    fn assinar_compromisso(&self, mensagem_canonica: &[u8]) -> Result<Vec<u8>, ErroClienteNativo> {
        Ok(self.chave.sign(mensagem_canonica).to_bytes().to_vec())
    }
}

/// Mensagem canônica que o aparelho `admin` assina para confirmar um desafio Nível 3 com
/// `biometria_aparelho` (`CM-27`): separação de domínio + campos com comprimento.
pub fn montar_mensagem_nivel3_aparelho(desafio_id: &str, acao_hash_sha256: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(b"nivel3/biometria-aparelho/v1\0");
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, acao_hash_sha256.as_bytes());
    buf
}

/// Verificador do fator `biometria_aparelho` preso a **um** aparelho: a chave pública vem de
/// `sessoes_dispositivo` (lida pelo chamador antes, porque o traço é síncrono) e só vale para o
/// `aparelho_id` com que foi montado. `passkey` e `totp` sempre recusam aqui.
pub struct VerificadorBiometriaAparelho {
    aparelho_id: String,
    algoritmo: AlgoritmoChaveAparelho,
    chave_publica_b64url: String,
}

impl std::fmt::Debug for VerificadorBiometriaAparelho {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificadorBiometriaAparelho")
            .field("aparelho_id", &self.aparelho_id)
            .field("algoritmo", &self.algoritmo)
            .finish_non_exhaustive()
    }
}

impl VerificadorBiometriaAparelho {
    pub fn novo(
        aparelho_id: impl Into<String>,
        algoritmo: AlgoritmoChaveAparelho,
        chave_publica_b64url: impl Into<String>,
    ) -> Self {
        Self {
            aparelho_id: aparelho_id.into(),
            algoritmo,
            chave_publica_b64url: chave_publica_b64url.into(),
        }
    }
}

impl VerificadorFatorNivel3 for VerificadorBiometriaAparelho {
    fn verificar_fator(
        &self,
        _pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        _agora_s: i64,
    ) -> Result<bool, ErroClienteNativo> {
        if fator != FatorNivel3::BiometriaAparelho
            || !prova.verificacao_usuario_presente
            || !igual_tempo_constante_str(&prova.credencial_id, &self.aparelho_id)
        {
            return Ok(false);
        }
        let Ok(chave) = decodificar_chave_registrada(self.algoritmo, &self.chave_publica_b64url)
        else {
            return Ok(false);
        };
        let mensagem = montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256);
        Ok(verificar_com_chave(
            &chave,
            &mensagem,
            &prova.assinatura_ou_codigo,
            false,
        ))
    }
}

/// Aparelho apto a confirmar um desafio do C3 com o método `aparelho` (`CM-27`): o verificador
/// preso a ele e o escopo dele (quem chama confere `admin` no Nível 3, não `leitura` no titular).
#[derive(Debug)]
pub struct ConfirmadorAparelho {
    pub verificador: VerificadorBiometriaAparelho,
    pub escopo: EscopoAparelho,
}

/// Lê o aparelho `aparelho_id` da `pessoa` para confirmar um desafio (`M1-WIRE-1b-a`): só aparelho
/// pareado, não revogado, da mesma pessoa, com `versao_seguranca`, `epoca_aparelhos` e
/// `epoca_seguranca_global` iguais às da conta/instalação (as mesmas regras de
/// `validar_acesso_aparelho`) e conta ativa. Qualquer recusa é a mesma
/// `403 aparelho_confirmador_invalido` (sem oráculo de existência ou de dono). Sem efeito colateral.
pub async fn carregar_confirmador_aparelho(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    aparelho_id: &str,
) -> Result<ConfirmadorAparelho, ErroClienteNativo> {
    let recusa = || {
        ErroClienteNativo::proibido(
            "aparelho_confirmador_invalido",
            "aparelho inexistente, revogado, de outra pessoa ou com sessão invalidada",
        )
    };
    let aparelho_id = aparelho_id.trim();
    if aparelho_id.is_empty() || aparelho_id.len() > 128 || tem_controle_c0_c1(aparelho_id) {
        return Err(recusa());
    }
    let linha = sqlx::query(
        "SELECT sd.pessoa, sd.chave_publica, sd.algoritmo_chave, sd.escopo, sd.revogado_em, \
                sd.versao_seguranca AS sd_vseg, sd.epoca_aparelhos AS sd_ep_ap, \
                sd.epoca_seguranca_global AS sd_ep_gl, \
                c.estado AS conta_estado, c.versao_seguranca AS c_vseg, \
                c.epoca_aparelhos AS c_ep_ap, \
                COALESCE((SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1), 1) \
                    AS epoca_global \
           FROM sessoes_dispositivo sd \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE sd.aparelho_id = ?",
    )
    .bind(aparelho_id)
    .fetch_optional(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let Some(linha) = linha else {
        return Err(recusa());
    };
    let col = |e: sqlx::Error| ErroClienteNativo::erro_interno("sqlite_col", e.to_string());
    let dono: String = linha.try_get("pessoa").map_err(col)?;
    let revogado_em: Option<i64> = linha.try_get("revogado_em").map_err(col)?;
    let conta_estado: String = linha.try_get("conta_estado").map_err(col)?;
    let sd_vseg: i64 = linha.try_get("sd_vseg").map_err(col)?;
    let sd_ep_ap: i64 = linha.try_get("sd_ep_ap").map_err(col)?;
    let sd_ep_gl: i64 = linha.try_get("sd_ep_gl").map_err(col)?;
    let c_vseg: i64 = linha.try_get("c_vseg").map_err(col)?;
    let c_ep_ap: i64 = linha.try_get("c_ep_ap").map_err(col)?;
    let epoca_global: i64 = linha.try_get("epoca_global").map_err(col)?;
    if !igual_tempo_constante_str(&dono, pessoa)
        || revogado_em.is_some()
        || conta_estado != "ativa"
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || sd_ep_gl != epoca_global
    {
        return Err(recusa());
    }
    let chave: String = linha.try_get("chave_publica").map_err(col)?;
    let algoritmo: String = linha.try_get("algoritmo_chave").map_err(col)?;
    let escopo: String = linha.try_get("escopo").map_err(col)?;
    let (Some(algoritmo), Some(escopo)) = (
        AlgoritmoChaveAparelho::parse(&algoritmo),
        EscopoAparelho::parse(&escopo),
    ) else {
        return Err(recusa());
    };
    Ok(ConfirmadorAparelho {
        verificador: VerificadorBiometriaAparelho::novo(aparelho_id, algoritmo, chave),
        escopo,
    })
}
