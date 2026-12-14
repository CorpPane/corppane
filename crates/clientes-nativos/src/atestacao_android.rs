//! Verificador de produção do Android Key Attestation (`CM-27`; decisão do Leo na:
//! Android com a atestação do Google, iPhone só por Passkey).
//!
//! A `atestacao` que a casca manda é a cadeia do Keystore (`KeyStore.getCertificateChain`), folha
//! primeiro, cada certificado DER com o comprimento em u32 big-endian na frente
//! ([`codificar_cadeia`]). O verificador confere, nesta ordem, e recusa (`403`, código na trilha)
//! no primeiro que falhar:
//! 1. **Política configurada:** sem pacote ou sem digest do certificado de assinatura do APK na
//!    config do servidor (`[cadernos.c3_pessoas.atestacao_android]`), recusa tudo
//!    (`atestacao_android_nao_configurada`). Os valores vêm da config, nunca do código.
//! 2. **Cadeia** até uma das raízes de atestação de hardware do Google fixadas aqui
//!    ([`RAIZ_GOOGLE_RSA_2022_PEM`], [`RAIZ_GOOGLE_EC_2025_PEM`]), cada uma com a sua validade,
//!    pelo `rustls-webpki` (assinaturas, nomes, `basicConstraints`, validade de cada certificado
//!    no `agora_s`).
//! 3. **Revogação:** nenhum número de série da cadeia pode estar na lista do Google
//!    (`android.googleapis.com/attestation/status`), lida online com cache
//!    ([`VerificadorAtestacaoAndroid::garantir_lista_revogacao`]). Sem lista, ou com lista mais
//!    velha que [`LISTA_VALIDADE_MAX_S`], falha fechada: `503 atestacao_revogacao_indisponivel`.
//! 4. **`KeyDescription`** (`1.3.6.1.4.1.11129.2.1.17`), só na folha:
//!    - `attestationSecurityLevel` e `keyMintSecurityLevel` iguais e em TEE (1) ou StrongBox (2);
//!    - `attestationChallenge` igual ao vínculo v2 ([`crate::atestacao::montar_vinculo_atestacao_v2_android`]);
//!    - na lista do hardware: `purpose` com SIGN, `algorithm` EC, `ecCurve` P-256, `digest` com
//!      SHA-256, `userAuthType` com biometria, `origin` GENERATED, sem `authTimeout` (ou 0);
//!      `noAuthRequired` em nenhuma das duas listas;
//!    - `rootOfTrust` com aparelho travado e boot verificado (`exigir_boot_verificado`, padrão sim);
//!    - `attestationApplicationId` com um pacote e um digest da config.
//! 5. **A chave:** o ponto P-256 do `SubjectPublicKeyInfo` da folha é exatamente `chave_publica`
//!    (SEC1 de 65 bytes).
//!
//! A asserção ([`VerificadorAtestacaoAparelho::verificar_assercao`]) é ECDSA P-256 `r‖s` (64
//! bytes, `s` baixo) sobre a mensagem do Nível 3 com a chave atestada. `verificacao_usuario` vem
//! da política atestada (biometria a cada uso, sem janela), não de sinalizador do cliente; não há
//! contador. Outros formatos (`apple_app_attest`, `windows_tpm`) são recusados aqui
//! (`formato_sem_verificador`).
//!
//! O ASN.1 é lido por um leitor DER mínimo desta crate (TLV com tag alta, comprimento mínimo,
//! sem forma indefinida), só nos campos que a política usa; a cadeia e as assinaturas ficam com o
//! `rustls-webpki`, que já vinha pelo `rustls` (sem crate nova no `Cargo.lock`).

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::TlsConnector;

use super::atestacao::{
    AssercaoVerificada, AtestacaoRegistrada, AtestacaoVerificada, FormatoAtestacao,
    PedidoVerificacaoAssercao, PedidoVerificacaoAtestacao, ProtecaoChave,
    VerificadorAtestacaoAparelho,
};
use super::push_apns::construir_tls_config;
use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, PlataformaCliente, b64url_decodificar,
    igual_tempo_constante,
};

/// OID da extensão `KeyDescription` (`1.3.6.1.4.1.11129.2.1.17`), em DER sem tag e comprimento.
pub const OID_KEY_DESCRIPTION: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];
/// `id-ecPublicKey` (`1.2.840.10045.2.1`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// `prime256v1` (`1.2.840.10045.3.1.7`).
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Raiz de atestação de hardware do Google (RSA-4096, `serialNumber=f92009e853b6b045`), de
/// `https://android.googleapis.com/attestation/root` (06/12/2026). SHA-256 do DER em
/// [`RAIZ_GOOGLE_RSA_2022_SHA256`]; vale de 20/03/2022 a 15/03/2042.
pub const RAIZ_GOOGLE_RSA_2022_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----";
/// SHA-256 (hex) do DER de [`RAIZ_GOOGLE_RSA_2022_PEM`].
pub const RAIZ_GOOGLE_RSA_2022_SHA256: &str =
    "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc";
const RAIZ_GOOGLE_RSA_2022_NAO_ANTES: i64 = 1_647_799_668;
const RAIZ_GOOGLE_RSA_2022_NAO_DEPOIS: i64 = 2_278_519_668;

/// Raiz de atestação de hardware do Google (`CN=Key Attestation CA1, OU=Android, O=Google LLC,
/// C=US`, EC P-384), da mesma fonte. SHA-256 do DER em [`RAIZ_GOOGLE_EC_2025_SHA256`]; vale de
/// 17/07/2025 a 15/07/2035.
pub const RAIZ_GOOGLE_EC_2025_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----";
/// SHA-256 (hex) do DER de [`RAIZ_GOOGLE_EC_2025_PEM`].
pub const RAIZ_GOOGLE_EC_2025_SHA256: &str =
    "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0";
const RAIZ_GOOGLE_EC_2025_NAO_ANTES: i64 = 1_752_791_538;
const RAIZ_GOOGLE_EC_2025_NAO_DEPOIS: i64 = 2_068_151_538;

/// Lista de revogação das chaves de atestação do Google.
pub const URL_LISTA_REVOGACAO: &str = "https://android.googleapis.com/attestation/status";
const HOST_LISTA_REVOGACAO: &str = "android.googleapis.com";
const CAMINHO_LISTA_REVOGACAO: &str = "/attestation/status";
/// Lista com mais que isto (s) é buscada de novo antes de registrar atestação (o Google publica
/// com `max-age=86400`).
pub const LISTA_ATUALIZAR_APOS_S: i64 = 6 * 3600;
/// Lista mais velha que isto (s) não vale: sem lista nova, a atestação é recusada (`503`).
pub const LISTA_VALIDADE_MAX_S: i64 = 48 * 3600;
/// Teto do corpo da lista (a de 06/12/2026 tem ~190 KiB e 1.848 entradas).
pub const LISTA_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Teto de entradas da lista.
const LISTA_MAX_ENTRADAS: usize = 200_000;
/// Prazo total da busca da lista (conexão, TLS, resposta e corpo).
pub const LISTA_PRAZO: Duration = Duration::from_secs(10);
/// Depois de uma busca que falhou, por quanto tempo não se tenta de novo (B2 do parecer R1): sem
/// cache válido, o `503` sai na hora, sem esperar outra busca de até [`LISTA_PRAZO`].
pub const PAUSA_APOS_FALHA_S: i64 = 60;

/// Teto de certificados na cadeia (folha, intermediários e a raiz, se vier).
pub const CADEIA_MAX_CERTS: usize = 8;

// ------------------------------------------------------------------ leitor DER mínimo

/// Um TLV DER. `classe`: 0 universal, 1 aplicação, 2 contexto, 3 privada.
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    classe: u8,
    construida: bool,
    tag: u32,
    conteudo: &'a [u8],
}

const UNIVERSAL: u8 = 0;
const CONTEXTO: u8 = 2;
const TAG_BOOLEAN: u32 = 1;
const TAG_INTEGER: u32 = 2;
const TAG_BIT_STRING: u32 = 3;
const TAG_OCTET_STRING: u32 = 4;
const TAG_NULL: u32 = 5;
const TAG_OID: u32 = 6;
const TAG_ENUMERATED: u32 = 10;
const TAG_SEQUENCE: u32 = 16;
const TAG_SET: u32 = 17;

/// Lê um TLV do começo de `e`. Recusa forma indefinida, comprimento ou tag não mínimos e
/// comprimento além do que sobra.
fn ler_tlv(e: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&b0, mut resto) = e.split_first()?;
    let classe = b0 >> 6;
    let construida = b0 & 0x20 != 0;
    let mut tag = u32::from(b0 & 0x1F);
    if tag == 0x1F {
        tag = 0;
        let mut lidos = 0u8;
        loop {
            let (&b, r) = resto.split_first()?;
            resto = r;
            if lidos == 0 && b == 0x80 {
                return None;
            }
            lidos += 1;
            if lidos > 4 {
                return None;
            }
            tag = (tag << 7) | u32::from(b & 0x7F);
            if b & 0x80 == 0 {
                break;
            }
        }
        if tag < 0x1F {
            return None;
        }
    }
    let (&l0, r) = resto.split_first()?;
    resto = r;
    let tamanho = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7F);
        if n == 0 || n > 4 || resto.len() < n {
            return None;
        }
        let (bytes, r) = resto.split_at(n);
        resto = r;
        if bytes.first() == Some(&0) {
            return None;
        }
        let t = bytes.iter().fold(0usize, |t, &b| (t << 8) | usize::from(b));
        if t < 0x80 {
            return None;
        }
        t
    };
    if resto.len() < tamanho {
        return None;
    }
    let (conteudo, depois) = resto.split_at(tamanho);
    Some((
        Tlv {
            classe,
            construida,
            tag,
            conteudo,
        },
        depois,
    ))
}

impl Tlv<'_> {
    fn e_universal(&self, tag: u32) -> bool {
        self.classe == UNIVERSAL && self.tag == tag
    }

    fn e_sequencia(&self) -> bool {
        self.e_universal(TAG_SEQUENCE) && self.construida
    }

    fn e_conjunto(&self) -> bool {
        self.e_universal(TAG_SET) && self.construida
    }
}

/// Lê um TLV universal com a tag pedida.
fn esperar(e: &[u8], tag: u32) -> Option<(Tlv<'_>, &[u8])> {
    let (t, r) = ler_tlv(e)?;
    let construida = matches!(tag, TAG_SEQUENCE | TAG_SET);
    (t.e_universal(tag) && t.construida == construida).then_some((t, r))
}

/// Todos os TLVs de `e`, sem sobra (no máximo 512).
fn todos(mut e: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut v = Vec::new();
    while !e.is_empty() {
        let (t, r) = ler_tlv(e)?;
        v.push(t);
        if v.len() > 512 {
            return None;
        }
        e = r;
    }
    Some(v)
}

/// INTEGER/ENUMERATED não negativo que cabe em `u64`.
fn inteiro_u64(t: &Tlv<'_>) -> Option<u64> {
    if !(t.e_universal(TAG_INTEGER) || t.e_universal(TAG_ENUMERATED)) || t.construida {
        return None;
    }
    let c = t.conteudo;
    let (&primeiro, _) = c.split_first()?;
    if primeiro & 0x80 != 0 {
        return None;
    }
    let c = if primeiro == 0 && c.len() > 1 {
        c.get(1..)?
    } else {
        c
    };
    if c.len() > 8 {
        return None;
    }
    Some(c.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b)))
}

/// Número de série como a lista do Google o escreve: hex minúsculo sem zeros à esquerda.
fn serial_normalizado(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let t = hex.trim_start_matches('0');
    if t.is_empty() {
        "0".to_owned()
    } else {
        t.to_owned()
    }
}

// ------------------------------------------------------------------ certificado

/// O que o verificador usa de um certificado X.509 (a cadeia em si é do `webpki`).
#[derive(Debug)]
struct CertLido<'a> {
    serial: String,
    /// Ponto SEC1 da chave, se for EC P-256.
    ponto_p256: Option<&'a [u8]>,
    /// Conteúdo do `extnValue` da `KeyDescription`, se houver.
    key_description: Option<&'a [u8]>,
    /// `notAfter` do certificado, em segundos Unix.
    nao_depois: i64,
}

const TAG_UTC_TIME: u32 = 23;
const TAG_GENERALIZED_TIME: u32 = 24;

/// Dias desde 1970-01-01 da data civil (algoritmo de Howard Hinnant, calendário gregoriano).
fn dias_desde_epoca(ano: i64, mes: i64, dia: i64) -> i64 {
    let a = if mes <= 2 { ano - 1 } else { ano };
    let era = a.div_euclid(400);
    let ano_da_era = a - era * 400;
    let mes_desde_marco = (mes + 9) % 12;
    let dia_do_ano = (153 * mes_desde_marco + 2) / 5 + dia - 1;
    let dia_da_era = ano_da_era * 365 + ano_da_era / 4 - ano_da_era / 100 + dia_do_ano;
    era * 146_097 + dia_da_era - 719_468
}

/// `UTCTime` (`AAMMDDhhmmssZ`) ou `GeneralizedTime` (`AAAAMMDDhhmmssZ`) da RFC 5280, em segundos
/// Unix. Outra forma (sem `Z`, com fração ou fuso) é recusada.
fn ler_tempo_x509(t: &Tlv<'_>) -> Option<i64> {
    if t.classe != UNIVERSAL || t.construida {
        return None;
    }
    let (digitos_ano, tamanho) = match t.tag {
        TAG_UTC_TIME => (2, 13),
        TAG_GENERALIZED_TIME => (4, 15),
        _ => return None,
    };
    let s = t.conteudo;
    if s.len() != tamanho || s.last() != Some(&b'Z') {
        return None;
    }
    let numero = |de: usize, ate: usize| -> Option<i64> {
        let pedaco = s.get(de..ate)?;
        pedaco.iter().try_fold(0i64, |n, b| {
            if b.is_ascii_digit() {
                Some(n * 10 + i64::from(b - b'0'))
            } else {
                None
            }
        })
    };
    let ano = numero(0, digitos_ano)?;
    let ano = if digitos_ano == 2 {
        if ano >= 50 { 1900 + ano } else { 2000 + ano }
    } else {
        ano
    };
    let campos: Vec<i64> = (0..5)
        .map(|i| numero(digitos_ano + 2 * i, digitos_ano + 2 * i + 2))
        .collect::<Option<_>>()?;
    let [mes, dia, hora, minuto, segundo] = campos.as_slice() else {
        return None;
    };
    if !(1..=12).contains(mes)
        || !(1..=31).contains(dia)
        || *hora > 23
        || *minuto > 59
        || *segundo > 59
    {
        return None;
    }
    Some(dias_desde_epoca(ano, *mes, *dia) * 86_400 + hora * 3600 + minuto * 60 + segundo)
}

fn ler_certificado(der: &[u8]) -> Option<CertLido<'_>> {
    let (cert, sobra) = esperar(der, TAG_SEQUENCE)?;
    if !sobra.is_empty() {
        return None;
    }
    let (tbs, _) = esperar(cert.conteudo, TAG_SEQUENCE)?;
    let (primeiro, mut r) = ler_tlv(tbs.conteudo)?;
    let serial = if primeiro.classe == CONTEXTO && primeiro.tag == 0 && primeiro.construida {
        let (s, r2) = esperar(r, TAG_INTEGER)?;
        r = r2;
        s
    } else if primeiro.e_universal(TAG_INTEGER) && !primeiro.construida {
        primeiro
    } else {
        return None;
    };
    // signature, issuer, validity (só o `notAfter` interessa aqui), subject
    let mut nao_depois = None;
    for i in 0..4 {
        let (campo, r2) = esperar(r, TAG_SEQUENCE)?;
        if i == 2 {
            let (_nao_antes, r3) = ler_tlv(campo.conteudo)?;
            let (fim, sobra) = ler_tlv(r3)?;
            if !sobra.is_empty() {
                return None;
            }
            nao_depois = Some(ler_tempo_x509(&fim)?);
        }
        r = r2;
    }
    let nao_depois = nao_depois?;
    let (spki, r2) = esperar(r, TAG_SEQUENCE)?;
    r = r2;
    let mut key_description = None;
    for campo in todos(r)? {
        if campo.classe != CONTEXTO {
            return None;
        }
        if campo.tag != 3 {
            continue;
        }
        if !campo.construida {
            return None;
        }
        let (extensoes, sobra) = esperar(campo.conteudo, TAG_SEQUENCE)?;
        if !sobra.is_empty() {
            return None;
        }
        for ext in todos(extensoes.conteudo)? {
            if !ext.e_sequencia() {
                return None;
            }
            let (oid, r3) = esperar(ext.conteudo, TAG_OID)?;
            let r3 = match ler_tlv(r3)? {
                (b, r4) if b.e_universal(TAG_BOOLEAN) => r4,
                _ => r3,
            };
            let (valor, sobra) = esperar(r3, TAG_OCTET_STRING)?;
            if !sobra.is_empty() {
                return None;
            }
            if oid.conteudo == OID_KEY_DESCRIPTION {
                if key_description.is_some() {
                    return None;
                }
                key_description = Some(valor.conteudo);
            }
        }
    }
    Some(CertLido {
        serial: serial_normalizado(serial.conteudo),
        ponto_p256: ponto_p256_do_spki(spki.conteudo),
        key_description,
        nao_depois,
    })
}

fn ponto_p256_do_spki(spki: &[u8]) -> Option<&[u8]> {
    let (alg, r) = esperar(spki, TAG_SEQUENCE)?;
    let (bits, sobra) = esperar(r, TAG_BIT_STRING)?;
    if !sobra.is_empty() {
        return None;
    }
    let (oid, r) = esperar(alg.conteudo, TAG_OID)?;
    let (curva, sobra) = esperar(r, TAG_OID)?;
    if oid.conteudo != OID_EC_PUBLIC_KEY || curva.conteudo != OID_P256 || !sobra.is_empty() {
        return None;
    }
    let (&sem_uso, ponto) = bits.conteudo.split_first()?;
    (sem_uso == 0 && ponto.len() == 65 && ponto.first() == Some(&0x04)).then_some(ponto)
}

// ------------------------------------------------------------------ KeyDescription

/// Valores de `KeyMint`/`Keymaster` usados pela política.
const NIVEL_TEE: u64 = 1;
const NIVEL_STRONGBOX: u64 = 2;
const PURPOSE_SIGN: u64 = 2;
const ALGORITHM_EC: u64 = 3;
const DIGEST_SHA_2_256: u64 = 4;
const EC_CURVE_P_256: u64 = 1;
const USER_AUTH_BIOMETRIA: u64 = 2;
const ORIGIN_GENERATED: u64 = 0;
const BOOT_VERIFIED: u64 = 0;

/// Tags da `AuthorizationList` usadas pela política.
const TAG_PURPOSE: u32 = 1;
const TAG_ALGORITHM: u32 = 2;
const TAG_KEY_SIZE: u32 = 3;
const TAG_DIGEST: u32 = 5;
const TAG_EC_CURVE: u32 = 10;
const TAG_NO_AUTH_REQUIRED: u32 = 503;
const TAG_USER_AUTH_TYPE: u32 = 504;
const TAG_AUTH_TIMEOUT: u32 = 505;
const TAG_ORIGIN: u32 = 702;
const TAG_ROOT_OF_TRUST: u32 = 704;
const TAG_APPLICATION_ID: u32 = 709;

#[derive(Debug, Default)]
struct ListaAutorizacoes<'a> {
    purpose: Option<Vec<u64>>,
    algorithm: Option<u64>,
    key_size: Option<u64>,
    digest: Option<Vec<u64>>,
    ec_curve: Option<u64>,
    no_auth_required: bool,
    user_auth_type: Option<u64>,
    auth_timeout: Option<u64>,
    origin: Option<u64>,
    /// `(deviceLocked, verifiedBootState)`.
    root_of_trust: Option<(bool, u64)>,
    application_id: Option<&'a [u8]>,
}

#[derive(Debug)]
struct KeyDescription<'a> {
    versao: u64,
    nivel_atestacao: u64,
    nivel_keymint: u64,
    desafio: &'a [u8],
    software: ListaAutorizacoes<'a>,
    hardware: ListaAutorizacoes<'a>,
}

fn conjunto_de_inteiros(t: &Tlv<'_>) -> Option<Vec<u64>> {
    if !t.e_conjunto() {
        return None;
    }
    todos(t.conteudo)?.iter().map(inteiro_u64).collect()
}

fn um_inteiro(conteudo: &[u8]) -> Option<u64> {
    let (t, sobra) = ler_tlv(conteudo)?;
    if !sobra.is_empty() {
        return None;
    }
    inteiro_u64(&t)
}

fn ler_root_of_trust(conteudo: &[u8]) -> Option<(bool, u64)> {
    let (seq, sobra) = esperar(conteudo, TAG_SEQUENCE)?;
    if !sobra.is_empty() {
        return None;
    }
    let (_chave_boot, r) = esperar(seq.conteudo, TAG_OCTET_STRING)?;
    let (travado, r) = esperar(r, TAG_BOOLEAN)?;
    let (estado, _hash_boot) = ler_tlv(r)?;
    let travado = match travado.conteudo {
        [0xFF] => true,
        [0x00] => false,
        _ => return None,
    };
    Some((travado, inteiro_u64(&estado)?))
}

fn ler_lista<'a>(t: &Tlv<'a>) -> Option<ListaAutorizacoes<'a>> {
    if !t.e_sequencia() {
        return None;
    }
    let mut l = ListaAutorizacoes::default();
    let mut vistas = HashSet::new();
    for item in todos(t.conteudo)? {
        if item.classe != CONTEXTO || !item.construida {
            return None;
        }
        if !vistas.insert(item.tag) {
            return None;
        }
        match item.tag {
            TAG_PURPOSE | TAG_DIGEST => {
                let (inner, sobra) = ler_tlv(item.conteudo)?;
                if !sobra.is_empty() {
                    return None;
                }
                let v = conjunto_de_inteiros(&inner)?;
                if item.tag == TAG_PURPOSE {
                    l.purpose = Some(v);
                } else {
                    l.digest = Some(v);
                }
            }
            TAG_ALGORITHM => l.algorithm = Some(um_inteiro(item.conteudo)?),
            TAG_KEY_SIZE => l.key_size = Some(um_inteiro(item.conteudo)?),
            TAG_EC_CURVE => l.ec_curve = Some(um_inteiro(item.conteudo)?),
            TAG_USER_AUTH_TYPE => l.user_auth_type = Some(um_inteiro(item.conteudo)?),
            TAG_AUTH_TIMEOUT => l.auth_timeout = Some(um_inteiro(item.conteudo)?),
            TAG_ORIGIN => l.origin = Some(um_inteiro(item.conteudo)?),
            TAG_NO_AUTH_REQUIRED => {
                let (n, sobra) = ler_tlv(item.conteudo)?;
                if !n.e_universal(TAG_NULL) || !n.conteudo.is_empty() || !sobra.is_empty() {
                    return None;
                }
                l.no_auth_required = true;
            }
            TAG_ROOT_OF_TRUST => l.root_of_trust = Some(ler_root_of_trust(item.conteudo)?),
            TAG_APPLICATION_ID => {
                let (o, sobra) = esperar(item.conteudo, TAG_OCTET_STRING)?;
                if !sobra.is_empty() {
                    return None;
                }
                l.application_id = Some(o.conteudo);
            }
            _ => {}
        }
    }
    Some(l)
}

fn ler_key_description(extn_value: &[u8]) -> Option<KeyDescription<'_>> {
    let (kd, sobra) = esperar(extn_value, TAG_SEQUENCE)?;
    if !sobra.is_empty() {
        return None;
    }
    let campos = todos(kd.conteudo)?;
    let [
        versao,
        nivel_at,
        _versao_km,
        nivel_km,
        desafio,
        _unique_id,
        sw,
        hw,
        ..,
    ] = campos.as_slice()
    else {
        return None;
    };
    if !desafio.e_universal(TAG_OCTET_STRING) || desafio.construida {
        return None;
    }
    Some(KeyDescription {
        versao: inteiro_u64(versao)?,
        nivel_atestacao: inteiro_u64(nivel_at)?,
        nivel_keymint: inteiro_u64(nivel_km)?,
        desafio: desafio.conteudo,
        software: ler_lista(sw)?,
        hardware: ler_lista(hw)?,
    })
}

/// Nomes de pacote e digests de assinatura de um `AttestationApplicationId`.
type PacotesEDigests<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>);

/// `AttestationApplicationId ::= SEQUENCE { package_infos SET OF SEQUENCE { package_name OCTET
/// STRING, version INTEGER }, signature_digests SET OF OCTET STRING }`.
fn ler_application_id(bruto: &[u8]) -> Option<PacotesEDigests<'_>> {
    let (seq, sobra) = esperar(bruto, TAG_SEQUENCE)?;
    if !sobra.is_empty() {
        return None;
    }
    let (pacotes, r) = esperar(seq.conteudo, TAG_SET)?;
    let (digests, _) = esperar(r, TAG_SET)?;
    let mut nomes = Vec::new();
    for p in todos(pacotes.conteudo)? {
        if !p.e_sequencia() {
            return None;
        }
        let (nome, _) = esperar(p.conteudo, TAG_OCTET_STRING)?;
        nomes.push(nome.conteudo);
    }
    let mut ds = Vec::new();
    for d in todos(digests.conteudo)? {
        if !d.e_universal(TAG_OCTET_STRING) || d.construida {
            return None;
        }
        ds.push(d.conteudo);
    }
    Some((nomes, ds))
}

// ------------------------------------------------------------------ cadeia na `atestacao`

/// Monta a `atestacao` do Android: cada certificado DER com o comprimento em u32 big-endian na
/// frente, folha primeiro (é o que a casca manda; aqui para os testes e para documentar).
pub fn codificar_cadeia(cadeia: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for c in cadeia {
        let n = u32::try_from(c.len()).unwrap_or(u32::MAX);
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(c);
    }
    v
}

/// Separa a `atestacao` em certificados. Recusa sobra, certificado vazio e mais de
/// [`CADEIA_MAX_CERTS`].
fn decodificar_cadeia(mut e: &[u8]) -> Option<Vec<&[u8]>> {
    let mut v = Vec::new();
    while !e.is_empty() {
        let (n, r) = e.split_first_chunk::<4>()?;
        let n = usize::try_from(u32::from_be_bytes(*n)).ok()?;
        if n == 0 || r.len() < n || v.len() >= CADEIA_MAX_CERTS {
            return None;
        }
        let (c, r) = r.split_at(n);
        v.push(c);
        e = r;
    }
    (v.len() >= 2).then_some(v)
}

// ------------------------------------------------------------------ política e lista

/// Política do servidor para o Android (vem de `[cadernos.c3_pessoas.atestacao_android]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoliticaAtestacaoAndroid {
    /// Pacotes aceitos (`com.orquestrador.mobile`). Vazio = recusa tudo.
    pub pacotes: Vec<String>,
    /// SHA-256 do certificado de assinatura do APK de release. Vazio = recusa tudo.
    pub digests_assinatura_sha256: Vec<[u8; 32]>,
    /// Exige `rootOfTrust` com aparelho travado e boot `Verified` (padrão sim).
    pub exigir_boot_verificado: bool,
}

impl Default for PoliticaAtestacaoAndroid {
    fn default() -> Self {
        Self {
            pacotes: Vec::new(),
            digests_assinatura_sha256: Vec::new(),
            exigir_boot_verificado: true,
        }
    }
}

impl PoliticaAtestacaoAndroid {
    /// Tem pacote e digest: só assim alguma atestação passa.
    pub fn configurada(&self) -> bool {
        !self.pacotes.is_empty() && !self.digests_assinatura_sha256.is_empty()
    }
}

/// A lista de revogação lida: os números de série e quantas entradas ficaram de fora por estarem
/// fora do formato.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListaRevogacaoLida {
    pub seriais: HashSet<String>,
    pub ignoradas: usize,
}

/// Lê a lista de revogação do Google: `{"entries": {"<serial hex>": {"status": …}, …}}`. Toda
/// entrada conta como revogada (`REVOKED` ou `SUSPENDED`), qualquer que seja o motivo.
///
/// B4 (parecer R1): estrutura errada (JSON inválido, sem `entries` objeto, grande demais) recusa a
/// lista inteira, em falha fechada. Com a estrutura certa, uma chave fora do formato é ignorada e
/// contada em `ignoradas` (o chamador registra), para um erro de publicação numa entrada não
/// derrubar todas as atestações. Se nenhuma entrada se aproveitar de uma lista não vazia, a lista
/// é recusada.
pub fn interpretar_lista_revogacao(json: &[u8]) -> Result<ListaRevogacaoLida, ErroClienteNativo> {
    let invalida = |m: &str| {
        ErroClienteNativo::novo(
            503,
            "atestacao_revogacao_indisponivel",
            format!("lista de revogação do Google inválida: {m}"),
            true,
        )
    };
    if json.len() > LISTA_MAX_BYTES {
        return Err(invalida("grande demais"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|_| invalida("JSON inválido"))?;
    let entradas = v
        .get("entries")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| invalida("sem entries"))?;
    if entradas.len() > LISTA_MAX_ENTRADAS {
        return Err(invalida("entradas demais"));
    }
    let mut seriais = HashSet::with_capacity(entradas.len());
    let mut ignoradas = 0usize;
    for k in entradas.keys() {
        let k = k.to_ascii_lowercase();
        if k.is_empty() || k.len() > 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
            ignoradas += 1;
            continue;
        }
        let t = k.trim_start_matches('0');
        seriais.insert(if t.is_empty() {
            "0".to_owned()
        } else {
            t.to_owned()
        });
    }
    if seriais.is_empty() && ignoradas > 0 {
        return Err(invalida("nenhum número de série no formato"));
    }
    Ok(ListaRevogacaoLida { seriais, ignoradas })
}

#[derive(Debug)]
struct ListaRevogacao {
    seriais: HashSet<String>,
    obtida_em: i64,
}

/// A busca da lista em andamento (o corpo JSON cru).
pub type FuturoLista = Pin<Box<dyn Future<Output = Result<Vec<u8>, ErroClienteNativo>> + Send>>;

/// De onde vem a lista (produção: [`baixar_lista_revogacao`]; testes: uma lista local).
pub type FonteListaRevogacao = Arc<dyn Fn() -> FuturoLista + Send + Sync>;

struct Raiz {
    der: Vec<u8>,
    rotulo: &'static str,
    nao_antes: i64,
    nao_depois: i64,
}

/// Uma raiz de confiança fornecida por teste (DER, rótulo para o `emissor`, validade em s).
#[derive(Debug, Clone)]
pub struct RaizDeTeste {
    pub der: Vec<u8>,
    pub nao_antes: i64,
    pub nao_depois: i64,
}

fn pem_para_der(pem: &str) -> Vec<u8> {
    let corpo: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.trim().chars())
        .collect();
    BASE64_STD.decode(corpo).unwrap_or_default()
}

/// As duas raízes do Google fixadas nesta crate, em DER.
pub fn raizes_google_der() -> [Vec<u8>; 2] {
    [
        pem_para_der(RAIZ_GOOGLE_RSA_2022_PEM),
        pem_para_der(RAIZ_GOOGLE_EC_2025_PEM),
    ]
}

/// Verificador de produção da atestação Android (ver o topo do módulo).
pub struct VerificadorAtestacaoAndroid {
    politica: PoliticaAtestacaoAndroid,
    raizes: Vec<Raiz>,
    lista: RwLock<Option<ListaRevogacao>>,
    fonte: FonteListaRevogacao,
    baixando: tokio::sync::Mutex<()>,
    /// Quando a última busca falhou (`i64::MIN`: a última deu certo ou não houve).
    ultima_falha: AtomicI64,
    /// Entradas fora do formato na última lista instalada, ainda não registradas (B4).
    aviso_lista: AtomicUsize,
}

impl fmt::Debug for VerificadorAtestacaoAndroid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificadorAtestacaoAndroid")
            .field("politica", &self.politica)
            .finish_non_exhaustive()
    }
}

fn recusa(codigo: &str) -> ErroClienteNativo {
    ErroClienteNativo::proibido(codigo, "atestação Android recusada")
}

fn revogacao_indisponivel() -> ErroClienteNativo {
    ErroClienteNativo::novo(
        503,
        "atestacao_revogacao_indisponivel",
        "lista de revogação do Google indisponível; tente mais tarde",
        true,
    )
}

fn interno_trava() -> ErroClienteNativo {
    ErroClienteNativo::erro_interno("atestacao_trava", "trava da lista de revogação envenenada")
}

impl VerificadorAtestacaoAndroid {
    /// Produção: raízes do Google fixadas aqui e a lista de revogação baixada de
    /// [`URL_LISTA_REVOGACAO`].
    pub fn novo(politica: PoliticaAtestacaoAndroid) -> Self {
        let [rsa, ec] = raizes_google_der();
        let fonte: FonteListaRevogacao =
            Arc::new(|| -> FuturoLista { Box::pin(baixar_lista_revogacao(LISTA_PRAZO)) });
        Self {
            politica,
            raizes: vec![
                Raiz {
                    der: rsa,
                    rotulo: "google_hw_rsa_2022",
                    nao_antes: RAIZ_GOOGLE_RSA_2022_NAO_ANTES,
                    nao_depois: RAIZ_GOOGLE_RSA_2022_NAO_DEPOIS,
                },
                Raiz {
                    der: ec,
                    rotulo: "google_hw_ec_2025",
                    nao_antes: RAIZ_GOOGLE_EC_2025_NAO_ANTES,
                    nao_depois: RAIZ_GOOGLE_EC_2025_NAO_DEPOIS,
                },
            ],
            lista: RwLock::new(None),
            fonte,
            baixando: tokio::sync::Mutex::new(()),
            ultima_falha: AtomicI64::new(i64::MIN),
            aviso_lista: AtomicUsize::new(0),
        }
    }

    /// Só para testes: raízes e fonte da lista próprias. Nenhum código de produção chama isto.
    #[doc(hidden)]
    pub fn com_raizes_de_teste(
        politica: PoliticaAtestacaoAndroid,
        raizes: Vec<RaizDeTeste>,
        fonte: FonteListaRevogacao,
    ) -> Self {
        Self {
            politica,
            raizes: raizes
                .into_iter()
                .map(|r| Raiz {
                    der: r.der,
                    rotulo: "raiz_de_teste",
                    nao_antes: r.nao_antes,
                    nao_depois: r.nao_depois,
                })
                .collect(),
            lista: RwLock::new(None),
            fonte,
            baixando: tokio::sync::Mutex::new(()),
            ultima_falha: AtomicI64::new(i64::MIN),
            aviso_lista: AtomicUsize::new(0),
        }
    }

    /// A política em uso.
    pub fn politica(&self) -> &PoliticaAtestacaoAndroid {
        &self.politica
    }

    /// Troca a lista em cache pela de `json`, obtida em `agora_s`. Devolve quantas entradas valem
    /// (as fora do formato ficam de fora e vão para o registro do servidor).
    pub fn instalar_lista(&self, json: &[u8], agora_s: i64) -> Result<usize, ErroClienteNativo> {
        let ListaRevogacaoLida { seriais, ignoradas } = interpretar_lista_revogacao(json)?;
        let n = seriais.len();
        if ignoradas > 0 {
            self.aviso_lista.store(ignoradas, Ordering::Relaxed);
        }
        let mut g = self.lista.write().map_err(|_| interno_trava())?;
        *g = Some(ListaRevogacao {
            seriais,
            obtida_em: agora_s,
        });
        Ok(n)
    }

    /// Quantas entradas fora do formato a última lista instalada trouxe, uma vez só (o servidor
    /// registra; `None` quando não há nada novo a avisar).
    pub fn tomar_aviso_lista(&self) -> Option<usize> {
        match self.aviso_lista.swap(0, Ordering::Relaxed) {
            0 => None,
            n => Some(n),
        }
    }

    /// A lista em cache está ausente ou passou de [`LISTA_ATUALIZAR_APOS_S`].
    pub fn lista_precisa_atualizar(&self, agora_s: i64) -> bool {
        match self.lista.read() {
            Ok(g) => g
                .as_ref()
                .is_none_or(|l| agora_s.saturating_sub(l.obtida_em) > LISTA_ATUALIZAR_APOS_S),
            Err(_) => true,
        }
    }

    fn lista_vale(&self, agora_s: i64) -> bool {
        match self.lista.read() {
            Ok(g) => g.as_ref().is_some_and(|l| {
                l.obtida_em <= agora_s.saturating_add(300)
                    && agora_s.saturating_sub(l.obtida_em) <= LISTA_VALIDADE_MAX_S
            }),
            Err(_) => false,
        }
    }

    /// Uma busca falhou há menos de [`PAUSA_APOS_FALHA_S`].
    fn em_pausa(&self, agora_s: i64) -> bool {
        let f = self.ultima_falha.load(Ordering::Relaxed);
        f != i64::MIN && (0..PAUSA_APOS_FALHA_S).contains(&agora_s.saturating_sub(f))
    }

    /// O cache serve (até [`LISTA_VALIDADE_MAX_S`]) ou `503` (falha fechada).
    fn cache_ou_indisponivel(&self, agora_s: i64) -> Result<(), ErroClienteNativo> {
        if self.lista_vale(agora_s) {
            Ok(())
        } else {
            Err(revogacao_indisponivel())
        }
    }

    /// Garante lista de revogação utilizável antes de registrar atestação: busca de novo se a do
    /// cache passou de [`LISTA_ATUALIZAR_APOS_S`] (uma busca por vez). Se a busca falhar, segue com
    /// o cache enquanto ele tiver até [`LISTA_VALIDADE_MAX_S`]; sem isso,
    /// `503 atestacao_revogacao_indisponivel` (falha fechada).
    ///
    /// B2 (parecer R1): depois de uma falha, por [`PAUSA_APOS_FALHA_S`] ninguém busca de novo (o
    /// cache serve, ou o `503` sai na hora). Com cache válido, quem chega durante uma busca usa o
    /// cache em vez de esperar; sem cache, espera a busca em andamento e não começa outra se ela
    /// falhou.
    pub async fn garantir_lista_revogacao(&self, agora_s: i64) -> Result<(), ErroClienteNativo> {
        if !self.lista_precisa_atualizar(agora_s) {
            return Ok(());
        }
        if self.em_pausa(agora_s) {
            return self.cache_ou_indisponivel(agora_s);
        }
        let _vez = match self.baixando.try_lock() {
            Ok(vez) => vez,
            Err(_) if self.lista_vale(agora_s) => return Ok(()),
            Err(_) => self.baixando.lock().await,
        };
        if !self.lista_precisa_atualizar(agora_s) {
            return Ok(());
        }
        if self.em_pausa(agora_s) {
            return self.cache_ou_indisponivel(agora_s);
        }
        let baixada = match tokio::time::timeout(LISTA_PRAZO, (self.fonte)()).await {
            Ok(Ok(b)) => self.instalar_lista(&b, agora_s).map(|_| ()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(revogacao_indisponivel()),
        };
        match baixada {
            Ok(()) => {
                self.ultima_falha.store(i64::MIN, Ordering::Relaxed);
                Ok(())
            }
            Err(_) => {
                self.ultima_falha.store(agora_s, Ordering::Relaxed);
                self.cache_ou_indisponivel(agora_s)
            }
        }
    }

    fn algum_revogado(&self, seriais: &[String], agora_s: i64) -> Result<bool, ErroClienteNativo> {
        let g = self.lista.read().map_err(|_| interno_trava())?;
        let Some(l) = g.as_ref() else {
            return Err(revogacao_indisponivel());
        };
        if l.obtida_em > agora_s.saturating_add(300)
            || agora_s.saturating_sub(l.obtida_em) > LISTA_VALIDADE_MAX_S
        {
            return Err(revogacao_indisponivel());
        }
        Ok(seriais.iter().any(|s| l.seriais.contains(s)))
    }

    /// Confere a cadeia até uma raiz válida em `agora_s`; devolve o rótulo e o fim da validade da
    /// raiz.
    fn conferir_cadeia(
        &self,
        cadeia: &[&[u8]],
        agora_s: i64,
    ) -> Result<(&'static str, i64), ErroClienteNativo> {
        let (folha, resto) = cadeia
            .split_first()
            .ok_or_else(|| recusa("cadeia_invalida"))?;
        let raizes_vigentes: Vec<&Raiz> = self
            .raizes
            .iter()
            .filter(|r| r.nao_antes <= agora_s && agora_s < r.nao_depois)
            .collect();
        let ancoras_der: Vec<CertificateDer<'_>> = raizes_vigentes
            .iter()
            .map(|r| CertificateDer::from(r.der.as_slice()))
            .collect();
        let mut ancoras = Vec::with_capacity(ancoras_der.len());
        for a in &ancoras_der {
            ancoras.push(webpki::anchor_from_trusted_cert(a).map_err(|_| {
                ErroClienteNativo::erro_interno("atestacao_raiz", "raiz fixada inválida")
            })?);
        }
        if ancoras.is_empty() {
            return Err(recusa("raiz_fora_da_validade"));
        }
        // A cópia da raiz que vem no fim da cadeia não entra como intermediário.
        let intermediarios: Vec<CertificateDer<'_>> = resto
            .iter()
            .filter(|c| !self.raizes.iter().any(|r| r.der.as_slice() == **c))
            .map(|c| CertificateDer::from(*c))
            .collect();
        let folha_der = CertificateDer::from(*folha);
        let ee =
            webpki::EndEntityCert::try_from(&folha_der).map_err(|_| recusa("cadeia_invalida"))?;
        let agora =
            UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(agora_s).unwrap_or(0)));
        let caminho = ee
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &ancoras,
                &intermediarios,
                agora,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(|_| recusa("cadeia_nao_confere"))?;
        let ancora = caminho.anchor();
        for (r, a) in raizes_vigentes.iter().zip(&ancoras) {
            if a.subject.as_ref() == ancora.subject.as_ref()
                && a.subject_public_key_info.as_ref() == ancora.subject_public_key_info.as_ref()
            {
                return Ok((r.rotulo, r.nao_depois));
            }
        }
        Err(recusa("cadeia_nao_confere"))
    }

    fn conferir_politica(
        &self,
        kd: &KeyDescription<'_>,
        vinculo: &[u8; 32],
    ) -> Result<ProtecaoChave, ErroClienteNativo> {
        if kd.versao < 2 {
            return Err(recusa("atestacao_versao_antiga"));
        }
        let protecao = match (kd.nivel_atestacao, kd.nivel_keymint) {
            (NIVEL_STRONGBOX, NIVEL_STRONGBOX) => ProtecaoChave::Strongbox,
            (NIVEL_TEE, NIVEL_TEE) => ProtecaoChave::Tee,
            _ => return Err(recusa("nivel_seguranca_insuficiente")),
        };
        if !igual_tempo_constante(kd.desafio, vinculo) {
            return Err(recusa("desafio_divergente"));
        }
        let hw = &kd.hardware;
        let tem = |v: &Option<Vec<u64>>, x: u64| v.as_ref().is_some_and(|v| v.contains(&x));
        if !tem(&hw.purpose, PURPOSE_SIGN)
            || hw.algorithm != Some(ALGORITHM_EC)
            // `ecCurve` é o normal; Keymaster antigo pode trazer só `keySize` 256.
            || !hw
                .ec_curve
                .map_or(hw.key_size == Some(256), |c| c == EC_CURVE_P_256)
            || !tem(&hw.digest, DIGEST_SHA_2_256)
            || hw.origin != Some(ORIGIN_GENERATED)
        {
            return Err(recusa("chave_fora_da_politica"));
        }
        if hw.no_auth_required
            || kd.software.no_auth_required
            // B1 (parecer R1): só biometria (`BIOMETRIC_STRONG`), como a casca gera a chave. `3`
            // (PIN ou biometria) e `1` (só PIN) são recusados: a política é biometria a cada uso.
            || hw.user_auth_type != Some(USER_AUTH_BIOMETRIA)
            || hw.auth_timeout.is_some_and(|t| t != 0)
            || kd.software.auth_timeout.is_some_and(|t| t != 0)
        {
            return Err(recusa("chave_sem_biometria_por_uso"));
        }
        if self.politica.exigir_boot_verificado && hw.root_of_trust != Some((true, BOOT_VERIFIED)) {
            return Err(recusa("boot_nao_verificado"));
        }
        let bruto = kd
            .software
            .application_id
            .or(hw.application_id)
            .ok_or_else(|| recusa("aplicativo_nao_aceito"))?;
        let (pacotes, digests) =
            ler_application_id(bruto).ok_or_else(|| recusa("aplicativo_nao_aceito"))?;
        let pacote_ok = pacotes.iter().any(|p| {
            self.politica
                .pacotes
                .iter()
                .any(|aceito| aceito.as_bytes() == *p)
        });
        let digest_ok = digests.iter().any(|d| {
            self.politica
                .digests_assinatura_sha256
                .iter()
                .any(|aceito| igual_tempo_constante(aceito, d))
        });
        if !pacote_ok || !digest_ok {
            return Err(recusa("aplicativo_nao_aceito"));
        }
        Ok(protecao)
    }
}

impl VerificadorAtestacaoAparelho for VerificadorAtestacaoAndroid {
    fn verificar_atestacao(
        &self,
        pedido: &PedidoVerificacaoAtestacao<'_>,
    ) -> Result<AtestacaoVerificada, ErroClienteNativo> {
        if pedido.formato != FormatoAtestacao::AndroidKeyAttestation
            || pedido.plataforma != PlataformaCliente::Android
        {
            return Err(recusa("formato_sem_verificador"));
        }
        if !self.politica.configurada() {
            return Err(recusa("atestacao_android_nao_configurada"));
        }
        if pedido.algoritmo != AlgoritmoChaveAparelho::P256 {
            return Err(recusa("algoritmo_nao_aceito"));
        }
        let chave = b64url_decodificar(pedido.chave_publica_b64url.trim())
            .filter(|c| c.len() == 65 && c.first() == Some(&0x04))
            .ok_or_else(|| recusa("chave_publica_invalida"))?;
        let cadeia =
            decodificar_cadeia(pedido.atestacao).ok_or_else(|| recusa("cadeia_invalida"))?;
        let mut lidos = Vec::with_capacity(cadeia.len());
        for c in &cadeia {
            lidos.push(ler_certificado(c).ok_or_else(|| recusa("cadeia_invalida"))?);
        }
        let (emissor, raiz_nao_depois) = self.conferir_cadeia(&cadeia, pedido.agora_s)?;
        let seriais: Vec<String> = lidos.iter().map(|c| c.serial.clone()).collect();
        if self.algum_revogado(&seriais, pedido.agora_s)? {
            return Err(recusa("certificado_revogado"));
        }
        let (folha, resto) = lidos
            .split_first()
            .ok_or_else(|| recusa("cadeia_invalida"))?;
        if resto.iter().any(|c| c.key_description.is_some()) {
            return Err(recusa("extensao_fora_da_folha"));
        }
        let kd = folha
            .key_description
            .and_then(ler_key_description)
            .ok_or_else(|| recusa("extensao_ausente"))?;
        let protecao = self.conferir_politica(&kd, &pedido.vinculo_sha256)?;
        let ponto = folha.ponto_p256.ok_or_else(|| recusa("chave_divergente"))?;
        if !igual_tempo_constante(ponto, &chave) {
            return Err(recusa("chave_divergente"));
        }
        // M1 (parecer R1): a atestação não vale além do menor `notAfter` da cadeia (folha e
        // intermediários; a cópia da raiz fixada que vier no fim não conta) nem da raiz. Os
        // intermediários do RKP vivem dias ou semanas: é isso que prende a atestação a uma cadeia
        // que ainda vale. O servidor ainda limita a `VALIDADE_MAX_ATESTACAO_ANDROID_S`.
        let valida_ate = cadeia
            .iter()
            .zip(&lidos)
            .filter(|(der, _)| !self.raizes.iter().any(|r| r.der.as_slice() == **der))
            .map(|(_, c)| c.nao_depois)
            .fold(raiz_nao_depois, i64::min);
        Ok(AtestacaoVerificada {
            protecao,
            exige_verificacao_usuario: true,
            emissor: emissor.to_owned(),
            valida_ate: Some(valida_ate),
            seriais_cadeia: seriais,
        })
    }

    fn verificar_assercao(
        &self,
        pedido: &PedidoVerificacaoAssercao<'_>,
    ) -> Result<AssercaoVerificada, ErroClienteNativo> {
        let r = pedido.registro;
        if r.formato != FormatoAtestacao::AndroidKeyAttestation
            || r.algoritmo != AlgoritmoChaveAparelho::P256
            || !r.exige_verificacao_usuario
        {
            return Err(recusa("formato_sem_verificador"));
        }
        if !super::verificadores::verificar_p256_rs_s_baixo(
            &r.chave_publica_b64url,
            pedido.mensagem,
            pedido.assercao,
        ) {
            return Err(recusa("assinatura_invalida"));
        }
        // A política atestada exige biometria forte a cada uso (sem janela): a assinatura só
        // existe se o usuário se verificou.
        Ok(AssercaoVerificada {
            verificacao_usuario: true,
            contador: None,
        })
    }

    /// M1(b): a cadeia gravada no registro contra a lista em cache. Linha Android sem séries
    /// (gravada antes da coluna) não confirma: o aparelho atesta de novo. Série revogada: `403
    /// atestacao_ausente`. Sem lista utilizável: `503` (o servidor busca antes, como no registro).
    fn conferir_revogacao_no_uso(
        &self,
        registro: &AtestacaoRegistrada,
        agora_s: i64,
    ) -> Result<(), ErroClienteNativo> {
        if registro.formato != FormatoAtestacao::AndroidKeyAttestation {
            return Ok(());
        }
        let ausente = || {
            ErroClienteNativo::proibido(
                "atestacao_ausente",
                "a atestação deste aparelho não vale mais; atestar de novo ou usar a Passkey",
            )
        };
        if registro.seriais_cadeia.is_empty() {
            return Err(ausente());
        }
        if self.algum_revogado(&registro.seriais_cadeia, agora_s)? {
            return Err(ausente());
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ busca da lista

fn falha_busca(m: impl fmt::Display) -> ErroClienteNativo {
    ErroClienteNativo::novo(
        503,
        "atestacao_revogacao_indisponivel",
        format!("falha ao buscar a lista de revogação do Google: {m}"),
        true,
    )
}

/// Busca a lista de revogação em [`URL_LISTA_REVOGACAO`] (HTTPS, guarda SSRF, raízes do sistema,
/// corpo até [`LISTA_MAX_BYTES`]), tudo dentro de `prazo`.
pub async fn baixar_lista_revogacao(prazo: Duration) -> Result<Vec<u8>, ErroClienteNativo> {
    tokio::time::timeout(prazo, baixar_lista_revogacao_sem_prazo(prazo))
        .await
        .map_err(|_| falha_busca("prazo esgotado"))?
}

async fn baixar_lista_revogacao_sem_prazo(prazo: Duration) -> Result<Vec<u8>, ErroClienteNativo> {
    let destino = nucleo_fundacao::ssrf::resolver_e_validar_url(URL_LISTA_REVOGACAO)
        .await
        .map_err(falha_busca)?;
    let tcp = nucleo_fundacao::ssrf::conectar_tcp_pinado(&destino, prazo)
        .await
        .map_err(falha_busca)?;
    let tls = construir_tls_config(None, vec![b"http/1.1".to_vec()])?;
    let nome = ServerName::try_from(HOST_LISTA_REVOGACAO.to_owned()).map_err(falha_busca)?;
    let tls_stream = TlsConnector::from(Arc::new(tls))
        .connect(nome, tcp)
        .await
        .map_err(falha_busca)?;
    let (mut envio, conexao) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .map_err(falha_busca)?;
    let tarefa = tokio::spawn(async move {
        let _ = conexao.await;
    });
    let pedido = Request::builder()
        .method(Method::GET)
        .uri(CAMINHO_LISTA_REVOGACAO)
        .header("host", HOST_LISTA_REVOGACAO)
        .header("accept", "application/json")
        .header("connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(falha_busca)?;
    let resultado = async {
        let resp = envio.send_request(pedido).await.map_err(falha_busca)?;
        if resp.status() != http::StatusCode::OK {
            return Err(falha_busca(format!("HTTP {}", resp.status().as_u16())));
        }
        let corpo = Limited::new(resp.into_body(), LISTA_MAX_BYTES)
            .collect()
            .await
            .map_err(falha_busca)?
            .to_bytes();
        Ok(corpo.to_vec())
    }
    .await;
    drop(envio);
    tarefa.abort();
    resultado
}

#[cfg(test)]
mod testes {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn raizes_fixadas_batem_com_o_sha256_publicado() {
        let [rsa, ec] = raizes_google_der();
        let hex = |b: &[u8]| -> String {
            Sha256::digest(b)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect()
        };
        assert_eq!(hex(&rsa), RAIZ_GOOGLE_RSA_2022_SHA256);
        assert_eq!(hex(&ec), RAIZ_GOOGLE_EC_2025_SHA256);
        for d in [&rsa, &ec] {
            let c = CertificateDer::from(d.as_slice());
            assert!(webpki::anchor_from_trusted_cert(&c).is_ok());
        }
    }

    #[test]
    fn leitor_der_recusa_forma_indefinida_e_comprimento_nao_minimo() {
        assert!(ler_tlv(&[0x30, 0x80, 0x00, 0x00]).is_none());
        assert!(ler_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none());
        assert!(ler_tlv(&[0x04, 0x03, 1, 2]).is_none());
        assert!(ler_tlv(&[0xBF, 0x80, 0x05, 0x00]).is_none());
        let (t, r) = ler_tlv(&[0xBF, 0x85, 0x45, 0x02, 0x05, 0x00]).unwrap_or((
            Tlv {
                classe: 0,
                construida: false,
                tag: 0,
                conteudo: &[],
            },
            &[1],
        ));
        assert_eq!((t.classe, t.construida, t.tag, r.len()), (2, true, 709, 0));
    }

    #[test]
    fn serial_normalizado_como_a_lista_do_google() {
        assert_eq!(serial_normalizado(&[0x00, 0x0a, 0xbc]), "abc");
        assert_eq!(serial_normalizado(&[0x00]), "0");
        assert_eq!(serial_normalizado(&[0xF1, 0xC1]), "f1c1");
    }

    fn tempo(tag: u32, txt: &str) -> Option<i64> {
        ler_tempo_x509(&Tlv {
            classe: UNIVERSAL,
            construida: false,
            tag,
            conteudo: txt.as_bytes(),
        })
    }

    #[test]
    fn tempo_x509_utc_e_generalizado() {
        assert_eq!(tempo(TAG_UTC_TIME, "700101000000Z"), Some(0));
        assert_eq!(tempo(TAG_UTC_TIME, "340101000000Z"), Some(2_019_686_400));
        assert_eq!(
            tempo(TAG_GENERALIZED_TIME, "20340101000000Z"),
            Some(2_019_686_400)
        );
        // RFC 5280: `AA` >= 50 é 19AA.
        assert_eq!(tempo(TAG_UTC_TIME, "500101000000Z"), Some(-631_152_000));
        // Ano bissexto e fim do dia.
        assert_eq!(
            tempo(TAG_GENERALIZED_TIME, "20280229235959Z"),
            Some(1_835_481_599)
        );
        // As raízes fixadas: o `notAfter` da EC bate com a constante.
        assert_eq!(
            tempo(TAG_GENERALIZED_TIME, "20350715223218Z"),
            Some(RAIZ_GOOGLE_EC_2025_NAO_DEPOIS)
        );
        for ruim in [
            "340101000000",
            "3401010000Z",
            "341301000000Z",
            "340101240000Z",
            "34010100000aZ",
            "340101000000+0000",
        ] {
            assert_eq!(tempo(TAG_UTC_TIME, ruim), None, "{ruim}");
        }
        assert_eq!(tempo(TAG_OCTET_STRING, "340101000000Z"), None);
    }

    #[test]
    fn notafter_das_raizes_fixadas_bate_com_as_constantes() {
        for (pem, fim) in [
            (RAIZ_GOOGLE_RSA_2022_PEM, RAIZ_GOOGLE_RSA_2022_NAO_DEPOIS),
            (RAIZ_GOOGLE_EC_2025_PEM, RAIZ_GOOGLE_EC_2025_NAO_DEPOIS),
        ] {
            let der = pem_para_der(pem);
            assert_eq!(ler_certificado(&der).map(|c| c.nao_depois), Some(fim));
        }
    }
}
