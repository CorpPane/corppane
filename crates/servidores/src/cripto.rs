//! Suíte criptográfica fechada (`C13-11`), impressão digital da host key (`C13-12`/`C13-13`)
//! e custódia da chave privada em memória zerada (`C13-14`).
//!
//! Algoritmos: só `ssh-ed25519`, `ecdsa-sha2-nistp256` e `ecdsa-sha2-nistp384` (a crate `rsa`
//! não entra na árvore, Seção 14.1 #1). Cifras e MACs: só os imunes a Terrapin
//! (`CVE-2023-48795`) com ou sem `kex-strict-s-v00@openssh.com` — `aes*-gcm` e `aes*-ctr` com
//! `hmac-sha2-*` não-ETM. `chacha20-poly1305` e `*-etm` ficam fora da oferta: o caderno só os
//! admite quando o servidor também negocia `kex-strict-s`, e não oferecê-los nunca é o lado
//! seguro dessa regra sem depender de estado interno da negociação.

use std::borrow::Cow;
use std::sync::Arc;

use nucleo_fundacao::recusa::Recusa;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use russh::{Preferred, cipher, compression, kex, mac};
use ssh_key::LineEnding;
use ssh_key::private::Ed25519Keypair;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Teto do material de chave privada recebido em memória (`C13-14.2`, `importada_cofre`).
pub const MAX_CHAVE_PRIVADA_BYTES: usize = 16 * 1024;

/// Trocas de chave aceitas, na ordem da tabela `C13-11`, mais as extensões do cliente
/// (`ext-info-c` e `kex-strict-c-v00@openssh.com`, obrigatória contra Terrapin).
pub const KEX_CLIENTE: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

/// Algoritmos de host key e de autenticação aceitos.
pub const CHAVES_ACEITAS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
];

/// Cifras imunes a Terrapin com ou sem `kex-strict-s`.
pub const CIFRAS_ACEITAS: &[cipher::Name] = &[
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_128_CTR,
];

/// MACs não-ETM (os de `aes*-ctr`; as cifras GCM não usam MAC).
pub const MACS_ACEITOS: &[mac::Name] = &[mac::HMAC_SHA256, mac::HMAC_SHA512];

/// Preferências do cliente SSH: nada fora da tabela fechada é anunciado.
pub fn preferencias_cliente() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(KEX_CLIENTE),
        key: Cow::Borrowed(CHAVES_ACEITAS),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Borrowed(CIFRAS_ACEITAS),
        mac: Cow::Borrowed(MACS_ACEITOS),
        compression: Cow::Borrowed(&[compression::NONE]),
    }
}

/// `true` quando o algoritmo da chave pertence à lista fechada (`C13-11`).
pub fn algoritmo_aceito(algoritmo: &Algorithm) -> bool {
    CHAVES_ACEITAS.iter().any(|a| a == algoritmo)
}

/// Host key observada no aperto de mão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaveObservada {
    /// Nome SSH do algoritmo (`ssh-ed25519`, `ecdsa-sha2-nistp256`, ...).
    pub algoritmo: String,
    /// `SHA256:<43 base64 sem preenchimento>` (50 caracteres).
    pub impressao_sha256: String,
    /// Chave pública no formato `authorized_keys`, sem comentário.
    pub publica_openssh: String,
    /// `ed25519`, `ecdsa` ou `outro`, como devolve `testar-chave`.
    pub tipo_chave: String,
}

/// Host key pinada em `servidores_ssh` (`host_key_algoritmo`, `host_key_sha256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyPinada {
    pub algoritmo: String,
    pub sha256: String,
}

/// Impressão `SHA256:` de uma chave pública (formato OpenSSH, 50 caracteres).
pub fn impressao_sha256(chave: &PublicKey) -> String {
    chave.fingerprint(HashAlg::Sha256).to_string()
}

/// Descreve uma chave pública observada.
pub fn observar_chave(chave: &PublicKey) -> ChaveObservada {
    let algoritmo = chave.algorithm();
    let tipo_chave = match algoritmo {
        Algorithm::Ed25519 => "ed25519",
        Algorithm::Ecdsa { .. } => "ecdsa",
        _ => "outro",
    };
    let mut sem_comentario = chave.clone();
    sem_comentario.set_comment("");
    ChaveObservada {
        algoritmo: algoritmo.as_str().to_owned(),
        impressao_sha256: impressao_sha256(chave),
        publica_openssh: sem_comentario.to_openssh().unwrap_or_default(),
        tipo_chave: tipo_chave.to_owned(),
    }
}

/// Comparação em tempo constante de duas cadeias (tamanhos diferentes já divergem).
pub fn iguais_tempo_constante(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Confere a chave observada contra o pin gravado: algoritmo e impressão em tempo constante
/// (`C13-13.1`). Avalia as duas comparações sempre, sem curto-circuito.
pub fn confere_pin(pin: &HostKeyPinada, observada: &ChaveObservada) -> bool {
    let alg = iguais_tempo_constante(&pin.algoritmo, &observada.algoritmo);
    let fp = iguais_tempo_constante(&pin.sha256, &observada.impressao_sha256);
    alg & fp
}

/// `confirmar-chave` (`C13-12.3`): a impressão (e o algoritmo, se veio) enviada pela pessoa
/// precisa bater com a chave observada ao vivo; senão `409 servidor.chave_divergente`.
pub fn confirmar_impressao(
    observada: &ChaveObservada,
    impressao_enviada: &str,
    algoritmo_enviado: Option<&str>,
) -> Result<HostKeyPinada, Recusa> {
    crate::dominio::modelo::validar_host_key_sha256(impressao_enviada)?;
    let fp = iguais_tempo_constante(impressao_enviada, &observada.impressao_sha256);
    let alg = algoritmo_enviado.is_none_or(|a| iguais_tempo_constante(a, &observada.algoritmo));
    if !(fp & alg) {
        return Err(Recusa::conflito("servidor.chave_divergente"));
    }
    Ok(HostKeyPinada {
        algoritmo: observada.algoritmo.clone(),
        sha256: observada.impressao_sha256.clone(),
    })
}

/// Par Ed25519 novo para `origem_chave = gerada_cofre` (`C13-14.2`). A privada sai em OpenSSH
/// PEM dentro de `Zeroizing`, pronta para o Cofre HKDF; nada vai para disco.
pub struct ParGerado {
    pub privada_openssh: Zeroizing<String>,
    pub publica_openssh: String,
    pub impressao_sha256: String,
}

impl std::fmt::Debug for ParGerado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParGerado")
            .field("publica_openssh", &self.publica_openssh)
            .field("impressao_sha256", &self.impressao_sha256)
            .finish_non_exhaustive()
    }
}

/// Gera um par Ed25519 com semente de 32 bytes do `getrandom`, comentário `nucleo:<slug>`.
pub fn gerar_par_ed25519(slug: &str) -> Result<ParGerado, Recusa> {
    crate::dominio::modelo::validar_slug(slug)?;
    let mut semente = Zeroizing::new([0u8; 32]);
    getrandom::fill(semente.as_mut())
        .map_err(|e| Recusa::erro_interno(format!("falha ao obter entropia do sistema: {e}")))?;
    let par = Ed25519Keypair::from_seed(&semente);
    let mut privada = PrivateKey::from(par);
    privada.set_comment(format!("nucleo:{slug}"));
    let privada_openssh = privada
        .to_openssh(LineEnding::LF)
        .map_err(|_| Recusa::erro_interno("falha ao codificar a chave gerada"))?;
    let publica = privada.public_key();
    let publica_openssh = publica
        .to_openssh()
        .map_err(|_| Recusa::erro_interno("falha ao codificar a chave pública"))?;
    Ok(ParGerado {
        privada_openssh,
        publica_openssh,
        impressao_sha256: impressao_sha256(publica),
    })
}

/// Lê uma chave privada OpenSSH em memória (`cofre_existente`, `importada_cofre`), decifra com
/// a `passphrase` se vier, e recusa algoritmo fora da tabela (`422 servidor.algoritmo_inseguro`).
/// O chamador mantém `material` e `passphrase` em `Zeroizing`; a chave devolvida zera ao cair.
pub fn ler_chave_privada(material: &[u8], passphrase: Option<&[u8]>) -> Result<PrivateKey, Recusa> {
    if material.len() > MAX_CHAVE_PRIVADA_BYTES {
        return Err(Recusa::nova(413, "servidor.chave_muito_grande"));
    }
    let lida = PrivateKey::from_openssh(material)
        .map_err(|_| Recusa::nova(422, "servidor.chave_invalida"))?;
    let chave = if lida.is_encrypted() {
        let Some(senha) = passphrase else {
            return Err(Recusa::nova(422, "servidor.chave_protegida_sem_passphrase"));
        };
        lida.decrypt(senha)
            .map_err(|_| Recusa::nova(422, "servidor.passphrase_incorreta"))?
    } else {
        lida
    };
    if !algoritmo_aceito(&chave.algorithm()) {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    }
    Ok(chave)
}

/// Chave pública OpenSSH (sem comentário) de uma chave privada aceita.
pub fn publica_de(chave: &PrivateKey) -> Result<String, Recusa> {
    let mut publica = chave.public_key().clone();
    publica.set_comment("");
    publica
        .to_openssh()
        .map_err(|_| Recusa::erro_interno("falha ao codificar a chave pública"))
}

/// Chave privada em OpenSSH PEM sem `passphrase`, para recifrar no Cofre (`importada_cofre`,
/// `C13-14.2`). O texto volta em `Zeroizing`; quem chama não guarda cópia.
pub fn privada_openssh(chave: &PrivateKey) -> Result<Zeroizing<String>, Recusa> {
    if chave.is_encrypted() {
        return Err(Recusa::entrada_invalida(
            "servidor.chave_cifrada_sem_passphrase",
        ));
    }
    chave
        .to_openssh(LineEnding::LF)
        .map_err(|_| Recusa::erro_interno("falha ao codificar a chave privada"))
}

/// Embrulho de autenticação do `russh` (o `Arc` cai logo depois do `ssh-userauth`).
pub fn para_autenticacao(chave: PrivateKey) -> russh::keys::PrivateKeyWithHashAlg {
    russh::keys::PrivateKeyWithHashAlg::new(Arc::new(chave), None)
}
