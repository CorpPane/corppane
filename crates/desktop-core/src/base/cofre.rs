//! Cofre de segredos persistidos em banco: AES-256-GCM com derivação por escopo
//! via HKDF-SHA256 e versionamento de chave para rotação (R13).
//!
//! Mantém abertura retrocompatível de registros legados `v1` (`SHA-256` da chave mestra)
//! para migração sem perda, sempre cifrando novos valores no formato `v2` com sal único,
//! HKDF-SHA256 e AAD amarrando versão e escopo.
//!
//! Cópia fiel de `nucleo_fundacao::cofre` para o núcleo Desktop portável (ver `base/mod.rs`);
//! o formato `v1`/`v2` é o mesmo, provado nos dois sentidos em `desktop_core_paridade.rs`.

use std::fmt;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Recusa;

const MARCA_V1: &str = "v1";
const MARCA_V2: &str = "v2";
const MIN_CHAVE_CHARS: usize = 32;
/// Mínimo de caracteres da chave-mestra (depois de `trim`).
pub const MIN_CHAVE_MESTRA_CHARS: usize = MIN_CHAVE_CHARS;

/// Recusa na subida chave-mestra curta demais, dizendo de onde veio e quantos caracteres tem
/// (nunca o valor). Sem isto o cofre nasceria inativo em silêncio.
pub fn conferir_chave_mestra(texto: &str, origem: &str) -> Result<(), Recusa> {
    let n = texto.trim().chars().count();
    if n < MIN_CHAVE_CHARS {
        return Err(Recusa::indisponivel(format!(
            "A chave-mestra do cofre em {origem} tem {n} caracteres; o mínimo é {MIN_CHAVE_CHARS}. Grave uma chave maior (por exemplo 64 caracteres hexadecimais) e suba de novo."
        )));
    }
    Ok(())
}

/// Versão de chave-mestra de um valor cifrado: `v1` (legado) → `Some(0)`; `v2:<n>:…` → `Some(n)`.
pub fn versao_do_cifrado(cifrado: &str) -> Option<u16> {
    if cifrado.starts_with("v1:") {
        return Some(0);
    }
    let mut partes = cifrado.split(':');
    match (partes.next(), partes.next()) {
        (Some(MARCA_V2), Some(v)) => v.parse::<u16>().ok(),
        _ => None,
    }
}

/// Escopo lógico ao qual um segredo cifrado em `v2` fica criptograficamente amarrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscopoCofre {
    Global,
    Time(String),
    Pessoa(String),
    Personalizado { escopo: String, id: String },
}

impl EscopoCofre {
    fn rotulo_canonico(&self) -> String {
        match self {
            Self::Global => "global:_".to_string(),
            Self::Time(id) => format!("time:{id}"),
            Self::Pessoa(id) => format!("pessoa:{id}"),
            Self::Personalizado { escopo, id } => {
                format!("pers:{}:{escopo}:{id}", escopo.len())
            }
        }
    }
}

struct ChaveMestra {
    versao: u16,
    material: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ChaveMestra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaveMestra")
            .field("versao", &self.versao)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl ChaveMestra {
    fn tentar_nova(versao: u16, bruta: &str) -> Option<Self> {
        let limpa = bruta.trim();
        if versao == 0 || limpa.chars().count() < MIN_CHAVE_CHARS {
            return None;
        }
        Some(Self {
            versao,
            material: Zeroizing::new(limpa.as_bytes().to_vec()),
        })
    }

    fn derivar_v1(&self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(self.material.as_slice());
        let mut out = Zeroizing::new([0u8; 32]);
        let mut tmp = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
        out.copy_from_slice(&*tmp);
        tmp.fill(0);
        out
    }

    fn derivar_v2(
        &self,
        sal: &[u8; 16],
        escopo: &EscopoCofre,
    ) -> Result<Zeroizing<[u8; 32]>, Recusa> {
        let hk = Hkdf::<Sha256>::new(Some(sal), self.material.as_slice());
        let info = format!(
            "nucleo-cofre:v2:kv{}:{}",
            self.versao,
            escopo.rotulo_canonico()
        );
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info.as_bytes(), okm.as_mut())
            .map_err(|_| Recusa::erro_interno("falha ao expandir chave derivada do cofre"))?;
        Ok(okm)
    }
}

pub struct Cofre {
    ativa: Option<ChaveMestra>,
    anteriores: Vec<ChaveMestra>,
}

impl fmt::Debug for Cofre {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let anteriores: Vec<u16> = self.anteriores.iter().map(|k| k.versao).collect();
        f.debug_struct("Cofre")
            .field("pronto", &self.pronto())
            .field("versao_ativa", &self.versao_ativa())
            .field("versoes_anteriores", &anteriores)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl Cofre {
    /// Cria um cofre com chave mestra única na versão 1.
    /// Se a chave (após `trim`) tiver menos de 32 caracteres, o cofre nasce inativo (`pronto() == false`).
    pub fn novo(chave_mestra: &str) -> Self {
        Self {
            ativa: ChaveMestra::tentar_nova(1, chave_mestra),
            anteriores: Vec::new(),
        }
    }

    /// Cria um cofre com versão ativa e lista opcional de chaves anteriores para rotação sem parada.
    pub fn com_rotacao(ativa: (u16, &str), anteriores: &[(u16, &str)]) -> Result<Self, Recusa> {
        let principal = ChaveMestra::tentar_nova(ativa.0, ativa.1).ok_or_else(|| {
            Recusa::indisponivel(
                "Chave mestra ativa do cofre ausente, versão inválida ou curta demais (mínimo de 32 caracteres).",
            )
        })?;
        let mut antigas = Vec::with_capacity(anteriores.len());
        for &(ver, texto) in anteriores {
            if ver == principal.versao || antigas.iter().any(|k: &ChaveMestra| k.versao == ver) {
                return Err(Recusa::entrada_invalida(format!(
                    "versão de chave mestra duplicada no cofre: {ver}"
                )));
            }
            let km = ChaveMestra::tentar_nova(ver, texto).ok_or_else(|| {
                Recusa::entrada_invalida(format!(
                    "chave anterior v{ver} do cofre inválida ou menor que 32 caracteres"
                ))
            })?;
            antigas.push(km);
        }
        Ok(Self {
            ativa: Some(principal),
            anteriores: antigas,
        })
    }

    pub fn pronto(&self) -> bool {
        self.ativa.is_some()
    }

    pub fn versao_ativa(&self) -> Option<u16> {
        self.ativa.as_ref().map(|k| k.versao)
    }

    /// Cifra um texto no escopo `Global` usando o formato `v2` (HKDF-SHA256 + AES-256-GCM).
    pub fn cifrar(&self, texto: &str) -> Result<String, Recusa> {
        self.cifrar_no_escopo(&EscopoCofre::Global, texto)
    }

    /// Cifra um texto amarrando criptograficamente a chave derivada e o AAD ao escopo e à versão ativa.
    pub fn cifrar_no_escopo(&self, escopo: &EscopoCofre, texto: &str) -> Result<String, Recusa> {
        let chave = self.ativa.as_ref().ok_or_else(|| {
            Recusa::indisponivel(
                "Chave mestra do cofre ausente ou curta demais (mínimo de 32 caracteres).",
            )
        })?;
        let mut sal = [0u8; 16];
        let mut iv = [0u8; 12];
        getrandom::fill(&mut sal)
            .map_err(|e| Recusa::erro_interno(format!("falha de entropia ao gerar sal: {e}")))?;
        getrandom::fill(&mut iv)
            .map_err(|e| Recusa::erro_interno(format!("falha de entropia ao gerar IV: {e}")))?;

        let subchave = chave.derivar_v2(&sal, escopo)?;
        let cipher = Aes256Gcm::new_from_slice(subchave.as_slice())
            .map_err(|_| Recusa::erro_interno("falha ao inicializar AES-256-GCM"))?;
        let aad = format!("{MARCA_V2}:{}:{}", chave.versao, escopo.rotulo_canonico());
        let mut corpo = Zeroizing::new(texto.as_bytes().to_vec());
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), aad.as_bytes(), corpo.as_mut())
            .map_err(|_| Recusa::erro_interno("falha ao cifrar segredo no cofre"))?;

        Ok(format!(
            "{MARCA_V2}:{}:{}:{}:{}:{}",
            chave.versao,
            URL_SAFE_NO_PAD.encode(sal),
            URL_SAFE_NO_PAD.encode(iv),
            URL_SAFE_NO_PAD.encode(tag.as_slice()),
            URL_SAFE_NO_PAD.encode(corpo.as_slice()),
        ))
    }

    /// Abre um valor cifrado no escopo `Global` (`v2`) ou legado (`v1`).
    /// Retorna `None` se o cofre estiver inativo, o formato for inválido, a chave divergir ou houver adulteração.
    pub fn abrir(&self, cifrado: &str) -> Option<String> {
        self.abrir_no_escopo(&EscopoCofre::Global, cifrado)
    }

    /// Abre um valor cifrado conferindo o escopo (em `v2`).
    /// A retrocompatibilidade `v1:` é restrita exclusivamente a `EscopoCofre::Global`
    /// para impedir downgrade em escopos isolados (`Pessoa`, `Time`, `Personalizado`).
    pub fn abrir_no_escopo(&self, escopo: &EscopoCofre, cifrado: &str) -> Option<String> {
        if !self.pronto() || cifrado.is_empty() {
            return None;
        }
        if cifrado.starts_with("v2:") {
            self.abrir_v2(escopo, cifrado)
        } else if cifrado.starts_with("v1:") {
            if matches!(escopo, EscopoCofre::Global) {
                self.abrir_v1(cifrado)
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Informa se o registro deve ser recifrado (formato legado `v1` ou versão de chave diferente da ativa).
    pub fn precisa_recifrar(&self, cifrado: &str) -> bool {
        let Some(ativa) = self.ativa.as_ref() else {
            return false;
        };
        if cifrado.starts_with("v1:") {
            return true;
        }
        let mut partes = cifrado.split(':');
        match (partes.next(), partes.next()) {
            (Some(MARCA_V2), Some(v)) => v.parse::<u16>().ok() != Some(ativa.versao),
            _ => false,
        }
    }

    /// Abre o valor e cifra de novo na versão ativa, no mesmo escopo. `Ok(None)`: já está na
    /// ativa. Erro quando não abre (chave daquela versão fora da configuração ou adulteração).
    pub fn recifrar_no_escopo(
        &self,
        escopo: &EscopoCofre,
        cifrado: &str,
    ) -> Result<Option<String>, Recusa> {
        if !self.precisa_recifrar(cifrado) {
            return Ok(None);
        }
        let aberto = Zeroizing::new(self.abrir_no_escopo(escopo, cifrado).ok_or_else(|| {
            Recusa::conflito(
                "Valor do cofre não abre com as chaves configuradas: falta a versão dele ou foi adulterado.",
            )
        })?);
        self.cifrar_no_escopo(escopo, aberto.as_str()).map(Some)
    }

    fn buscar_versao(&self, versao: u16) -> Option<&ChaveMestra> {
        if let Some(a) = self.ativa.as_ref()
            && a.versao == versao
        {
            return Some(a);
        }
        self.anteriores.iter().find(|k| k.versao == versao)
    }

    fn abrir_v2(&self, escopo: &EscopoCofre, cifrado: &str) -> Option<String> {
        let partes: Vec<&str> = cifrado.split(':').collect();
        if partes.len() != 6 || partes[0] != MARCA_V2 {
            return None;
        }
        let versao: u16 = partes[1].parse().ok()?;
        let chave = self.buscar_versao(versao)?;
        let sal_vec = URL_SAFE_NO_PAD.decode(partes[2]).ok()?;
        let sal: [u8; 16] = sal_vec.try_into().ok()?;
        let iv_vec = URL_SAFE_NO_PAD.decode(partes[3]).ok()?;
        let iv: [u8; 12] = iv_vec.try_into().ok()?;
        let tag_vec = URL_SAFE_NO_PAD.decode(partes[4]).ok()?;
        let tag_arr: [u8; 16] = tag_vec.try_into().ok()?;
        let mut corpo = Zeroizing::new(URL_SAFE_NO_PAD.decode(partes[5]).ok()?);

        let subchave = chave.derivar_v2(&sal, escopo).ok()?;
        let cipher = Aes256Gcm::new_from_slice(subchave.as_slice()).ok()?;
        let aad = format!("{MARCA_V2}:{versao}:{}", escopo.rotulo_canonico());
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&iv),
                aad.as_bytes(),
                corpo.as_mut(),
                Tag::from_slice(&tag_arr),
            )
            .ok()?;
        std::str::from_utf8(corpo.as_slice())
            .ok()
            .map(str::to_owned)
    }

    fn abrir_v1(&self, cifrado: &str) -> Option<String> {
        let partes: Vec<&str> = cifrado.split(':').collect();
        if partes.len() != 4
            || partes[0] != MARCA_V1
            || partes[1].is_empty()
            || partes[2].is_empty()
        {
            return None;
        }
        let iv_vec = URL_SAFE_NO_PAD.decode(partes[1]).ok()?;
        let iv: [u8; 12] = iv_vec.try_into().ok()?;
        let tag_vec = URL_SAFE_NO_PAD.decode(partes[2]).ok()?;
        let tag_arr: [u8; 16] = tag_vec.try_into().ok()?;
        let corpo_orig = URL_SAFE_NO_PAD.decode(partes[3]).ok()?;

        for km in self.ativa.iter().chain(self.anteriores.iter()) {
            let sub = km.derivar_v1();
            let Ok(cipher) = Aes256Gcm::new_from_slice(sub.as_slice()) else {
                continue;
            };
            let mut corpo = Zeroizing::new(corpo_orig.clone());
            if cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&iv),
                    b"",
                    corpo.as_mut(),
                    Tag::from_slice(&tag_arr),
                )
                .is_ok()
                && let Ok(texto) = std::str::from_utf8(corpo.as_slice())
            {
                return Some(texto.to_owned());
            }
        }
        None
    }
}
