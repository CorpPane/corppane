//! Identidade do nó e transcrições do aperto de mão (M-1, M-2, M-4, M-6,
//! M-67, M-68).
//!
//! O nó tem um par Ed25519 gerado na instalação; a chave privada não sai da
//! máquina (M-1) e fica em arquivo só do dono ou no cofre do sistema
//! (M-66; a gravação entra na próxima entrega). Em cada conexão o servidor
//! prova ser o do pareamento assinando a transcrição "servidor", e o nó
//! prova a própria identidade assinando a transcrição "no". As duas incluem
//! o valor exportado da sessão TLS (exportador de material de chave do TLS, RFC 5705, como o rustls documenta em `export_keying_material`), o que
//! amarra a prova àquela conexão TLS: uma assinatura não serve em outra
//! conexão nem através de um intermediário.
//!
//! Formato das transcrições: `docs/contrato.md`, seção 3.3.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Rótulo do exportador TLS (RFC 5705) e tamanho do valor exportado.
pub const ROTULO_EXPORTADOR_TLS: &[u8] = b"EXPORTER-motor-contrato";
pub const TAMANHO_EXPORTADO: usize = 32;
/// Tamanho do nonce do nó e do desafio do servidor.
pub const TAMANHO_ALEATORIO: usize = 32;

/// Qual parte assina.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Papel {
    /// O servidor, no `ola_servidor`.
    Servidor,
    /// O nó, na `prova` (também na renovação).
    No,
    /// O servidor, no `recusado` (M-68: só recusa assinada desparelha).
    Recusa,
}

impl Papel {
    fn rotulo(self) -> &'static [u8] {
        match self {
            Papel::Servidor => b"motor-contrato/servidor\0",
            Papel::No => b"motor-contrato/no\0",
            Papel::Recusa => b"motor-contrato/recusa\0",
        }
    }
}

/// Os dados que entram numa transcrição.
#[derive(Debug, Clone)]
pub struct Transcricao<'a> {
    pub exportado_tls: &'a [u8; TAMANHO_EXPORTADO],
    pub nonce_no: &'a [u8; TAMANHO_ALEATORIO],
    pub desafio: &'a [u8; TAMANHO_ALEATORIO],
    pub no: &'a str,
    pub servidor: &'a str,
    /// Servidor: a versão escolhida (0 = nenhuma). Nó: a versão em uso.
    /// Recusa: 0.
    pub versao: u16,
    /// Recusa: o código do erro. Demais: vazio.
    pub codigo: &'a str,
}

fn campo(saida: &mut Vec<u8>, bytes: &[u8]) {
    let n = u16::try_from(bytes.len()).expect("campo de transcrição com até 65535 bytes");
    saida.extend_from_slice(&n.to_be_bytes());
    saida.extend_from_slice(bytes);
}

/// Monta os bytes a assinar. Cada campo de texto vai com o tamanho em 2
/// bytes (big-endian) antes, para não haver ambiguidade de fronteira.
pub fn bytes_da_transcricao(papel: Papel, t: &Transcricao<'_>) -> Vec<u8> {
    let mut s = Vec::with_capacity(256);
    s.extend_from_slice(papel.rotulo());
    s.extend_from_slice(t.exportado_tls);
    s.extend_from_slice(t.nonce_no);
    s.extend_from_slice(t.desafio);
    campo(&mut s, t.no.as_bytes());
    campo(&mut s, t.servidor.as_bytes());
    s.extend_from_slice(&t.versao.to_be_bytes());
    campo(&mut s, t.codigo.as_bytes());
    s
}

/// Erro de identidade.
#[derive(Debug, PartialEq, Eq)]
pub enum ErroIdentidade {
    Aleatorio,
    AssinaturaInvalida,
    ChaveInvalida,
}

/// Bytes aleatórios do sistema operacional.
pub fn aleatorio<const N: usize>() -> Result<[u8; N], ErroIdentidade> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| ErroIdentidade::Aleatorio)?;
    Ok(b)
}

/// Par de chaves do nó.
pub struct ParDoNo {
    chave: SigningKey,
}

impl ParDoNo {
    /// Gera um par novo (instalação, M-1).
    pub fn gerar() -> Result<Self, ErroIdentidade> {
        let semente: [u8; 32] = aleatorio()?;
        Ok(ParDoNo {
            chave: SigningKey::from_bytes(&semente),
        })
    }

    /// Par a partir da semente guardada (M-66).
    pub fn da_semente(semente: &[u8; 32]) -> Self {
        ParDoNo {
            chave: SigningKey::from_bytes(semente),
        }
    }

    /// Assina bytes já montados (usado pelo servidor falso dos testes e
    /// pelo pareamento).
    pub fn assinar_bytes(&self, bytes: &[u8]) -> [u8; 64] {
        self.chave.sign(bytes).to_bytes()
    }

    /// Chave pública, que vai ao servidor no pareamento (M-2).
    pub fn publica(&self) -> [u8; 32] {
        self.chave.verifying_key().to_bytes()
    }

    pub fn assinar(&self, papel: Papel, t: &Transcricao<'_>) -> [u8; 64] {
        self.chave.sign(&bytes_da_transcricao(papel, t)).to_bytes()
    }
}

/// Confere uma assinatura com a chave pública guardada (do servidor, no
/// lado do nó). Usa a verificação estrita do Ed25519.
pub fn conferir(
    chave_publica: &[u8; 32],
    papel: Papel,
    t: &Transcricao<'_>,
    assinatura: &[u8; 64],
) -> Result<(), ErroIdentidade> {
    let vk = VerifyingKey::from_bytes(chave_publica).map_err(|_| ErroIdentidade::ChaveInvalida)?;
    vk.verify_strict(
        &bytes_da_transcricao(papel, t),
        &Signature::from_bytes(assinatura),
    )
    .map_err(|_| ErroIdentidade::AssinaturaInvalida)
}

/// Bytes que o servidor assina na confirmação do pareamento (contrato,
/// seção 3.2).
pub fn bytes_do_pareamento(chave_publica_no: &[u8; 32], codigo: &str) -> Vec<u8> {
    let mut b = b"motor-contrato/pareamento\0".to_vec();
    b.extend_from_slice(chave_publica_no);
    b.extend_from_slice(codigo.as_bytes());
    b
}

/// Confere uma assinatura Ed25519 estrita sobre bytes quaisquer.
pub fn conferir_bytes(
    chave_publica: &[u8; 32],
    bytes: &[u8],
    assinatura: &[u8; 64],
) -> Result<(), ErroIdentidade> {
    let vk = VerifyingKey::from_bytes(chave_publica).map_err(|_| ErroIdentidade::ChaveInvalida)?;
    vk.verify_strict(bytes, &Signature::from_bytes(assinatura))
        .map_err(|_| ErroIdentidade::AssinaturaInvalida)
}

/// Impressão da chave do nó: 16 primeiros bytes de SHA-256, em hexadecimal,
/// em grupos de 4 (contrato, seção 3.2).
pub fn impressao(chave_publica: &[u8; 32]) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(chave_publica);
    let hex: String = h[..16].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod testes {
    use super::*;

    fn dados() -> ([u8; 32], [u8; 32], [u8; 32]) {
        ([1; 32], [2; 32], [3; 32])
    }

    #[test]
    fn prova_do_servidor_confere_e_servidor_errado_nao() {
        let (exp, nonce, desafio) = dados();
        let servidor = ParDoNo::gerar().unwrap(); // mesmo tipo de chave
        let outro = ParDoNo::gerar().unwrap();
        let t = Transcricao {
            exportado_tls: &exp,
            nonce_no: &nonce,
            desafio: &desafio,
            no: "no-1",
            servidor: "srv-1",
            versao: 1,
            codigo: "",
        };
        let ass = servidor.assinar(Papel::Servidor, &t);
        assert!(conferir(&servidor.publica(), Papel::Servidor, &t, &ass).is_ok());
        // Servidor que não é o do pareamento (M-6, M-67).
        let ass_outro = outro.assinar(Papel::Servidor, &t);
        assert_eq!(
            conferir(&servidor.publica(), Papel::Servidor, &t, &ass_outro),
            Err(ErroIdentidade::AssinaturaInvalida)
        );
        // Assinatura de um papel não vale em outro.
        assert!(conferir(&servidor.publica(), Papel::No, &t, &ass).is_err());
        assert!(conferir(&servidor.publica(), Papel::Recusa, &t, &ass).is_err());
    }

    #[test]
    fn prova_amarrada_a_conexao_tls() {
        let (exp, nonce, desafio) = dados();
        let no = ParDoNo::gerar().unwrap();
        let t = Transcricao {
            exportado_tls: &exp,
            nonce_no: &nonce,
            desafio: &desafio,
            no: "no-1",
            servidor: "srv-1",
            versao: 1,
            codigo: "",
        };
        let ass = no.assinar(Papel::No, &t);
        let outra_conexao = [9u8; 32];
        let t2 = Transcricao {
            exportado_tls: &outra_conexao,
            ..t.clone()
        };
        assert!(conferir(&no.publica(), Papel::No, &t2, &ass).is_err());
        let outro_desafio = [4u8; 32];
        let t3 = Transcricao {
            desafio: &outro_desafio,
            ..t
        };
        assert!(conferir(&no.publica(), Papel::No, &t3, &ass).is_err());
    }

    #[test]
    fn fronteira_dos_campos_nao_ambigua() {
        let (exp, nonce, desafio) = dados();
        let base = Transcricao {
            exportado_tls: &exp,
            nonce_no: &nonce,
            desafio: &desafio,
            no: "ab",
            servidor: "c",
            versao: 1,
            codigo: "",
        };
        let deslocado = Transcricao {
            no: "a",
            servidor: "bc",
            ..base.clone()
        };
        assert_ne!(
            bytes_da_transcricao(Papel::No, &base),
            bytes_da_transcricao(Papel::No, &deslocado)
        );
    }
}
