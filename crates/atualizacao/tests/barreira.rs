#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Barreira da atualização (`D1-A`): Minisign contra as 2 chaves fixadas e `versao_seq`.
//!
//! As assinaturas geradas aqui usam chaves de **teste**, de semente fixa e pública neste arquivo
//! (não são chaves de release). O vetor `PUB_MINISIGN`/`SIG_*` é o vetor público dos testes da
//! própria `minisign-verify` (MIT), feito pela ferramenta `minisign` real sobre o texto `test`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};
use nucleo_atualizacao::base::sha256_hex;
use nucleo_atualizacao::{
    CanalAtualizacao, ChavePublicaMinisignPinada, ChavesPublicasPinadas, ComentarioConfiavel,
    DecisaoPacote, EsperadoPacote, VerificadorAssinaturaMinisign, VerificadorMinisign,
    aprovar_pacote,
};

const PUB_MINISIGN: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
const SIG_PRE_HASH: &str = "untrusted comment: signature from minisign secret key
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=
trusted comment: timestamp:1556193335\tfile:test
y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==";
const SIG_LEGADO: &str = "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";

struct ChaveTeste {
    sk: SigningKey,
    id: [u8; 8],
}

impl ChaveTeste {
    fn nova(semente: u8, id: u64) -> Self {
        Self {
            sk: SigningKey::from_bytes(&[semente; 32]),
            id: id.to_le_bytes(),
        }
    }

    fn pinada(&self) -> ChavePublicaMinisignPinada {
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.sk.verifying_key().to_bytes());
        ChavePublicaMinisignPinada {
            key_id: format!("{:016x}", u64::from_le_bytes(self.id)),
            chave_publica_b64: STANDARD.encode(b),
        }
    }

    fn assinar(&self, msg: &[u8], tc: &str, pre_hash: bool) -> String {
        let (alg, dados): (&[u8], Vec<u8>) = if pre_hash {
            (b"ED", Blake2b512::digest(msg).to_vec())
        } else {
            (b"Ed", msg.to_vec())
        };
        let sig = self.sk.sign(&dados).to_bytes();
        let mut l1 = alg.to_vec();
        l1.extend_from_slice(&self.id);
        l1.extend_from_slice(&sig);
        let mut g = sig.to_vec();
        g.extend_from_slice(tc.as_bytes());
        let global = self.sk.sign(&g).to_bytes();
        format!(
            "untrusted comment: assinatura de teste\n{}\ntrusted comment: {tc}\n{}\n",
            STANDARD.encode(l1),
            STANDARD.encode(global)
        )
    }
}

fn primaria() -> ChaveTeste {
    ChaveTeste::nova(7, 0x1122_3344_5566_7788)
}
fn rotacao() -> ChaveTeste {
    ChaveTeste::nova(9, 0x99aa_bbcc_ddee_ff00)
}
fn estranha() -> ChaveTeste {
    ChaveTeste::nova(11, 0x0102_0304_0506_0708)
}

fn par() -> ChavesPublicasPinadas {
    ChavesPublicasPinadas::novas(primaria().pinada(), rotacao().pinada()).unwrap()
}

fn tc(pacote: &[u8], seq: i64) -> String {
    ComentarioConfiavel {
        produto: "corppane-desktop".into(),
        versao: format!("1.{seq}.0"),
        versao_seq: seq,
        canal: CanalAtualizacao::Estavel,
        sha256: sha256_hex(pacote),
    }
    .formatar()
}

fn esperado(instalada: i64, maior: i64) -> EsperadoPacote<'static> {
    EsperadoPacote {
        produto: "corppane-desktop",
        canal: CanalAtualizacao::Estavel,
        versao_seq_instalada: instalada,
        maior_versao_seq_vista: maior,
    }
}

const PACOTE: &[u8] = b"pacote de teste da casca desktop";

fn aprovar(minisig: &str, e: &EsperadoPacote<'_>) -> Result<DecisaoPacote, (u16, String)> {
    aprovar_pacote(PACOTE, minisig, &par(), &VerificadorMinisign::novo(), e)
        .map_err(|r| (r.status, r.mensagem))
}

#[test]
fn vetor_publico_do_minisign_pre_hash_confere() {
    let fora = ChavePublicaMinisignPinada {
        key_id: "e7620f1842b4e81f".into(),
        chave_publica_b64: PUB_MINISIGN.into(),
    };
    let chaves = ChavesPublicasPinadas::novas(fora, primaria().pinada()).unwrap();
    let v = VerificadorMinisign::novo();
    let ok = v.verificar(b"test", SIG_PRE_HASH, &chaves).unwrap();
    assert_eq!(ok.key_id, "e7620f1842b4e81f");
    assert_eq!(ok.trusted_comment, "timestamp:1556193335\tfile:test");
    assert!(v.verificar(b"Test", SIG_PRE_HASH, &chaves).is_err());

    // Legado só quando pedido.
    let r = v.verificar(b"test", SIG_LEGADO, &chaves).unwrap_err();
    assert!(r.mensagem.contains("legada"), "{}", r.mensagem);
    assert!(
        VerificadorMinisign::aceitando_legado()
            .verificar(b"test", SIG_LEGADO, &chaves)
            .is_ok()
    );
}

#[test]
fn versao_nova_assinada_pela_primaria_ou_pela_rotacao_passa() {
    for chave in [primaria(), rotacao()] {
        let sig = chave.assinar(PACOTE, &tc(PACOTE, 5), true);
        let DecisaoPacote::Instalar(ok) = aprovar(&sig, &esperado(4, 4)).unwrap() else {
            panic!("deveria instalar");
        };
        assert_eq!(ok.versao_seq, 5);
        assert_eq!(ok.versao, "1.5.0");
        assert_eq!(ok.key_id, chave.pinada().key_id);
        assert_eq!(ok.sha256, sha256_hex(PACOTE));
    }
}

#[test]
fn mesma_versao_nao_instala_nem_e_downgrade() {
    let sig = primaria().assinar(PACOTE, &tc(PACOTE, 4), true);
    assert_eq!(
        aprovar(&sig, &esperado(4, 4)).unwrap(),
        DecisaoPacote::JaInstalado
    );
    // Depois de um rollback de 6 para 4, a 4 reapresentada continua "já instalada".
    assert_eq!(
        aprovar(&sig, &esperado(4, 6)).unwrap(),
        DecisaoPacote::JaInstalado
    );
}

#[test]
fn downgrade_e_volta_abaixo_da_maior_vista_sao_recusados() {
    let sig3 = primaria().assinar(PACOTE, &tc(PACOTE, 3), true);
    let (st, msg) = aprovar(&sig3, &esperado(4, 4)).unwrap_err();
    assert_eq!(st, 409);
    assert!(msg.starts_with("atualizacao.downgrade_recusado"), "{msg}");

    let sig5 = primaria().assinar(PACOTE, &tc(PACOTE, 5), true);
    assert_eq!(aprovar(&sig5, &esperado(4, 6)).unwrap_err().0, 409);
    let sig6 = primaria().assinar(PACOTE, &tc(PACOTE, 6), true);
    assert!(matches!(
        aprovar(&sig6, &esperado(4, 6)).unwrap(),
        DecisaoPacote::Instalar(_)
    ));
}

#[test]
fn pacote_comentario_produto_canal_e_chave_errados_sao_422() {
    let p = primaria();
    // Pacote trocado depois de assinado.
    let sig = p.assinar(PACOTE, &tc(PACOTE, 5), true);
    let r = aprovar_pacote(
        b"outro",
        &sig,
        &par(),
        &VerificadorMinisign::novo(),
        &esperado(4, 4),
    );
    assert_eq!(r.unwrap_err().status, 422);

    // Comentário com sha256 de outro pacote, assinado de verdade.
    let sig = p.assinar(PACOTE, &tc(b"outro", 5), true);
    let (st, msg) = aprovar(&sig, &esperado(4, 4)).unwrap_err();
    assert_eq!(st, 422);
    assert!(msg.contains("sha256"), "{msg}");

    // Produto e canal de outro.
    let outro = tc(PACOTE, 5).replace("corppane-desktop", "outro-produto");
    assert_eq!(
        aprovar(&p.assinar(PACOTE, &outro, true), &esperado(4, 4))
            .unwrap_err()
            .0,
        422
    );
    let previa = tc(PACOTE, 5).replace("canal=estavel", "canal=previa");
    assert_eq!(
        aprovar(&p.assinar(PACOTE, &previa, true), &esperado(4, 4))
            .unwrap_err()
            .0,
        422
    );

    // Comentário fora do canônico (o padrão do minisign, com timestamp).
    let livre = p.assinar(PACOTE, "timestamp:1\tfile:x", true);
    assert_eq!(aprovar(&livre, &esperado(4, 4)).unwrap_err().0, 422);

    // Chave de fora das 2 fixadas.
    let (st, msg) = aprovar(
        &estranha().assinar(PACOTE, &tc(PACOTE, 5), true),
        &esperado(4, 4),
    )
    .unwrap_err();
    assert_eq!(st, 422);
    assert!(msg.contains("fora das 2"), "{msg}");

    // Legado recusado por padrão.
    assert_eq!(
        aprovar(&p.assinar(PACOTE, &tc(PACOTE, 5), false), &esperado(4, 4))
            .unwrap_err()
            .0,
        422
    );
}

#[test]
fn comentario_confiavel_adulterado_quebra_a_assinatura_global() {
    let sig = primaria().assinar(PACOTE, &tc(PACOTE, 5), true);
    let adulterada = sig
        .replace("versao_seq=5", "versao_seq=9")
        .replace("1.5.0", "1.9.0");
    assert_ne!(sig, adulterada);
    assert_eq!(aprovar(&adulterada, &esperado(4, 4)).unwrap_err().0, 422);
}

#[test]
fn forma_do_minisig_e_estrita() {
    let sig = primaria().assinar(PACOTE, &tc(PACOTE, 5), true);
    let e = esperado(4, 4);
    // CRLF é aceito; sem quebra final também.
    assert!(aprovar(&sig.replace('\n', "\r\n"), &e).is_ok());
    assert!(aprovar(sig.trim_end(), &e).is_ok());
    // Linha a mais, \r solto, primeira linha trocada, tamanho.
    assert_eq!(aprovar(&format!("{sig}lixo\n"), &e).unwrap_err().0, 422);
    assert_eq!(
        aprovar(&sig.replacen('\n', "\r", 1), &e).unwrap_err().0,
        422
    );
    assert_eq!(
        aprovar(&sig.replacen("untrusted comment: ", "comment: ", 1), &e)
            .unwrap_err()
            .0,
        422
    );
    assert_eq!(
        aprovar(&format!("{sig}{}", " ".repeat(5000)), &e)
            .unwrap_err()
            .0,
        422
    );
    assert_eq!(aprovar("", &e).unwrap_err().0, 422);
}

#[test]
fn estado_local_incoerente_e_500() {
    let sig = primaria().assinar(PACOTE, &tc(PACOTE, 5), true);
    assert_eq!(aprovar(&sig, &esperado(0, 0)).unwrap_err().0, 500);
    assert_eq!(aprovar(&sig, &esperado(4, 3)).unwrap_err().0, 500);
}
