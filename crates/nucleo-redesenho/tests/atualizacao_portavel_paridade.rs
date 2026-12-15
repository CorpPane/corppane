#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! D2-C: o crate portável `nucleo-atualizacao` recebeu do `atualizacao_p11` as chaves
//! fixadas, o contrato do verificador, o canal e o parser do comentário confiável, e copiou
//! funções pequenas em `base`. Este teste depende dos dois lados: reprova se uma cópia divergir
//! ou se os tipos deixarem de ser os mesmos.

use nucleo_atualizacao::base as copia;
use nucleo_atualizacao::{ComentarioConfiavel, VerificadorMinisign};
use nucleo_redesenho::atualizacao_p11 as p11;
use nucleo_redesenho::atualizacao_p11::manifesto::{
    CanalAtualizacao, ChavesPublicasPinadas, TrustedCommentCanonica, VerificadorAssinaturaMinisign,
};

#[test]
fn tipos_movidos_sao_os_mesmos() {
    // Compila só se forem o mesmo tipo dos dois lados.
    let _: nucleo_atualizacao::CanalAtualizacao = CanalAtualizacao::Estavel;
    fn quer_p11(_: &dyn VerificadorAssinaturaMinisign) {}
    quer_p11(&VerificadorMinisign::novo());
    let _: Option<nucleo_atualizacao::ChavesPublicasPinadas> = None::<ChavesPublicasPinadas>;
    let _: nucleo_fundacao::Recusa = nucleo_atualizacao::Recusa::proibido("x");
}

#[test]
fn sinal_m73_igual_em_todo_code_point() {
    for cp in 0u32..=0x10FFFF {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        let s = format!("a{ch}b");
        assert_eq!(
            copia::tem_sinal_m73(&s),
            !p11::detectar_sinais_m73(&s).is_empty(),
            "U+{cp:04X}"
        );
    }
}

#[test]
fn hex_tempo_constante_e_sha256_iguais() {
    let amostras = [
        "",
        "0",
        "ab",
        "AB",
        "0123456789abcdef",
        "0123456789ABCDEF",
        "g123456789abcdef",
        "0123456789abcde",
        "é123456789abcdef",
    ];
    for a in amostras {
        for len in [0, 1, 2, 15, 16, 17, 64] {
            for min in [false, true] {
                assert_eq!(
                    copia::eh_hex_exato(a, len, min),
                    p11::eh_hex_exato(a, len, min)
                );
            }
        }
        for b in amostras {
            assert_eq!(
                copia::comparar_tempo_constante(a.as_bytes(), b.as_bytes()),
                p11::comparar_tempo_constante(a.as_bytes(), b.as_bytes())
            );
        }
        assert_eq!(
            copia::sha256_hex(a.as_bytes()),
            p11::sha256_hex(a.as_bytes())
        );
    }
}

#[test]
fn parser_do_comentario_e_o_mesmo() {
    let sha = "a".repeat(64);
    let casos = [
        format!("produto=p versao=1.0.0 versao_seq=3 canal=estavel sha256={sha}"),
        format!("produto=p versao=1.0.0 versao_seq=03 canal=estavel sha256={sha}"),
        format!("produto=p versao=1.0.0 versao_seq=3 canal=beta sha256={sha}"),
        format!("produto=p  versao=1.0.0 versao_seq=3 canal=estavel sha256={sha}"),
        format!("produto=p versao=1.0.0 versao_seq=3 canal=estavel sha256={sha} x=1"),
        format!("produto=p\u{200B} versao=1 versao_seq=3 canal=previa sha256={sha}"),
        "timestamp:1\tfile:x".to_owned(),
    ];
    for c in &casos {
        let a = TrustedCommentCanonica::parsear(c).map(|t| t.formatar());
        let b = ComentarioConfiavel::parsear(c).map(|t| t.formatar());
        assert_eq!(a, b, "{c}");
    }
}
