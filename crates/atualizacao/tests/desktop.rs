#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Peças do atualizador da casca desktop.

use nucleo_atualizacao::{
    EstadoLocalAtualizacao, MAX_ESTADO_LOCAL_BYTES, chave_pinada_de_linha_minisign,
    url_minisig_do_pacote, versao_seq_de_build,
};

#[test]
fn chave_da_linha_do_minisign_da_o_key_id_que_ele_mostra() {
    // Vetor público dos testes da minisign-verify (o `.pub` mostra o id E7620F1842B4E81F).
    let c = chave_pinada_de_linha_minisign(
        " RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n",
    )
    .unwrap();
    assert_eq!(c.key_id, "e7620f1842b4e81f");
    assert_eq!(
        c.chave_publica_b64,
        "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
    );
    for ruim in [
        "",
        "abc",
        "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7",
        "untrusted comment: x",
    ] {
        assert_eq!(
            chave_pinada_de_linha_minisign(ruim).unwrap_err().status,
            503,
            "{ruim}"
        );
    }
}

#[test]
fn versao_seq_de_build_so_inteiro_canonico() {
    assert_eq!(versao_seq_de_build(Some("42")).unwrap(), 42);
    for ruim in [
        None,
        Some(""),
        Some("0"),
        Some("07"),
        Some("-1"),
        Some("1.2"),
        Some("9999999999999999999999"),
    ] {
        assert_eq!(
            versao_seq_de_build(ruim).unwrap_err().status,
            503,
            "{ruim:?}"
        );
    }
}

#[test]
fn url_do_minisig_ao_lado_do_pacote() {
    assert_eq!(
        url_minisig_do_pacote(
            "https://atualiza.exemplo/desktop/",
            "CorpPane-1.2.0-full.nupkg"
        )
        .unwrap(),
        "https://atualiza.exemplo/desktop/CorpPane-1.2.0-full.nupkg.minisig"
    );
    for feed in [
        "http://a/x",
        "https://",
        "https://a/x?y=1",
        "https://a/x#f",
        "https://a\\b",
    ] {
        assert_eq!(
            url_minisig_do_pacote(feed, "a.nupkg").unwrap_err().status,
            503,
            "{feed}"
        );
    }
    for nome in [
        "../a.nupkg",
        "a/b.nupkg",
        "a.zip",
        ".nupkg",
        "a b.nupkg",
        "a..b.nupkg",
        "a%2f.nupkg",
    ] {
        assert_eq!(
            url_minisig_do_pacote("https://a/x", nome)
                .unwrap_err()
                .status,
            422,
            "{nome}"
        );
    }
}

#[test]
fn estado_local_nunca_desce_e_recusa_lixo() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sub/atualizacao.json");

    // Sem arquivo: começa da instalada.
    let mut e = EstadoLocalAtualizacao::carregar(&p, 5).unwrap();
    assert_eq!(e.maior_versao_seq_vista, 5);
    e.registrar_aprovada(9);
    e.registrar_aprovada(7);
    assert_eq!(e.maior_versao_seq_vista, 9);
    e.salvar_atomico(&p).unwrap();
    assert!(!p.with_extension("tmp").exists());
    assert_eq!(
        EstadoLocalAtualizacao::carregar(&p, 5)
            .unwrap()
            .maior_versao_seq_vista,
        9
    );
    // Binário instalado mais novo que o estado: vale o maior.
    assert_eq!(
        EstadoLocalAtualizacao::carregar(&p, 12)
            .unwrap()
            .maior_versao_seq_vista,
        12
    );

    for lixo in [
        b"{}".to_vec(),
        b"{\"maior_versao_seq_vista\":0}".to_vec(),
        b"{\"maior_versao_seq_vista\":3,\"x\":1}".to_vec(),
        b"nao e json".to_vec(),
        vec![b' '; MAX_ESTADO_LOCAL_BYTES as usize + 1],
    ] {
        std::fs::write(&p, &lixo).unwrap();
        assert_eq!(
            EstadoLocalAtualizacao::carregar(&p, 5).unwrap_err().status,
            500
        );
    }
}
