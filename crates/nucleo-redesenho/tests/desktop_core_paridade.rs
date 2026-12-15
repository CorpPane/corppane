//! D2-C fatia 2: o `desktop_core` virou o crate portável `nucleo-desktop-core`, com
//! cópias fiéis em `base` do que ele usava de `nucleo-subir`, `nucleo-fundacao`,
//! `nucleo-agenda` e `nucleo-arquivos-eventos`. Este teste depende dos dois lados e reprova se
//! uma cópia divergir do original, além de conferir o reexport e o `para_recusa`.

use std::fs;

use nucleo_desktop_core::base as copia;
use nucleo_redesenho::desktop_core::{self, ErroDesktop};

type Res = Result<(), Box<dyn std::error::Error>>;

/// Entradas de bytes variadas: vazio, cada tamanho de cauda do base64, faixa inteira de bytes.
fn amostras_bytes() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..70usize)
        .map(|n| (0..n).map(|i| (i * 37 + n * 11) as u8).collect())
        .collect();
    v.push((0u8..=255).collect());
    v.push(vec![0xff; 33]);
    v
}

fn amostras_texto() -> Vec<String> {
    let mut v: Vec<String> = [
        "",
        "abc",
        "A-_b",
        "AAA=",
        "QUJD",
        "QUI",
        "QUJ",
        "Q",
        "////",
        "a b",
        "üñí",
        "texto\u{202E}invertido",
        "zero\u{200B}largura",
        "bom\u{FEFF}",
        "tab\tlinha\nok",
        "ctrl\u{0007}",
        "c1\u{0085}",
        "del\u{007F}",
        "tag\u{E0041}",
        "arabe\u{061C}",
        "isolado\u{2066}x\u{2069}",
        "tudo\u{202A}\u{200D}\u{0001}",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    for b in amostras_bytes() {
        v.push(copia::codificar_base64url_sem_padding(&b));
    }
    v
}

#[test]
fn reexport_mantem_caminhos_e_submodulos() -> Res {
    assert_eq!(
        desktop_core::ATALHO_GLOBAL_CAIXA,
        nucleo_desktop_core::ATALHO_GLOBAL_CAIXA
    );
    assert_eq!(
        desktop_core::atalhos::ATALHO_GLOBAL_POR_TI,
        nucleo_desktop_core::atalhos::ATALHO_GLOBAL_POR_TI
    );
    let permitido = desktop_core::guarda_partida::verificar_guarda_partida(
        &["orquestrador-desktop"],
        &[("LANG", "pt_BR.UTF-8")],
    );
    assert!(permitido.is_ok());
    let barrado = desktop_core::verificar_guarda_partida(
        &["orquestrador-desktop", "--remote-debugging-port=9222"],
        &[("LANG", "pt_BR.UTF-8")],
    );
    assert!(barrado.is_err());
    Ok(())
}

#[test]
fn para_recusa_igual_ao_de_antes() {
    let erro = ErroDesktop::proibido("dnd.x", "negado").com_regra("D-12");
    let recusa = erro.para_recusa();
    assert_eq!(recusa.status, 403);
    assert_eq!(recusa.mensagem, "dnd.x: negado");
}

#[test]
fn recusa_e_o_mesmo_tipo_da_fundacao() {
    // Compila só se os dois caminhos forem o mesmo tipo (crate `nucleo-recusa`).
    let da_copia: nucleo_fundacao::Recusa = copia::Recusa::proibido("c");
    let do_erro: nucleo_fundacao::Recusa = ErroDesktop::proibido("dnd.x", "negado").into();
    assert_eq!(da_copia, nucleo_fundacao::recusa::Recusa::proibido("c"));
    assert_eq!(do_erro.mensagem, "dnd.x: negado");
}

#[test]
fn codificacoes_e_comparacao_iguais_ao_subir() {
    use nucleo_subir::c4 as orig;
    for b in amostras_bytes() {
        assert_eq!(orig::codificar_hex(&b), copia::codificar_hex(&b));
        assert_eq!(orig::sha256_hex(&b), copia::sha256_hex(&b));
        assert_eq!(
            orig::codificar_base64url_sem_padding(&b),
            copia::codificar_base64url_sem_padding(&b)
        );
        let outro: Vec<u8> = b.iter().map(|x| x ^ 1).collect();
        assert_eq!(
            orig::igual_tempo_constante(&b, &outro),
            copia::igual_tempo_constante(&b, &outro)
        );
        assert_eq!(
            orig::igual_tempo_constante(&b, &b),
            copia::igual_tempo_constante(&b, &b)
        );
        assert_eq!(
            orig::igual_tempo_constante(&b, &b[..b.len() / 2]),
            copia::igual_tempo_constante(&b, &b[..b.len() / 2])
        );
    }
    for s in amostras_texto() {
        assert_eq!(
            orig::decodificar_base64url_sem_padding(&s),
            copia::decodificar_base64url_sem_padding(&s),
            "{s:?}"
        );
    }
    let o = orig::SegredoTexto::novo("segredo".to_string());
    let c = copia::SegredoTexto::novo("segredo".to_string());
    assert_eq!(o.expor(), c.expor());
    assert_eq!((o.len(), o.is_empty()), (c.len(), c.is_empty()));
    assert_eq!(format!("{o:?}"), format!("{c:?}"));
}

#[test]
fn parametros_proibidos_iguais_ao_subir() {
    assert_eq!(
        nucleo_subir::c4::dominios_e_proxy::PARAMETROS_PROIBIDOS,
        copia::PARAMETROS_PROIBIDOS
    );
}

#[test]
fn host_interno_igual_a_fundacao() {
    for h in [
        "",
        " ",
        "localhost",
        "LOCALHOST.",
        "a.localhost",
        "x.local",
        "y.internal",
        "z.home.arpa",
        "metadata.google.internal",
        "corppane.exemplo.com",
        "localhost.com",
        "internal",
        "127.0.0.1",
        "[::1]",
    ] {
        assert_eq!(
            nucleo_fundacao::ssrf::host_interno(h),
            copia::host_interno(h),
            "{h:?}"
        );
    }
}

#[test]
fn sinais_m73_iguais_a_agenda() {
    use nucleo_agenda::c6::redacao as orig;
    assert_eq!(orig::SINAL_M73_DIRECAO, copia::SINAL_M73_DIRECAO);
    assert_eq!(orig::SINAL_M73_LARGURA_ZERO, copia::SINAL_M73_LARGURA_ZERO);
    assert_eq!(orig::SINAL_M73_CONTROLE, copia::SINAL_M73_CONTROLE);
    for s in amostras_texto() {
        assert_eq!(
            orig::detectar_sinais_m73(&s),
            copia::detectar_sinais_m73(&s),
            "{s:?}"
        );
    }
    for u in (0u32..0x3000).chain(0xE0000..0xE0080).chain(0xFE00..0xFF00) {
        if let Some(c) = char::from_u32(u) {
            let s = format!("a{c}b");
            assert_eq!(
                orig::detectar_sinais_m73(&s),
                copia::detectar_sinais_m73(&s),
                "U+{u:04X}"
            );
        }
    }
}

#[test]
fn texto_e_arquivos_iguais_ao_arquivos_eventos() -> Res {
    use nucleo_arquivos_eventos::texto as orig;
    for b in amostras_bytes() {
        assert_eq!(orig::bytes_para_hex(&b), copia::bytes_para_hex(&b));
    }
    for n in [0usize, 1, 8, 32] {
        let o = orig::hex_aleatorio(n).map_err(|e| e.mensagem)?;
        let c = copia::hex_aleatorio(n).map_err(|e| e.mensagem)?;
        assert_eq!(o.len(), c.len());
        assert!(
            c.bytes()
                .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
        );
    }

    let dir = tempfile::tempdir()?;
    let arquivo = dir.path().join("a.json");
    fs::write(&arquivo, b"0123456789")?;
    let ausente = dir.path().join("nao-existe");
    let casos: [(&std::path::Path, usize); 5] = [
        (&arquivo, 64),
        (&arquivo, 10),
        (&arquivo, 9),
        (&ausente, 64),
        (dir.path(), 64),
    ];
    for (caminho, teto) in casos {
        let o = orig::ler_arquivo_limitado(caminho, "autosave", teto);
        let c = copia::ler_arquivo_limitado(caminho, "autosave", teto);
        match (o, c) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(a), Err(b)) => assert_eq!((a.status, a.mensagem), (b.status, b.mensagem)),
            (a, b) => {
                return Err(format!("divergiu em {caminho:?}/{teto}: {a:?} x {b:?}").into());
            }
        }
    }
    assert_eq!(
        orig::definir_permissao(&arquivo, 0o600).is_ok(),
        copia::definir_permissao(&arquivo, 0o600).is_ok()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        copia::definir_permissao(&arquivo, 0o640).map_err(|e| e.mensagem)?;
        assert_eq!(fs::metadata(&arquivo)?.permissions().mode() & 0o777, 0o640);
    }
    Ok(())
}

#[test]
fn cofre_copiado_abre_o_da_fundacao_e_vice_versa() -> Res {
    use nucleo_fundacao::{Cofre as CofreOrig, EscopoCofre as EscopoOrig};
    let chave = "chave-mestra-desktop-paridade-0123456789abcdef";
    let o = CofreOrig::novo(chave);
    let c = copia::Cofre::novo(chave);
    assert_eq!(o.pronto(), c.pronto());
    assert_eq!(o.versao_ativa(), c.versao_ativa());
    assert_eq!(
        CofreOrig::novo("curta").pronto(),
        copia::Cofre::novo("curta").pronto()
    );

    let escopos = [
        (EscopoOrig::Global, copia::EscopoCofre::Global),
        (
            EscopoOrig::Time("t1".into()),
            copia::EscopoCofre::Time("t1".into()),
        ),
        (
            EscopoOrig::Pessoa("p1".into()),
            copia::EscopoCofre::Pessoa("p1".into()),
        ),
        (
            EscopoOrig::Personalizado {
                escopo: "desktop_fila".into(),
                id: "c1".into(),
            },
            copia::EscopoCofre::Personalizado {
                escopo: "desktop_fila".into(),
                id: "c1".into(),
            },
        ),
    ];
    for (eo, ec) in &escopos {
        for texto in ["", "olá", "{\"corpo\":\"x\"}"] {
            let de_o = o.cifrar_no_escopo(eo, texto).map_err(|e| e.mensagem)?;
            let de_c = c.cifrar_no_escopo(ec, texto).map_err(|e| e.mensagem)?;
            assert_eq!(c.abrir_no_escopo(ec, &de_o).as_deref(), Some(texto));
            assert_eq!(o.abrir_no_escopo(eo, &de_c).as_deref(), Some(texto));
            assert_eq!(o.precisa_recifrar(&de_c), c.precisa_recifrar(&de_o));
        }
    }
    // Escopo trocado não abre, nos dois lados.
    let de_o = o
        .cifrar_no_escopo(&escopos[1].0, "x")
        .map_err(|e| e.mensagem)?;
    assert_eq!(c.abrir_no_escopo(&escopos[2].1, &de_o), None);

    // Rotação: cifrado na v1 abre no cofre com v2 ativa e v1 anterior, dos dois lados.
    let nova = "chave-mestra-desktop-paridade-nova-0123456789";
    let o2 = CofreOrig::com_rotacao((2, nova), &[(1, chave)]).map_err(|e| e.mensagem)?;
    let c2 = copia::Cofre::com_rotacao((2, nova), &[(1, chave)]).map_err(|e| e.mensagem)?;
    let v1_c = c.cifrar("rotacao").map_err(|e| e.mensagem)?;
    let v1_o = o.cifrar("rotacao").map_err(|e| e.mensagem)?;
    assert_eq!(o2.abrir(&v1_c).as_deref(), Some("rotacao"));
    assert_eq!(c2.abrir(&v1_o).as_deref(), Some("rotacao"));
    assert_eq!(o2.precisa_recifrar(&v1_c), c2.precisa_recifrar(&v1_o));
    Ok(())
}
