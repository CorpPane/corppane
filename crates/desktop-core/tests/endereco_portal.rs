//! Endereço do portal e navegação da janela `principal` (`D2-C`, "só a tela").

use std::fs;

use nucleo_desktop_core::{
    ARQUIVO_ENDERECO_PORTAL, DecisaoJanelaNovaTela, DecisaoTela, MAX_ENDERECO_GUARDADO_BYTES,
    MotivoEnderecoPortal, carregar_endereco_portal, decidir_janela_nova_tela,
    decidir_navegacao_tela, e_origem_tela_local, mesma_origem_portal, normalizar_endereco_portal,
    salvar_endereco_portal, url_tela_local,
};
use url::Url;

type R = Result<(), Box<dyn std::error::Error>>;

fn url(s: &str) -> Result<Url, url::ParseError> {
    Url::parse(s)
}

#[test]
fn normaliza_para_a_origem_https() {
    for (bruto, esperado) in [
        (
            "corppane.empresa.com.br",
            "https://corppane.empresa.com.br/",
        ),
        (
            "  https://CorpPane.Empresa.com.br/conversas/1?x=1#y ",
            "https://corppane.empresa.com.br/",
        ),
        (
            "https://portal.exemplo.com:8443/a",
            "https://portal.exemplo.com:8443/",
        ),
        (
            "https://portal.exemplo.com:443/",
            "https://portal.exemplo.com/",
        ),
        ("portal.exemplo.com/", "https://portal.exemplo.com/"),
    ] {
        assert_eq!(
            normalizar_endereco_portal(bruto).map(|u| u.to_string()),
            Ok(esperado.to_string()),
            "{bruto}"
        );
    }
}

#[test]
fn recusa_endereco_que_nao_serve() {
    let longo = format!("https://{}.com/", "a".repeat(600));
    for (bruto, motivo) in [
        ("", MotivoEnderecoPortal::Vazio),
        ("   ", MotivoEnderecoPortal::Vazio),
        (longo.as_str(), MotivoEnderecoPortal::Longo),
        ("http://portal.exemplo.com/", MotivoEnderecoPortal::NaoHttps),
        ("ftp://portal.exemplo.com/", MotivoEnderecoPortal::NaoHttps),
        ("javascript://alert(1)", MotivoEnderecoPortal::NaoHttps),
        (
            "https://u:s@portal.exemplo.com/",
            MotivoEnderecoPortal::ComUsuario,
        ),
        (
            "https://u@portal.exemplo.com/",
            MotivoEnderecoPortal::ComUsuario,
        ),
        ("https://127.0.0.1/", MotivoEnderecoPortal::SemDominio),
        ("https://[::1]/", MotivoEnderecoPortal::SemDominio),
        ("https://localhost/", MotivoEnderecoPortal::SemDominio),
        ("https://tauri.localhost/", MotivoEnderecoPortal::SemDominio),
        ("https://intranet/", MotivoEnderecoPortal::SemDominio),
        ("portal exemplo.com", MotivoEnderecoPortal::Invalido),
        (
            "https://portal.exemplo.com/\u{0}",
            MotivoEnderecoPortal::Invalido,
        ),
    ] {
        assert_eq!(normalizar_endereco_portal(bruto), Err(motivo), "{bruto:?}");
    }
}

#[test]
fn mesma_origem_e_host_exato_e_porta() -> R {
    let portal = url("https://corppane.empresa.com.br/")?;
    for (alvo, esperado) in [
        ("https://corppane.empresa.com.br/conversas/1", true),
        ("https://corppane.empresa.com.br:443/x", true),
        ("http://corppane.empresa.com.br/", false),
        ("https://corppane.empresa.com.br:8443/", false),
        ("https://outro.empresa.com.br/", false),
        ("https://corppane.empresa.com.br.mal.com/", false),
        ("https://u:s@corppane.empresa.com.br/", false),
    ] {
        assert_eq!(
            mesma_origem_portal(&url(alvo)?, &portal),
            esperado,
            "{alvo}"
        );
    }
    Ok(())
}

#[test]
fn origem_local_so_a_da_casca() -> R {
    for (alvo, esperado) in [
        ("http://tauri.localhost/configurar.html", true),
        ("tauri://localhost/configurar.html", true),
        ("https://tauri.localhost/configurar.html", false),
        ("http://tauri.localhost:8080/configurar.html", false),
        ("http://u@tauri.localhost/", false),
        ("http://ipc.localhost/", false),
        ("tauri://outro/", false),
    ] {
        assert_eq!(e_origem_tela_local(&url(alvo)?), esperado, "{alvo}");
    }
    Ok(())
}

#[test]
fn navegacao_da_tela() -> R {
    let portal = url("https://corppane.empresa.com.br/")?;
    let p = Some(&portal);
    assert_eq!(
        decidir_navegacao_tela(&url("https://corppane.empresa.com.br/x")?, p, false),
        DecisaoTela::Permitir
    );
    assert_eq!(
        decidir_navegacao_tela(&url("http://tauri.localhost/configurar.html")?, None, true),
        DecisaoTela::Permitir
    );
    assert_eq!(
        decidir_navegacao_tela(&url("tauri://localhost/configurar-erro.html")?, p, true),
        DecisaoTela::Permitir
    );
    // Fora do modo de configuração, nem a tela local nem /salvar-endereco podem rodar.
    assert_eq!(
        decidir_navegacao_tela(&url("http://tauri.localhost/configurar.html")?, p, false),
        DecisaoTela::Recusar
    );
    assert_eq!(
        decidir_navegacao_tela(&url("tauri://localhost/configurar-erro.html")?, p, false),
        DecisaoTela::Recusar
    );
    assert_eq!(
        decidir_navegacao_tela(&url("http://tauri.localhost/index.html")?, p, true),
        DecisaoTela::Recusar
    );
    assert_eq!(
        decidir_navegacao_tela(&url("https://exemplo.com.br/a")?, p, false),
        DecisaoTela::AbrirNoNavegador
    );
    // Sem endereço guardado, nem o portal antigo passa: só a tela local.
    assert_eq!(
        decidir_navegacao_tela(&url("https://corppane.empresa.com.br/x")?, None, true),
        DecisaoTela::AbrirNoNavegador
    );
    for estranho in [
        "file:///C:/Windows/",
        "data:text/html,oi",
        "http://exemplo.com/",
    ] {
        assert_eq!(
            decidir_navegacao_tela(&url(estranho)?, p, false),
            DecisaoTela::Recusar,
            "{estranho}"
        );
    }
    Ok(())
}

#[test]
fn envio_do_formulario_vira_endereco() -> R {
    assert_eq!(
        decidir_navegacao_tela(
            &url("http://tauri.localhost/salvar-endereco?portal=portal.exemplo.com%2Fx")?,
            None,
            true
        ),
        DecisaoTela::SalvarEndereco(Ok(url("https://portal.exemplo.com/")?))
    );
    assert_eq!(
        decidir_navegacao_tela(
            &url("tauri://localhost/salvar-endereco?portal=http%3A%2F%2Fportal.exemplo.com")?,
            None,
            true
        ),
        DecisaoTela::SalvarEndereco(Err(MotivoEnderecoPortal::NaoHttps))
    );
    assert_eq!(
        decidir_navegacao_tela(&url("http://tauri.localhost/salvar-endereco")?, None, true),
        DecisaoTela::SalvarEndereco(Err(MotivoEnderecoPortal::Vazio))
    );
    // Fora da configuração (ex.: redirecionamento XSS no portal), /salvar-endereco é recusado.
    let portal = url("https://portal.exemplo.com/")?;
    assert_eq!(
        decidir_navegacao_tela(
            &url("http://tauri.localhost/salvar-endereco?portal=mal.com")?,
            Some(&portal),
            false
        ),
        DecisaoTela::Recusar
    );
    assert_eq!(
        decidir_navegacao_tela(
            &url("tauri://localhost/salvar-endereco?portal=mal.com")?,
            Some(&portal),
            false
        ),
        DecisaoTela::Recusar
    );
    // A mesma rota fora da origem local não salva nada.
    assert_eq!(
        decidir_navegacao_tela(
            &url("https://portal.exemplo.com/salvar-endereco?portal=mal.com")?,
            Some(&portal),
            false
        ),
        DecisaoTela::Permitir
    );
    assert_eq!(
        decidir_navegacao_tela(
            &url("https://mal.com/salvar-endereco?portal=mal.com")?,
            Some(&portal),
            false
        ),
        DecisaoTela::AbrirNoNavegador
    );
    Ok(())
}

#[test]
fn janela_nova_nunca_solta() -> R {
    let portal = url("https://corppane.empresa.com.br/")?;
    let p = Some(&portal);
    assert_eq!(
        decidir_janela_nova_tela(&url("https://corppane.empresa.com.br/anexo/1")?, p),
        DecisaoJanelaNovaTela::NavegarNaPrincipal
    );
    assert_eq!(
        decidir_janela_nova_tela(&url("https://exemplo.com.br/")?, p),
        DecisaoJanelaNovaTela::AbrirNoNavegador
    );
    assert_eq!(
        decidir_janela_nova_tela(&url("about:blank")?, p),
        DecisaoJanelaNovaTela::Recusar
    );
    Ok(())
}

#[test]
fn guarda_e_le_de_volta() -> R {
    let pasta = tempfile::tempdir()?;
    let caminho = pasta.path().join("sub").join(ARQUIVO_ENDERECO_PORTAL);
    assert_eq!(carregar_endereco_portal(&caminho), None);
    let portal = url("https://portal.exemplo.com:8443/")?;
    assert!(salvar_endereco_portal(&caminho, &portal).is_ok());
    assert_eq!(carregar_endereco_portal(&caminho), Some(portal));
    assert!(!caminho.with_extension("json.tmp").exists());

    // Gravar normaliza: caminho e consulta não entram.
    assert!(salvar_endereco_portal(&caminho, &url("https://Portal.Exemplo.com/a?b=c")?).is_ok());
    assert_eq!(
        carregar_endereco_portal(&caminho),
        Some(url("https://portal.exemplo.com/")?)
    );
    // Endereço que não serve não grava.
    assert!(salvar_endereco_portal(&caminho, &url("http://portal.exemplo.com/")?).is_err());
    assert_eq!(
        carregar_endereco_portal(&caminho),
        Some(url("https://portal.exemplo.com/")?)
    );
    Ok(())
}

#[test]
fn arquivo_torto_vale_como_sem_endereco() -> R {
    let pasta = tempfile::tempdir()?;
    let caminho = pasta.path().join(ARQUIVO_ENDERECO_PORTAL);
    let grande = format!(
        "{{\"versao\":1,\"portal\":\"https://portal.exemplo.com/\",\"x\":\"{}\"}}",
        "a".repeat(usize::try_from(MAX_ENDERECO_GUARDADO_BYTES).unwrap_or(4096))
    );
    for conteudo in [
        "",
        "não é json",
        "{\"versao\":2,\"portal\":\"https://portal.exemplo.com/\"}",
        "{\"versao\":1,\"portal\":\"http://portal.exemplo.com/\"}",
        "{\"versao\":1,\"portal\":\"https://portal.exemplo.com/a\"}",
        "{\"versao\":1,\"portal\":\"https://portal.exemplo.com/\",\"extra\":1}",
        grande.as_str(),
    ] {
        assert!(fs::write(&caminho, conteudo).is_ok());
        assert_eq!(carregar_endereco_portal(&caminho), None, "{conteudo:.60}");
    }
    assert!(fs::create_dir_all(pasta.path().join("pasta.json")).is_ok());
    assert_eq!(
        carregar_endereco_portal(&pasta.path().join("pasta.json")),
        None
    );
    Ok(())
}

#[test]
fn pagina_local_por_plataforma() -> R {
    assert_eq!(
        url_tela_local("configurar.html", true),
        Some(url("http://tauri.localhost/configurar.html")?)
    );
    assert_eq!(
        url_tela_local("configurar-erro.html", false),
        Some(url("tauri://localhost/configurar-erro.html")?)
    );
    // `join` com origem absoluta não escapa da tela local.
    assert_eq!(url_tela_local("https://mal.com/x", true), None);
    assert_eq!(url_tela_local("//mal.com/x", true), None);
    for pagina in ["configurar.html", "configurar-erro.html"] {
        for windows in [true, false] {
            let Some(u) = url_tela_local(pagina, windows) else {
                return Err(format!("{pagina} sem url local").into());
            };
            assert_eq!(
                decidir_navegacao_tela(&u, None, true),
                DecisaoTela::Permitir
            );
            assert_eq!(
                decidir_navegacao_tela(&u, None, false),
                DecisaoTela::Recusar
            );
        }
    }
    Ok(())
}
