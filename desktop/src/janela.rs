//! Janela `principal` sob demanda e bandeja (`D-1`, `D-16`, `D-17`, `D-26`, `TD-4`).
//!
//! A janela não nasce com o app (`"create": false` no `tauri.conf.json`): o core fica na
//! bandeja com `0 MB` de WebView2 e a janela é criada ao abrir e destruída ao fechar
//! (minimizar para a bandeja = destruir a WebView2, não esconder).
//!
//! Só a tela (Leo na): a casca abre o portal da instalação e usa o login
//! web dele (cookie da página), sem sessão nativa. O endereço não vem embutido: na 1ª abertura a
//! janela mostra a página local `configurar.html` (sem script); o envio do formulário é
//! interceptado em `on_navigation`, o endereço é normalizado e gravado em `portal.json` pelo
//! `nucleo_desktop_core` e a janela vai ao portal. A bandeja tem "Trocar endereço do portal".
//! A navegação fica presa à origem exata do portal (`D-20`, `M-13`); link para fora abre no
//! navegador padrão; `window.open` da mesma origem navega na própria janela (nunca janela solta).
//!
//! Fatia 1 do `D2-C`: o fechar destrói a janela direto (equivale a "minimizar na bandeja"). O
//! diálogo de 3 opções (`D-16`) entra quando o portal tiver IPC; o comando
//! `nucleo_desktop_responder_fechamento` já executa as três.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use nucleo_desktop_core::{
    ARQUIVO_ENDERECO_PORTAL, DecisaoJanelaNovaTela, DecisaoTela, PAGINA_CONFIGURAR,
    PAGINA_CONFIGURAR_ERRO, carregar_endereco_portal, decidir_janela_nova_tela,
    decidir_navegacao_tela, salvar_endereco_portal, url_tela_local,
};

use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::webview::NewWindowResponse;
use tauri::{
    AppHandle, Manager, PhysicalPosition, PhysicalSize, Runtime, Url, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, Window, WindowEvent,
};
use tauri_plugin_opener::OpenerExt;

/// Rótulo da única webview com IPC (`capabilities/principal.json`).
pub const ROTULO_PRINCIPAL: &str = "principal";
/// Id da bandeja, para atualizar o texto depois (`nucleo_desktop_atualizar_bandeja`).
pub const ID_BANDEJA: &str = "bandeja";

const ITEM_ABRIR: &str = "abrir";
const ITEM_NAVEGADOR: &str = "navegador";
const ITEM_ENDERECO: &str = "endereco";
const ITEM_SAIR: &str = "sair";
const ARQUIVO_GEOMETRIA: &str = "janela-principal.json";

/// Impede duas criações ao mesmo tempo (clique duplo na bandeja, 2ª instância).
static CRIANDO: AtomicBool = AtomicBool::new(false);
/// A próxima criação abre a página de configuração mesmo com endereço guardado.
static ABRIR_CONFIGURAR: AtomicBool = AtomicBool::new(false);
/// Só aceita `salvar-endereco` e páginas locais enquanto a janela está na tela de configuração.
static EM_CONFIGURACAO: AtomicBool = AtomicBool::new(false);

/// Endereço do portal em uso: o de `portal.json`, ou `None` até a 1ª configuração.
#[derive(Default)]
pub struct PortalAtual(Mutex<Option<Url>>);

/// Geometria salva ao fechar (subconjunto de `desktop_core::GeometriaJanela`, em pixels físicos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct GeometriaSalva {
    x: i32,
    y: i32,
    largura: u32,
    altura: u32,
    maximizada: bool,
}

fn caminho_endereco<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|d| d.join(ARQUIVO_ENDERECO_PORTAL))
}

/// Lê `portal.json` uma vez, na partida, e guarda no estado do app.
pub fn iniciar_portal<R: Runtime>(app: &AppHandle<R>) {
    let lido = caminho_endereco(app).and_then(|c| carregar_endereco_portal(&c));
    app.manage(PortalAtual(Mutex::new(lido)));
}

/// Endereço do portal em uso (`None` enquanto não foi configurado).
pub fn url_portal<R: Runtime>(app: &AppHandle<R>) -> Option<Url> {
    let estado = app.try_state::<PortalAtual>()?;
    let guardado = estado.0.lock().ok()?;
    guardado.clone()
}

/// Grava o endereço novo (disco e memória). Falha de disco não impede abrir agora.
fn guardar_portal<R: Runtime>(app: &AppHandle<R>, portal: &Url) {
    match caminho_endereco(app) {
        Some(caminho) => {
            if let Err(erro) = salvar_endereco_portal(&caminho, portal) {
                eprintln!("janela: não guardei o endereço do portal: {erro}");
            }
        }
        None => eprintln!("janela: sem pasta de configuração para o endereço do portal"),
    }
    if let Some(estado) = app.try_state::<PortalAtual>()
        && let Ok(mut guardado) = estado.0.lock()
    {
        *guardado = Some(portal.clone());
    }
}

/// Página local da casca na origem desta plataforma.
fn pagina_local(pagina: &str) -> Option<Url> {
    url_tela_local(pagina, cfg!(windows))
}

/// Navega a janela principal fora do callback que pediu (no Windows, navegar dentro do
/// `on_navigation`/`on_new_window` trava a WebView2).
fn levar_para<R: Runtime>(app: &AppHandle<R>, destino: Url) {
    let app = app.clone();
    std::thread::spawn(move || {
        if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL)
            && let Err(erro) = janela.navigate(destino)
        {
            eprintln!("janela: não naveguei: {erro}");
        }
    });
}

/// `on_navigation` da principal: portal e tela local seguem; envio do formulário grava o
/// endereço e leva ao portal; o resto vai ao navegador ou é recusado.
fn ao_navegar<R: Runtime>(app: &AppHandle<R>, url: &Url) -> bool {
    let em_configuracao = EM_CONFIGURACAO.load(Ordering::SeqCst);
    match decidir_navegacao_tela(url, url_portal(app).as_ref(), em_configuracao) {
        DecisaoTela::Permitir => true,
        DecisaoTela::AbrirNoNavegador => {
            abrir_no_navegador(app, url);
            false
        }
        DecisaoTela::Recusar => false,
        DecisaoTela::SalvarEndereco(Ok(portal)) => {
            guardar_portal(app, &portal);
            EM_CONFIGURACAO.store(false, Ordering::SeqCst);
            levar_para(app, portal);
            false
        }
        DecisaoTela::SalvarEndereco(Err(motivo)) => {
            eprintln!(
                "janela: endereço do portal recusado: {}",
                motivo.como_texto()
            );
            if let Some(erro) = pagina_local(PAGINA_CONFIGURAR_ERRO) {
                levar_para(app, erro);
            }
            false
        }
    }
}

/// `on_new_window` da principal: janela solta nunca nasce.
fn ao_pedir_janela_nova<R: Runtime>(app: &AppHandle<R>, url: Url) -> NewWindowResponse<R> {
    match decidir_janela_nova_tela(&url, url_portal(app).as_ref()) {
        DecisaoJanelaNovaTela::NavegarNaPrincipal => levar_para(app, url),
        DecisaoJanelaNovaTela::AbrirNoNavegador => {
            abrir_no_navegador(app, &url);
        }
        DecisaoJanelaNovaTela::Recusar => {}
    }
    NewWindowResponse::Deny
}

/// Abre a página de configuração: na janela aberta, ou numa janela nova.
pub fn trocar_endereco<R: Runtime>(app: &AppHandle<R>) {
    if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL) {
        EM_CONFIGURACAO.store(true, Ordering::SeqCst);
        if let Some(pagina) = pagina_local(PAGINA_CONFIGURAR) {
            levar_para(app, pagina);
        }
        let _ = janela.unminimize();
        let _ = janela.show();
        let _ = janela.set_focus();
        return;
    }
    ABRIR_CONFIGURAR.store(true, Ordering::SeqCst);
    if !CRIANDO.load(Ordering::SeqCst) {
        mostrar(app);
    }
    // Se a janela estava sendo criada em paralelo e acabou de ficar pronta, força a tela local.
    if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL)
        && ABRIR_CONFIGURAR.swap(false, Ordering::SeqCst)
    {
        EM_CONFIGURACAO.store(true, Ordering::SeqCst);
        if let Some(pagina) = pagina_local(PAGINA_CONFIGURAR) {
            levar_para(app, pagina);
        }
        let _ = janela.unminimize();
        let _ = janela.show();
        let _ = janela.set_focus();
    }
}

/// Só `https` com domínio de verdade sai para o navegador: sem IP literal, sem `localhost`,
/// sem usuário/senha na URL (subconjunto de `desktop_core::validar_abrir_externo`).
pub fn url_externa_aceita(url: &Url) -> bool {
    let Some(dominio) = url.domain() else {
        return false;
    };
    let dominio = dominio.to_ascii_lowercase();
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && dominio.contains('.')
        && dominio != "localhost"
        && !dominio.ends_with(".localhost")
}

/// Abre no navegador padrão do Windows (`ShellExecuteW` pelo plugin opener, sem interpretador
/// de comandos, `R1-DSK-06`). Devolve `false` se a URL foi recusada ou a abertura falhou.
pub fn abrir_no_navegador<R: Runtime>(app: &AppHandle<R>, url: &Url) -> bool {
    if !url_externa_aceita(url) {
        return false;
    }
    match app.opener().open_url(url.as_str(), None::<&str>) {
        Ok(()) => true,
        Err(erro) => {
            eprintln!("janela: não abri o navegador: {erro}");
            false
        }
    }
}

/// Mostra a janela; se não existe, cria numa thread à parte (no Windows, criar janela dentro
/// de handler síncrono trava a WebView2).
pub fn mostrar<R: Runtime>(app: &AppHandle<R>) {
    if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL) {
        let _ = janela.unminimize();
        let _ = janela.show();
        let _ = janela.set_focus();
        return;
    }
    if CRIANDO.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        if let Err(erro) = criar(&app) {
            eprintln!("janela: não criei a principal: {erro}");
        }
        CRIANDO.store(false, Ordering::SeqCst);
    });
}

fn criar<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    let mut conf = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == ROTULO_PRINCIPAL)
        .cloned()
        .ok_or_else(|| "tauri.conf.json sem a janela principal".to_string())?;
    // Sem endereço guardado (ou pedido pela bandeja), fica a página local do conf.
    let configurar = ABRIR_CONFIGURAR.swap(false, Ordering::SeqCst);
    let portal_guardado = url_portal(app);
    let em_config = configurar || portal_guardado.is_none();
    EM_CONFIGURACAO.store(em_config, Ordering::SeqCst);
    if !em_config && let Some(portal) = portal_guardado {
        conf.url = WebviewUrl::External(portal);
    }

    let app_nav = app.clone();
    let app_nova = app.clone();

    let janela = WebviewWindowBuilder::from_config(app, &conf)
        .map_err(|e| e.to_string())?
        .browser_accelerator_keys(false)
        .on_navigation(move |url| ao_navegar(&app_nav, url))
        .on_new_window(move |url, _recursos| ao_pedir_janela_nova(&app_nova, url))
        .build()
        .map_err(|e| e.to_string())?;

    restaurar_geometria(app, &janela);
    janela.show().map_err(|e| e.to_string())?;
    let _ = janela.set_focus();
    Ok(())
}

fn caminho_geometria<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|d| d.join(ARQUIVO_GEOMETRIA))
}

/// Grava a geometria de forma atômica (temporário + rename), sem nunca derrubar o app.
pub fn salvar_geometria<R: Runtime>(app: &AppHandle<R>, janela: &Window<R>) {
    let (Ok(pos), Ok(tam), Ok(maximizada)) = (
        janela.outer_position(),
        janela.inner_size(),
        janela.is_maximized(),
    ) else {
        return;
    };
    if janela.is_minimized().unwrap_or(false) {
        return;
    }
    let geometria = GeometriaSalva {
        x: pos.x,
        y: pos.y,
        largura: tam.width,
        altura: tam.height,
        maximizada,
    };
    let Some(destino) = caminho_geometria(app) else {
        return;
    };
    let Ok(json) = serde_json::to_vec(&geometria) else {
        return;
    };
    if let Some(pasta) = destino.parent()
        && std::fs::create_dir_all(pasta).is_err()
    {
        return;
    }
    let temporario = destino.with_extension("json.tmp");
    if std::fs::write(&temporario, json).is_ok() && std::fs::rename(&temporario, &destino).is_err()
    {
        let _ = std::fs::remove_file(&temporario);
    }
}

/// Restaura a geometria só se o canto da janela cai num monitor conectado (`D-7`).
fn restaurar_geometria<R: Runtime>(app: &AppHandle<R>, janela: &WebviewWindow<R>) {
    let Some(origem) = caminho_geometria(app) else {
        return;
    };
    let Ok(bytes) = std::fs::read(origem) else {
        return;
    };
    let Ok(g) = serde_json::from_slice::<GeometriaSalva>(&bytes) else {
        return;
    };
    let Ok(monitores) = janela.available_monitors() else {
        return;
    };
    let (px, py) = (i64::from(g.x) + 48, i64::from(g.y) + 16);
    let visivel = monitores.iter().any(|m| {
        let (mx, my) = (i64::from(m.position().x), i64::from(m.position().y));
        let (mw, mh) = (i64::from(m.size().width), i64::from(m.size().height));
        px >= mx && px < mx + mw && py >= my && py < my + mh
    });
    if !visivel {
        return;
    }
    let _ = janela.set_size(PhysicalSize::new(g.largura, g.altura));
    let _ = janela.set_position(PhysicalPosition::new(g.x, g.y));
    if g.maximizada {
        let _ = janela.maximize();
    }
}

/// Fecha a janela de verdade (destrói a WebView2), salvando a geometria antes.
pub fn recolher<R: Runtime>(app: &AppHandle<R>) {
    if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL) {
        salvar_geometria(app, &janela.as_ref().window());
        let _ = janela.destroy();
    }
}

/// Encerra o app inteiro (sai da bandeja), salvando a geometria antes.
pub fn encerrar<R: Runtime>(app: &AppHandle<R>) {
    if let Some(janela) = app.get_webview_window(ROTULO_PRINCIPAL) {
        salvar_geometria(app, &janela.as_ref().window());
    }
    // Atualização aprovada pela barreira (D-25) é entregue ao Velopack antes de sair.
    crate::atualizador::aplicar_pendente_ao_sair(app);
    app.exit(0);
}

/// `on_window_event` do app: fechar a principal salva a geometria e deixa o Tauri destruir a
/// janela; o core segue na bandeja (o `ExitRequested` sem código é barrado no `main`).
pub fn ao_evento_janela<R: Runtime>(janela: &Window<R>, evento: &WindowEvent) {
    if janela.label() != ROTULO_PRINCIPAL {
        return;
    }
    if let WindowEvent::CloseRequested { .. } = evento {
        salvar_geometria(janela.app_handle(), janela);
    }
}

/// Muda o texto da bandeja (contagem do "Por ti", estado da conexão).
pub fn definir_texto_bandeja<R: Runtime>(app: &AppHandle<R>, texto: &str) {
    if let Some(bandeja) = app.tray_by_id(ID_BANDEJA) {
        let _ = bandeja.set_tooltip(Some(texto));
    }
}

fn ao_menu<R: Runtime>(app: &AppHandle<R>, evento: MenuEvent) {
    match evento.id().as_ref() {
        ITEM_ABRIR => mostrar(app),
        ITEM_NAVEGADOR => {
            // Reserva soberana (D-26): se a WebView2 quebrar, o portal segue no navegador.
            // Antes da 1ª configuração (sem portal.json), abre a tela de endereço.
            if let Some(url) = url_portal(app) {
                abrir_no_navegador(app, &url);
            } else {
                trocar_endereco(app);
            }
        }
        ITEM_ENDERECO => trocar_endereco(app),
        ITEM_SAIR => encerrar(app),
        _ => {}
    }
}

fn ao_clicar_bandeja<R: Runtime>(bandeja: &TrayIcon<R>, evento: TrayIconEvent) {
    if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
    } = evento
    {
        mostrar(bandeja.app_handle());
    }
}

/// Cria a bandeja com o menu `Abrir`, `Abrir no navegador (reserva)`, `Trocar endereço do
/// portal` e `Sair`.
pub fn criar_bandeja<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let nome = app
        .config()
        .product_name
        .clone()
        .unwrap_or_else(|| "CorpPane".to_string());
    let abrir = MenuItem::with_id(app, ITEM_ABRIR, format!("Abrir {nome}"), true, None::<&str>)?;
    let navegador = MenuItem::with_id(
        app,
        ITEM_NAVEGADOR,
        "Abrir no navegador (reserva)",
        true,
        None::<&str>,
    )?;
    let endereco = MenuItem::with_id(
        app,
        ITEM_ENDERECO,
        "Trocar endereço do portal",
        true,
        None::<&str>,
    )?;
    let separador = PredefinedMenuItem::separator(app)?;
    let sair = MenuItem::with_id(app, ITEM_SAIR, "Sair", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&abrir, &navegador, &endereco, &separador, &sair])?;

    let mut construtor = TrayIconBuilder::with_id(ID_BANDEJA)
        .tooltip(&nome)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(ao_menu)
        .on_tray_icon_event(ao_clicar_bandeja);
    if let Some(icone) = app.default_window_icon() {
        construtor = construtor.icon(icone.clone());
    }
    construtor.build(app)?;
    Ok(())
}

#[cfg(test)]
mod testes {
    use super::*;

    fn url(s: &str) -> Option<Url> {
        Url::parse(s).ok()
    }

    #[test]
    fn externo_so_https_com_dominio() {
        for (alvo, esperado) in [
            ("https://exemplo.com.br/a?b=c", true),
            ("http://exemplo.com.br/", false),
            ("https://127.0.0.1/", false),
            ("https://[::1]/", false),
            ("https://localhost/", false),
            ("https://ipc.localhost/", false),
            ("https://u@exemplo.com/", false),
            ("file:///C:/Windows/", false),
            ("javascript:alert(1)", false),
        ] {
            let Some(u) = url(alvo) else {
                continue;
            };
            assert_eq!(url_externa_aceita(&u), esperado, "{alvo}");
        }
    }
}
