//! Ponto de entrada da casca desktop do CorpPane (Tauri 2 + WebView2, `D2-C`).
//!
//! - Sem console (`windows_subsystem = "windows"`).
//! - Guarda de partida (`CM-44`, `D-24`, `R1-DSK-04`): recusa abrir com `--remote-debugging-*`
//!   na linha de comando ou nas variáveis de ambiente da WebView2.
//! - Core 24/7 na bandeja (`D-1`, `D-3`, teto de `30 MiB` de RSS sem janela): fechar a janela
//!   destrói a WebView2 e o processo segue; só `Sair` (bandeja) ou `encerrar` (IPC) terminam.
//! - Instância única: abrir o app de novo só traz a janela da instância que já roda.
//! - `--minimizado` (partida automática com o Windows) sobe direto na bandeja.

#![windows_subsystem = "windows"]
#![forbid(unsafe_code)]

mod atualizador;
mod ipc_comandos;
mod janela;
#[allow(dead_code)]
mod no_ponte;

use std::process::ExitCode;

use nucleo_desktop_core::{verificar_guarda_partida, verificar_guarda_partida_processo};
use tauri::RunEvent;

/// Argumento de quem inicia com o Windows: fica na bandeja sem abrir a janela.
const ARG_MINIMIZADO: &str = "--minimizado";

/// Variável que troca o runtime da WebView2 por um navegador de outra pasta: recusada.
const ENV_PASTA_NAVEGADOR: &str = "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER";
/// Nome sob o qual a política do registro entra na guarda (casa com `browser_arguments`).
const ORIGEM_POLITICA: &str = "politica_additional_browser_arguments";

/// Guarda de partida (CM-44, D-24, R1-DSK-04) do núcleo portável: argumentos e variáveis da
/// WebView2 do processo, a pasta de navegador trocada e, no Windows, a política
/// `AdditionalBrowserArguments` do registro (HKLM e HKCU) para este executável.
fn guarda_de_partida() -> Result<(), String> {
    verificar_guarda_partida_processo().map_err(|v| v.para_erro().to_string())?;
    if std::env::var_os(ENV_PASTA_NAVEGADOR).is_some() {
        return Err(format!("{ENV_PASTA_NAVEGADOR} definida"));
    }
    for argumentos in argumentos_da_politica() {
        verificar_guarda_partida::<&str, &str, &str>(&[], &[(ORIGEM_POLITICA, &argumentos)])
            .map_err(|v| v.para_erro().to_string())?;
    }
    Ok(())
}

#[cfg(windows)]
fn argumentos_da_politica() -> Vec<String> {
    let Some(nome) = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_owned()))
    else {
        return Vec::new();
    };
    // Sem política legível o app segue: a política é do administrador da máquina, e o que ela
    // injetaria já passa pela guarda dos argumentos do processo quando chega como variável.
    nucleo_desktop_win32::argumentos_webview2_por_politica(&nome).unwrap_or_default()
}

#[cfg(not(windows))]
fn argumentos_da_politica() -> Vec<String> {
    Vec::new()
}

fn main() -> ExitCode {
    // Primeiro de tudo (Velopack): trata os ganchos de instalação/atualização e pode sair.
    // Sem auto-aplicação na partida: pacotes só aplicam após aprovação pela barreira Minisign.
    velopack::VelopackApp::build()
        .set_auto_apply_on_startup(false)
        .run();
    if let Err(motivo) = guarda_de_partida() {
        eprintln!("CorpPane recusou abrir (CM-44): {motivo}");
        return ExitCode::from(3);
    }
    let minimizado = std::env::args_os().any(|a| a == ARG_MINIMIZADO);

    let construtor = tauri::Builder::default()
        // Tem que ser o primeiro plugin: a 2ª instância entrega o foco e sai.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            janela::mostrar(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .on_window_event(janela::ao_evento_janela)
        .setup(move |app| {
            janela::iniciar_portal(app.handle());
            janela::criar_bandeja(app.handle())?;
            atualizador::iniciar(app.handle());
            if !minimizado {
                janela::mostrar(app.handle());
            }
            Ok(())
        });

    let app = match ipc_comandos::registrar(construtor).build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(erro) => {
            eprintln!("CorpPane não subiu: {erro}");
            return ExitCode::FAILURE;
        }
    };

    app.run(|_app, evento| {
        // Fechar a última janela pede saída sem código: o core fica na bandeja.
        // `app.exit(0)` (Sair) chega com código e passa.
        if let RunEvent::ExitRequested {
            code: None, api, ..
        } = evento
        {
            api.prevent_exit();
        }
    });
    ExitCode::SUCCESS
}
