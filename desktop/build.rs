//! Build da casca Tauri 2 (`D2-C`, `R1-DSK-01`).
//!
//! Registra os 34 comandos `nucleo_*` no manifesto do app (`AppManifest::commands`): sem esta
//! lista, todo comando registrado no `invoke_handler` ficaria liberado para qualquer webview.
//! Com ela, cada comando só responde onde uma capability concede a permissão, e a única que
//! concede é `orquestrador-ponte-fechada`, na webview `principal`.
//!
//! O build falha se esta lista divergir de `permissions/orquestrador-ponte-fechada.toml`.

use std::collections::BTreeSet;
use std::process::ExitCode;

/// Os 34 comandos IPC, em paridade 1:1 com `permissions/orquestrador-ponte-fechada.toml`
/// e com o `generate_handler!` de `src/ipc_comandos.rs`.
const COMANDOS_IPC: &[&str] = &[
    "nucleo_api_chamar",
    "nucleo_api_abrir_fluxo",
    "nucleo_api_fechar_fluxo",
    "nucleo_auth_estado_sessao",
    "nucleo_auth_parear_com_codigo",
    "nucleo_auth_entrar_primeira_vez",
    "nucleo_auth_verificar_dois_passos",
    "nucleo_auth_confirmar_nivel3",
    "nucleo_auth_sair",
    "nucleo_push_registrar",
    "nucleo_push_revogar",
    "nucleo_push_definir_badge",
    "nucleo_navegacao_abrir_externo",
    "nucleo_navegacao_abrir_app_isolado",
    "nucleo_arquivos_baixar_rota",
    "nucleo_arquivos_upload_resumivel",
    "nucleo_share_enviar",
    "nucleo_share_consumir_pendente",
    "nucleo_share_limpar_pendentes",
    "nucleo_aparencia_sincronizar_tema",
    "nucleo_privacidade_definir_tela_segura",
    "nucleo_privacidade_copiar_sensivel",
    "nucleo_audio_estado_permissao",
    "nucleo_audio_pedir_permissao",
    "nucleo_audio_iniciar_gravacao",
    "nucleo_audio_parar_gravacao",
    "nucleo_haptics_tocar",
    "nucleo_desktop_atualizar_bandeja",
    "nucleo_desktop_responder_fechamento",
    "nucleo_desktop_abrir_no_explorer",
    "nucleo_desktop_abrir_app_filha",
    "nucleo_desktop_dnd_opaco",
    "nucleo_desktop_atalhos",
    "nucleo_desktop_fechamento_m4",
];

const PERMISSAO_TOML: &str = "permissions/orquestrador-ponte-fechada.toml";

/// Lê os nomes entre aspas de `commands.allow = [ ... ]` (o arquivo é nosso e tem um bloco só).
fn comandos_da_permissao(texto: &str) -> Option<BTreeSet<String>> {
    let inicio = texto.find("commands.allow")?;
    let resto = &texto[inicio..];
    let abre = resto.find('[')?;
    let fecha = resto.find(']')?;
    if fecha <= abre {
        return None;
    }
    let lista = &resto[abre + 1..fecha];
    let nomes = lista
        .split(',')
        .map(|item| item.trim().trim_matches('"').to_string())
        .filter(|nome| !nome.is_empty())
        .collect();
    Some(nomes)
}

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed={PERMISSAO_TOML}");

    let texto = match std::fs::read_to_string(PERMISSAO_TOML) {
        Ok(t) => t,
        Err(erro) => {
            eprintln!("build.rs: não li {PERMISSAO_TOML}: {erro}");
            return ExitCode::FAILURE;
        }
    };
    let Some(na_permissao) = comandos_da_permissao(&texto) else {
        eprintln!("build.rs: {PERMISSAO_TOML} sem commands.allow legível");
        return ExitCode::FAILURE;
    };
    let no_build: BTreeSet<String> = COMANDOS_IPC.iter().map(|c| (*c).to_string()).collect();
    if no_build.len() != COMANDOS_IPC.len() || no_build != na_permissao || no_build.len() != 34 {
        eprintln!(
            "build.rs: COMANDOS_IPC ({}) diverge de {PERMISSAO_TOML} ({}); só no build: {:?}; só na permissão: {:?}",
            no_build.len(),
            na_permissao.len(),
            no_build.difference(&na_permissao).collect::<Vec<_>>(),
            na_permissao.difference(&no_build).collect::<Vec<_>>(),
        );
        return ExitCode::FAILURE;
    }

    let atributos = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMANDOS_IPC));
    if let Err(erro) = tauri_build::try_build(atributos) {
        eprintln!("build.rs: tauri_build falhou: {erro:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
