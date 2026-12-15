//! Os 34 comandos IPC `nucleo_*` da ponte `window.orquestradorNativo` (`D-19..D-22`, `CM-42.2`).
//!
//! Lista fechada, em paridade 1:1 com `permissions/orquestrador-ponte-fechada.toml`, com
//! `COMANDOS_IPC` do `build.rs` e com `isolation-dist/isolation.js`. Só a webview
//! `principal` chega aqui (`capabilities/principal.json`); filhas nascem sem IPC.
//!
//! Regras de toda resposta: nenhum token, chave DPAPI/TPM ou cookie volta ao JS (`D-19`);
//! erro sai no formato de `desktop_core::ErroDesktop` (`status`, `codigo`, `mensagem`, `regra`).
//! Os argumentos chegam com as chaves em `snake_case`, como a ponte manda.
//!
//! Fatia 1 do `D2-C` (casca que abre o portal com bandeja): cinco comandos já agem de verdade
//! (`push.definirBadge`, `navegacao.abrirExterno`, `aparencia.sincronizarTema`,
//! `desktop.atualizarBandeja`, `desktop.responderFechamento`); os demais respondem `501`
//! `desktop_d2c_pendente` até o elo com `nucleo-redesenho::desktop_core` (sessão DPoP, A4,
//! Nível 3, mídia, upload, filhas, toast). O elo depende de o grafo do `nucleo-redesenho`
//! compilar em `x86_64-pc-windows-msvc` (ver `src/README-D2C.md`, "Estado").

use serde::Serialize;
use serde_json::{Value, json};
use tauri::{AppHandle, Builder, Manager, Runtime, Theme, Url, Wry};

use crate::janela;

/// Erro devolvido ao JS, no formato de `desktop_core::ErroDesktop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErroIpc {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
}

impl ErroIpc {
    fn novo(status: u16, codigo: &str, mensagem: impl Into<String>, regra: Option<&str>) -> Self {
        Self {
            status,
            codigo: codigo.to_string(),
            mensagem: mensagem.into(),
            regra: regra.map(str::to_owned),
        }
    }

    fn entrada_invalida(codigo: &str, mensagem: impl Into<String>) -> Self {
        Self::novo(400, codigo, mensagem, None)
    }

    /// Comando que existe na ponte mas ainda não foi ligado nesta versão do app.
    fn pendente(comando: &str) -> Self {
        Self::novo(
            501,
            "desktop_d2c_pendente",
            format!("{comando} ainda não está ligado nesta versão do app"),
            Some("D2-C"),
        )
    }
}

pub type Resposta = Result<Value, ErroIpc>;

fn feito() -> Resposta {
    Ok(json!({ "ok": true }))
}

/// Registra os 34 comandos no `invoke_handler` (e só eles).
pub fn registrar(construtor: Builder<Wry>) -> Builder<Wry> {
    construtor.invoke_handler(tauri::generate_handler![
        nucleo_api_chamar,
        nucleo_api_abrir_fluxo,
        nucleo_api_fechar_fluxo,
        nucleo_auth_estado_sessao,
        nucleo_auth_parear_com_codigo,
        nucleo_auth_entrar_primeira_vez,
        nucleo_auth_verificar_dois_passos,
        nucleo_auth_confirmar_nivel3,
        nucleo_auth_sair,
        nucleo_push_registrar,
        nucleo_push_revogar,
        nucleo_push_definir_badge,
        nucleo_navegacao_abrir_externo,
        nucleo_navegacao_abrir_app_isolado,
        nucleo_arquivos_baixar_rota,
        nucleo_arquivos_upload_resumivel,
        nucleo_share_enviar,
        nucleo_share_consumir_pendente,
        nucleo_share_limpar_pendentes,
        nucleo_aparencia_sincronizar_tema,
        nucleo_privacidade_definir_tela_segura,
        nucleo_privacidade_copiar_sensivel,
        nucleo_audio_estado_permissao,
        nucleo_audio_pedir_permissao,
        nucleo_audio_iniciar_gravacao,
        nucleo_audio_parar_gravacao,
        nucleo_haptics_tocar,
        nucleo_desktop_atualizar_bandeja,
        nucleo_desktop_responder_fechamento,
        nucleo_desktop_abrir_no_explorer,
        nucleo_desktop_abrir_app_filha,
        nucleo_desktop_dnd_opaco,
        nucleo_desktop_atalhos,
        nucleo_desktop_fechamento_m4,
    ])
}

/// Texto da bandeja: nome do produto e, se houver, quantos pedidos esperam no "Por ti".
fn texto_bandeja<R: Runtime>(app: &AppHandle<R>, pendentes: u32) -> String {
    let nome = app
        .config()
        .product_name
        .clone()
        .unwrap_or_else(|| "CorpPane".to_string());
    match pendentes {
        0 => nome,
        1 => format!("{nome}: 1 pedido esperando você"),
        n => format!("{nome}: {n} pedidos esperando você"),
    }
}

// ---------------------------------------------------------------------------------------------
// Ligados na fatia 1
// ---------------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_push_definir_badge(app: AppHandle, total: Option<u32>) -> Resposta {
    janela::definir_texto_bandeja(&app, &texto_bandeja(&app, total.unwrap_or(0)));
    feito()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_atualizar_bandeja(
    app: AppHandle,
    por_ti_pendentes: Option<u32>,
) -> Resposta {
    janela::definir_texto_bandeja(&app, &texto_bandeja(&app, por_ti_pendentes.unwrap_or(0)));
    feito()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_navegacao_abrir_externo(app: AppHandle, url: String) -> Resposta {
    let alvo = Url::parse(url.trim())
        .map_err(|_| ErroIpc::entrada_invalida("url_invalida", "URL inválida"))?;
    if !janela::url_externa_aceita(&alvo) {
        return Err(ErroIpc::entrada_invalida(
            "url_recusada",
            "só abre https com domínio",
        ));
    }
    if !janela::abrir_no_navegador(&app, &alvo) {
        return Err(ErroIpc::novo(
            503,
            "navegador_indisponivel",
            "não consegui abrir o navegador padrão",
            None,
        ));
    }
    feito()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_aparencia_sincronizar_tema(app: AppHandle, tema: Option<String>) -> Resposta {
    let tema = match tema.as_deref().map(str::trim) {
        Some("escuro" | "dark") => Some(Theme::Dark),
        Some("claro" | "light") => Some(Theme::Light),
        None | Some("" | "sistema" | "auto" | "system") => None,
        Some(_) => {
            return Err(ErroIpc::entrada_invalida(
                "tema_invalido",
                "tema desconhecido",
            ));
        }
    };
    if let Some(janela) = app.get_webview_window(janela::ROTULO_PRINCIPAL) {
        let _ = janela.set_theme(tema);
    }
    feito()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_responder_fechamento(app: AppHandle, acao: String) -> Resposta {
    match acao.as_str() {
        // Padrão do D-16: destrói a WebView2 (0 MB) e o core segue na bandeja.
        "minimizar" => janela::recolher(&app),
        "continuar" => {}
        "encerrar" => janela::encerrar(&app),
        _ => {
            return Err(ErroIpc::entrada_invalida(
                "acao_invalida",
                "acao deve ser minimizar, continuar ou encerrar",
            ));
        }
    }
    feito()
}

// ---------------------------------------------------------------------------------------------
// Pendentes: elo com nucleo-redesenho::desktop_core (fatias seguintes do D2-C)
// ---------------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_api_chamar() -> Resposta {
    Err(ErroIpc::pendente("nucleo_api_chamar"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_api_abrir_fluxo() -> Resposta {
    Err(ErroIpc::pendente("nucleo_api_abrir_fluxo"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_api_fechar_fluxo() -> Resposta {
    Err(ErroIpc::pendente("nucleo_api_fechar_fluxo"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_estado_sessao() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_estado_sessao"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_parear_com_codigo() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_parear_com_codigo"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_entrar_primeira_vez() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_entrar_primeira_vez"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_verificar_dois_passos() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_verificar_dois_passos"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_confirmar_nivel3() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_confirmar_nivel3"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_auth_sair() -> Resposta {
    Err(ErroIpc::pendente("nucleo_auth_sair"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_push_registrar() -> Resposta {
    Err(ErroIpc::pendente("nucleo_push_registrar"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_push_revogar() -> Resposta {
    Err(ErroIpc::pendente("nucleo_push_revogar"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_navegacao_abrir_app_isolado() -> Resposta {
    Err(ErroIpc::pendente("nucleo_navegacao_abrir_app_isolado"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_arquivos_baixar_rota() -> Resposta {
    Err(ErroIpc::pendente("nucleo_arquivos_baixar_rota"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_arquivos_upload_resumivel() -> Resposta {
    Err(ErroIpc::pendente("nucleo_arquivos_upload_resumivel"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_share_enviar() -> Resposta {
    Err(ErroIpc::pendente("nucleo_share_enviar"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_share_consumir_pendente() -> Resposta {
    Err(ErroIpc::pendente("nucleo_share_consumir_pendente"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_share_limpar_pendentes() -> Resposta {
    Err(ErroIpc::pendente("nucleo_share_limpar_pendentes"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_privacidade_definir_tela_segura() -> Resposta {
    Err(ErroIpc::pendente("nucleo_privacidade_definir_tela_segura"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_privacidade_copiar_sensivel() -> Resposta {
    Err(ErroIpc::pendente("nucleo_privacidade_copiar_sensivel"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_audio_estado_permissao() -> Resposta {
    Err(ErroIpc::pendente("nucleo_audio_estado_permissao"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_audio_pedir_permissao() -> Resposta {
    Err(ErroIpc::pendente("nucleo_audio_pedir_permissao"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_audio_iniciar_gravacao() -> Resposta {
    Err(ErroIpc::pendente("nucleo_audio_iniciar_gravacao"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_audio_parar_gravacao() -> Resposta {
    Err(ErroIpc::pendente("nucleo_audio_parar_gravacao"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_haptics_tocar() -> Resposta {
    Err(ErroIpc::pendente("nucleo_haptics_tocar"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_abrir_no_explorer() -> Resposta {
    Err(ErroIpc::pendente("nucleo_desktop_abrir_no_explorer"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_abrir_app_filha() -> Resposta {
    Err(ErroIpc::pendente("nucleo_desktop_abrir_app_filha"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_dnd_opaco() -> Resposta {
    Err(ErroIpc::pendente("nucleo_desktop_dnd_opaco"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_atalhos() -> Resposta {
    Err(ErroIpc::pendente("nucleo_desktop_atalhos"))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn nucleo_desktop_fechamento_m4() -> Resposta {
    Err(ErroIpc::pendente("nucleo_desktop_fechamento_m4"))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn erro_pendente_tem_formato_de_erro_desktop() {
        let erro = ErroIpc::pendente("nucleo_api_chamar");
        let valor = serde_json::to_value(&erro).unwrap_or(Value::Null);
        assert_eq!(valor["status"], 501);
        assert_eq!(valor["codigo"], "desktop_d2c_pendente");
        assert_eq!(valor["regra"], "D2-C");
    }

    #[test]
    fn erro_sem_regra_omite_o_campo() {
        let erro = ErroIpc::entrada_invalida("x", "y");
        let valor = serde_json::to_value(&erro).unwrap_or(Value::Null);
        assert!(valor.get("regra").is_none());
    }
}
