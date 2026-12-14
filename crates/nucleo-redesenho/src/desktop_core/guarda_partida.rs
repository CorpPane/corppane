#![forbid(unsafe_code)]

//! Guarda de partida do App Desktop (`CM-44`, `D-24`, `R1-DSK-04`, `M-24`).
//!
//! Detecta e bloqueia qualquer flag `--remote-debugging-*` na linha de comando ou em
//! variáveis de ambiente da WebView2 (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` e afins),
//! de forma insensível a maiúsculas/minúsculas, recusando carregar credenciais do cofre
//! e abortando a abertura da janela quando detectada.
//!
//! Nota para `D2-B` (Windows): além desta guarda de linha de comando/env, a casca Windows
//! também verifica `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` e a política de registro
//! `AdditionalBrowserArguments` antes de instanciar a WebView2.

use std::ffi::OsStr;

use serde::{Deserialize, Serialize};

use crate::desktop_core::ErroDesktop;

/// Nome canônico da variável de ambiente do runtime WebView2.
pub const ENV_WEBVIEW2_ARGS: &str = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";

const ENVS_BROWSER_MONITORADAS: &[&str] = &[
    "webview2_additional_browser_arguments",
    "edge_webview2_additional_browser_arguments",
    "tauri_webview_additional_browser_arguments",
    "chromium_flags",
];

/// Onde a flag proibida de depuração remota foi detectada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemViolacaoPartida {
    ArgumentoCli,
    VariavelAmbiente { nome: String },
}

/// Violação detectada na guarda de partida (`CM-44`, `D-24.2`, `R1-DSK-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ViolacaoPartida {
    pub origem: OrigemViolacaoPartida,
    pub flag_detectada: String,
    pub pode_carregar_cofre: bool,
    pub pode_abrir_janela: bool,
    pub regra: String,
}

impl ViolacaoPartida {
    fn nova(origem: OrigemViolacaoPartida, flag_detectada: String) -> Self {
        Self {
            origem,
            flag_detectada,
            pode_carregar_cofre: false,
            pode_abrir_janela: false,
            regra: "CM-44/D-24.2".to_string(),
        }
    }

    pub fn para_erro(&self) -> ErroDesktop {
        ErroDesktop::proibido(
            "partida.depuracao_remota_bloqueada",
            format!(
                "Flag proibida de depuração remota detectada ({}); cofre e janela bloqueados.",
                self.flag_detectada
            ),
        )
        .com_regra("CM-44/D-24.2")
    }
}

/// Testemunho de capacidade emitido exclusivamente quando a guarda de partida aprova o ambiente.
/// Sem `PermissaoPartida`, o carregamento do cofre DPAPI/TPM e a criação da janela são recusados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissaoPartida {
    pode_carregar_cofre: bool,
    pode_abrir_janela: bool,
}

impl PermissaoPartida {
    pub fn pode_carregar_cofre(&self) -> bool {
        self.pode_carregar_cofre
    }

    pub fn pode_abrir_janela(&self) -> bool {
        self.pode_abrir_janela
    }
}

/// Verifica se um argumento individual ativa depuração remota do Chromium/WebView2.
fn detectar_flag_remote_debugging(bruto: &str) -> Option<String> {
    let limpo = bruto.trim().trim_matches(|c| c == '"' || c == '\'');
    if limpo.is_empty() {
        return None;
    }
    let lower = limpo.to_ascii_lowercase();

    // Detecta formas padrão `--remote-debugging-*`, `/remote-debugging-*` e também quando
    // embutido numa string composta (ex.: `--foo="--remote-debugging-port=9222"`).
    for padrao in [
        "--remote-debugging",
        "/remote-debugging",
        "-remote-debugging",
    ] {
        if let Some(pos) = lower.find(padrao) {
            let trecho = &limpo[pos..];
            let fim = trecho
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(trecho.len());
            return Some(trecho[..fim].to_string());
        }
    }
    None
}

/// Verifica todos os argumentos de linha de comando e variáveis de ambiente.
/// Retorna `Ok(PermissaoPartida)` somente quando nenhuma flag `--remote-debugging-*` está presente.
pub fn verificar_guarda_partida<S, K, V>(
    args: &[S],
    env: &[(K, V)],
) -> Result<PermissaoPartida, ViolacaoPartida>
where
    S: AsRef<str>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    for arg in args {
        if let Some(flag) = detectar_flag_remote_debugging(arg.as_ref()) {
            return Err(ViolacaoPartida::nova(
                OrigemViolacaoPartida::ArgumentoCli,
                flag,
            ));
        }
    }

    for (k, v) in env {
        let chave = k.as_ref();
        let valor = v.as_ref();
        let chave_lower = chave.to_ascii_lowercase();
        let monitorada = ENVS_BROWSER_MONITORADAS.contains(&chave_lower.as_str())
            || chave_lower.contains("webview2")
            || chave_lower.contains("browser_arguments");

        if monitorada {
            for token in valor.split_whitespace() {
                if let Some(flag) = detectar_flag_remote_debugging(token) {
                    return Err(ViolacaoPartida::nova(
                        OrigemViolacaoPartida::VariavelAmbiente {
                            nome: chave.to_string(),
                        },
                        flag,
                    ));
                }
            }
            if let Some(flag) = detectar_flag_remote_debugging(valor) {
                return Err(ViolacaoPartida::nova(
                    OrigemViolacaoPartida::VariavelAmbiente {
                        nome: chave.to_string(),
                    },
                    flag,
                ));
            }
        }
    }

    Ok(PermissaoPartida {
        pode_carregar_cofre: true,
        pode_abrir_janela: true,
    })
}

/// Verifica todos os argumentos e variáveis de ambiente brutos do SO (`OsStr`),
/// usando `to_string_lossy` para jamais entrar em panic com sequências não-UTF8.
pub fn verificar_guarda_partida_os<S, K, V>(
    args: &[S],
    env: &[(K, V)],
) -> Result<PermissaoPartida, ViolacaoPartida>
where
    S: AsRef<OsStr>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let args_lossy: Vec<String> = args
        .iter()
        .map(|a| a.as_ref().to_string_lossy().into_owned())
        .collect();
    let env_lossy: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| {
            (
                k.as_ref().to_string_lossy().into_owned(),
                v.as_ref().to_string_lossy().into_owned(),
            )
        })
        .collect();
    verificar_guarda_partida(&args_lossy, &env_lossy)
}

/// Verifica a guarda de partida diretamente no processo atual (`std::env::args_os` +
/// `std::env::vars_os` com `to_string_lossy`, sem risco de panic em entrada não-Unicode).
pub fn verificar_guarda_partida_processo() -> Result<PermissaoPartida, ViolacaoPartida> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
    verificar_guarda_partida_os(&args, &env)
}
