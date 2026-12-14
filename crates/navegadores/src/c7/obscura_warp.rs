#![forbid(unsafe_code)]

//! Domínio puro do motor headless `Obscura`, do proxy SOCKS5 local WARP, das operações tipadas
//! do `ajudante`, do vigia de saúde e do roteamento de saída (`C7-12`, `C7-13`, `C7-14`).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::c7::politica_cdp::{
    ContextoValidacaoR12, DestinoNavegadorValidado, PoliticaSsrfNavegador, TipoPerfil,
    ip_bloqueado_r12, ips_equivalentes_r12, normalizar_host_r12, validar_url_navegador_r12,
};
use crate::c7::{
    ERRO_OBSCURA_CONFIG_INVALIDA, ERRO_OBSCURA_REDE_PRIVADA_PROIBIDA, ERRO_PAYLOAD_EXCEDIDO,
    ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO, ERRO_PROXY_BIND_NAO_LOOPBACK, ERRO_PROXY_CONFIG_INVALIDA,
    ERRO_PROXY_COOLDOWN_RECADASTRO, ERRO_PROXY_COOLDOWN_REINICIO, ERRO_PROXY_SAIDA_INDISPONIVEL,
    ErroC7, eh_hex_exato,
};
use crate::nuvem::{AVISO_DADO_NAVEGADOR, remover_tag_ponto_fixo};

// ── Constantes normativas C7-12 (Obscura) ───────────────────────────────────────────────────

pub const OBSCURA_MEMORY_MAX_MIB: u32 = 256;
pub const OBSCURA_CPU_QUOTA_PCT: u32 = 100;
pub const OBSCURA_TASKS_MAX: u32 = 32;
pub const OBSCURA_MAX_INSTANCIAS: usize = 4;
pub const OBSCURA_MAX_ABAS: usize = 10;
pub const OBSCURA_TIMEOUT_MIN_S: u64 = 1;
pub const OBSCURA_TIMEOUT_PADRAO_S: u64 = 30;
pub const OBSCURA_TIMEOUT_MAX_S: u64 = 60;
pub const OBSCURA_MAX_TEXTO_BYTES: usize = 256 * 1024;
pub const OBSCURA_MAX_IMAGEM_BYTES: usize = 4 * 1024 * 1024;
pub const OBSCURA_OCIOSO_MIN: u32 = 10;
pub const TAG_RESULTADO_NAVEGADOR: &str = "resultado-de-navegador";

/// Variáveis de ambiente sensíveis do `Obscura` que devem ser filtradas/removidas pelo `executor`
/// antes de iniciar o processo filho (`C7-12.3`).
pub const VARS_ENV_PROIBIDAS_OBSCURA: &[&str] = &[
    "OBSCURA_ALLOW_PRIVATE_NETWORK",
    "OBSCURA_ALLOW_FILE_ACCESS",
    "OBSCURA_STEALTH",
    "OBSCURA_HTTP",
    "OBSCURA_HOST",
    "OBSCURA_PORT",
];

// ── Constantes normativas C7-13 / C7-14 (WARP e Vigia) ──────────────────────────────────────

pub const WARP_BIND_HOST_PADRAO: &str = "127.0.0.1";
pub const WARP_BIND_PORTA_MIN: u16 = 1_024;
pub const WARP_BIND_PORTA_MAX: u16 = 65_535;
pub const WARP_BIND_PORTA_PADRAO: u16 = 40_100;
pub const WARP_URL_SONDA_PADRAO: &str = "https://cloudflare.com/cdn-cgi/trace";
pub const WARP_URL_SONDA_MAX_LEN: usize = 512;
pub const WARP_INTERVALO_SONDA_MIN_S: u32 = 60;
pub const WARP_INTERVALO_SONDA_MAX_S: u32 = 900;
pub const WARP_INTERVALO_SONDA_PADRAO_S: u32 = 180;
pub const WARP_TIMEOUT_SONDA_S: u32 = 15;

pub const WARP_COOLDOWN_REINICIO_S: i64 = 300;
pub const WARP_COOLDOWN_RECADASTRO_S: i64 = 21_600;
pub const WARP_FALHAS_PARA_REINICIAR: u32 = 2;
pub const WARP_FALHAS_PARA_INDISPONIVEL: u32 = 5;
pub const WARP_INTERVALO_INDISPONIVEL_S: u32 = 600;

// ============================================================================================
// C7-12 · Obscura headless nativo: limites, R12 e cerca em ponto fixo
// ============================================================================================

/// Contexto de invocação do motor headless `Obscura` (`C7-12.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextoExecucaoObscura {
    SessaoAutonoma,
    Rotina,
    SolicitacaoExplicitaPessoa,
}

impl ContextoExecucaoObscura {
    pub const fn eh_autonomo_ou_rotina(self) -> bool {
        matches!(self, Self::SessaoAutonoma | Self::Rotina)
    }
}

/// Configuração validável de execução de instância `Obscura` (`C7-12.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigObscura {
    pub memory_max_mib: u32,
    pub max_instancias: usize,
    pub max_abas: usize,
    pub timeout_s: u64,
    pub max_texto_bytes: usize,
    pub max_imagem_bytes: usize,
    pub ocioso_min: u32,
    pub stealth: bool,
    pub allow_private_network: bool,
}

impl Default for ConfigObscura {
    fn default() -> Self {
        Self {
            memory_max_mib: OBSCURA_MEMORY_MAX_MIB,
            max_instancias: OBSCURA_MAX_INSTANCIAS,
            max_abas: OBSCURA_MAX_ABAS,
            timeout_s: OBSCURA_TIMEOUT_PADRAO_S,
            max_texto_bytes: OBSCURA_MAX_TEXTO_BYTES,
            max_imagem_bytes: OBSCURA_MAX_IMAGEM_BYTES,
            ocioso_min: OBSCURA_OCIOSO_MIN,
            stealth: false,
            allow_private_network: false,
        }
    }
}

/// Valida os tetos rígidos de recursos e segurança do `Obscura` (`C7-12.3`), recusando
/// inegociavelmente `allow_private_network` em sessões autônomas e rotinas.
pub fn validar_config_obscura(
    cfg: &ConfigObscura,
    contexto: ContextoExecucaoObscura,
) -> Result<(), ErroC7> {
    if cfg.allow_private_network && contexto.eh_autonomo_ou_rotina() {
        return Err(ErroC7::proibido(
            ERRO_OBSCURA_REDE_PRIVADA_PROIBIDA,
            "Flag --allow-private-network é estritamente proibida no Obscura em sessões autônomas e rotinas.",
        )
        .com_regra("C7-12.3"));
    }
    if cfg.stealth && contexto != ContextoExecucaoObscura::SolicitacaoExplicitaPessoa {
        return Err(ErroC7::proibido(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            "Flag --stealth permanece desligada por padrão e exige solicitação explícita da pessoa.",
        )
        .com_regra("C7-12.3"));
    }
    if cfg.memory_max_mib == 0 || cfg.memory_max_mib > OBSCURA_MEMORY_MAX_MIB {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "memory_max_mib do Obscura deve estar entre 1 e {OBSCURA_MEMORY_MAX_MIB} MiB (recebido: {}).",
                cfg.memory_max_mib
            ),
        )
        .com_regra("C7-12.3"));
    }
    if cfg.max_instancias == 0 || cfg.max_instancias > OBSCURA_MAX_INSTANCIAS {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "max_instancias do Obscura deve estar entre 1 e {OBSCURA_MAX_INSTANCIAS} (recebido: {}).",
                cfg.max_instancias
            ),
        )
        .com_regra("C7-12.3"));
    }
    if cfg.max_abas == 0 || cfg.max_abas > OBSCURA_MAX_ABAS {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "max_abas do Obscura deve estar entre 1 e {OBSCURA_MAX_ABAS} (recebido: {}).",
                cfg.max_abas
            ),
        )
        .com_regra("C7-12.3"));
    }
    if !(OBSCURA_TIMEOUT_MIN_S..=OBSCURA_TIMEOUT_MAX_S).contains(&cfg.timeout_s) {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "timeout_s do Obscura deve estar entre {OBSCURA_TIMEOUT_MIN_S} e {OBSCURA_TIMEOUT_MAX_S} s (recebido: {}).",
                cfg.timeout_s
            ),
        )
        .com_regra("C7-12.3"));
    }
    if cfg.max_texto_bytes == 0 || cfg.max_texto_bytes > OBSCURA_MAX_TEXTO_BYTES {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "max_texto_bytes do Obscura deve estar entre 1 e {OBSCURA_MAX_TEXTO_BYTES} bytes (recebido: {}).",
                cfg.max_texto_bytes
            ),
        )
        .com_regra("C7-12.3"));
    }
    if cfg.max_imagem_bytes == 0 || cfg.max_imagem_bytes > OBSCURA_MAX_IMAGEM_BYTES {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "max_imagem_bytes do Obscura deve estar entre 1 e {OBSCURA_MAX_IMAGEM_BYTES} bytes (recebido: {}).",
                cfg.max_imagem_bytes
            ),
        )
        .com_regra("C7-12.3"));
    }
    if cfg.ocioso_min == 0 || cfg.ocioso_min > OBSCURA_OCIOSO_MIN {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!(
                "ocioso_min do Obscura deve estar entre 1 e {OBSCURA_OCIOSO_MIN} min (recebido: {}).",
                cfg.ocioso_min
            ),
        )
        .com_regra("C7-12.3"));
    }
    Ok(())
}

/// Política aplicada ao ambiente herdado pelo processo filho do `Obscura` (`C7-12.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaEnvObscura {
    Filtrar,
    Recusar,
}

/// Devolve os nomes das variáveis de ambiente que o `executor` deve remover (`env_remove`)
/// antes de lançar o processo `obscura` neste contexto.
pub fn vars_env_remover_obscura(contexto: ContextoExecucaoObscura) -> Vec<&'static str> {
    VARS_ENV_PROIBIDAS_OBSCURA
        .iter()
        .copied()
        .filter(|var| {
            *var != "OBSCURA_STEALTH"
                || contexto != ContextoExecucaoObscura::SolicitacaoExplicitaPessoa
        })
        .collect()
}

/// Valida ou filtra o ambiente a ser repassado ao processo filho `obscura` (`C7-12.3`),
/// removendo/recusando `OBSCURA_ALLOW_PRIVATE_NETWORK`, `OBSCURA_ALLOW_FILE_ACCESS`,
/// `OBSCURA_HTTP`, `OBSCURA_HOST`, `OBSCURA_PORT` e (quando não autorizado explicitamente pela
/// pessoa) `OBSCURA_STEALTH`.
pub fn validar_ou_filtrar_env_obscura<K: AsRef<str>, V: AsRef<str>>(
    env: &[(K, V)],
    contexto: ContextoExecucaoObscura,
    politica: PoliticaEnvObscura,
) -> Result<Vec<(String, String)>, ErroC7> {
    let mut limpo = Vec::with_capacity(env.len());
    for (k_raw, v_raw) in env {
        let k = k_raw.as_ref();
        let v = v_raw.as_ref();
        let k_upper = k.trim().to_ascii_uppercase();

        let bloqueada_rede = k_upper == "OBSCURA_ALLOW_PRIVATE_NETWORK";
        let bloqueada_outra = matches!(
            k_upper.as_str(),
            "OBSCURA_ALLOW_FILE_ACCESS" | "OBSCURA_HTTP" | "OBSCURA_HOST" | "OBSCURA_PORT"
        ) || (k_upper == "OBSCURA_STEALTH"
            && contexto != ContextoExecucaoObscura::SolicitacaoExplicitaPessoa);

        if bloqueada_rede {
            if politica == PoliticaEnvObscura::Recusar {
                return Err(ErroC7::proibido(
                    ERRO_OBSCURA_REDE_PRIVADA_PROIBIDA,
                    "Variável de ambiente OBSCURA_ALLOW_PRIVATE_NETWORK é proibida.",
                )
                .com_regra("C7-12.3"));
            }
            continue;
        }
        if bloqueada_outra {
            if politica == PoliticaEnvObscura::Recusar {
                return Err(ErroC7::proibido(
                    ERRO_OBSCURA_CONFIG_INVALIDA,
                    format!("Variável de ambiente proibida para o Obscura: {k_upper}."),
                )
                .com_regra("C7-12.3"));
            }
            continue;
        }

        limpo.push((k.to_owned(), v.to_owned()));
    }
    Ok(limpo)
}

fn eh_caminho_uds_obscura_valido(caminho: &str) -> bool {
    if caminho.len() < 2
        || caminho.len() > 256
        || caminho != caminho.trim()
        || !caminho.starts_with('/')
        || caminho.ends_with('/')
        || caminho.starts_with('-')
    {
        return false;
    }
    if caminho
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'"' || b == b'\'')
    {
        return false;
    }
    !caminho.split('/').any(|seg| seg == "..")
}

fn consumir_valor_flag_obscura<'a, S: AsRef<str>>(
    args: &'a [S],
    idx: &mut usize,
    val_inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, ErroC7> {
    if let Some(v) = val_inline {
        if v.is_empty() || v != v.trim() {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                format!("Flag --{flag} do Obscura exige valor não vazio sem espaços nas bordas."),
            )
            .com_regra("C7-12.3"));
        }
        return Ok(v);
    }
    let prox = *idx + 1;
    if prox >= args.len() {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!("Flag --{flag} do Obscura exige valor na posição seguinte."),
        )
        .com_regra("C7-12.3"));
    }
    *idx = prox;
    let v = args[prox].as_ref();
    if v.is_empty() || v != v.trim() {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!("Flag --{flag} do Obscura recebeu valor vazio ou com espaços nas bordas."),
        )
        .com_regra("C7-12.3"));
    }
    Ok(v)
}

/// Valida argumentos CLI passados ao binário `obscura` em **allowlist fechada** por subcomando
/// (`mcp` ou `serve`) e contexto (`C7-12.3`):
/// - `mcp`: aceita somente modo `stdio` (`--stdio`, `--timeout 1..=60`, `--max-tabs 1..=10` e
///   `--stealth` apenas sob solicitação explícita da pessoa); recusa `--http`, `--host`, `--port`,
///   `--allow-file-access`, `--allow-private-network` e flags desconhecidas;
/// - `serve`: exige transporte exclusivamente local — UDS absoluto único (`--socket` ou `--uds`)
///   OU loopback efêmero (`--host 127.0.0.1|::1` + `--port 0`), recusando `--allow-file-access`,
///   `--allow-private-network` em sessão autônoma/rotina, host não-loopback, porta fixa, prefixos
///   `---`, caixa maiúscula/espaços nas bordas e flags desconhecidas ou duplicadas.
pub fn validar_args_obscura<S: AsRef<str>>(
    args: &[S],
    contexto: ContextoExecucaoObscura,
) -> Result<(), ErroC7> {
    // 1. Varredura ampla de denylist (case/trim/hífens normalizados apenas para rejeição de segurança)
    for raw in args {
        let arg = raw.as_ref();
        if arg.is_empty() || arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                "Argumento do Obscura vazio ou contendo caractere de controle proibido.",
            )
            .com_regra("C7-12.3"));
        }
        let trimmed = arg.trim();
        let chave_denylist = trimmed
            .split('=')
            .next()
            .unwrap_or(trimmed)
            .trim_start_matches('-')
            .to_ascii_lowercase();
        if chave_denylist == "allow-private-network" && contexto.eh_autonomo_ou_rotina() {
            return Err(ErroC7::proibido(
                ERRO_OBSCURA_REDE_PRIVADA_PROIBIDA,
                "Flag --allow-private-network recusada em sessão autônoma ou rotina.",
            )
            .com_regra("C7-12.3"));
        }
        if chave_denylist == "allow-file-access" {
            return Err(ErroC7::proibido(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                "Flag --allow-file-access é proibida no Obscura (guarda R12 bloqueia file://).",
            )
            .com_regra("C7-12.3"));
        }
        if chave_denylist == "stealth"
            && contexto != ContextoExecucaoObscura::SolicitacaoExplicitaPessoa
        {
            return Err(ErroC7::proibido(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                "Flag --stealth exige solicitação explícita da pessoa.",
            )
            .com_regra("C7-12.3"));
        }
    }

    // 2. Validação estrita da allowlist: nenhum argumento pode ter espaços nas bordas
    for raw in args {
        let arg = raw.as_ref();
        if arg != arg.trim() {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                format!("Argumento do Obscura não pode conter espaços nas bordas: \"{arg}\"."),
            )
            .com_regra("C7-12.3"));
        }
    }

    let Some(primeiro) = args.first() else {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            "Invocação do Obscura exige subcomando explícito (\"mcp\" ou \"serve\").",
        )
        .com_regra("C7-12.3"));
    };

    let subcomando = primeiro.as_ref();
    if subcomando != "mcp" && subcomando != "serve" {
        return Err(ErroC7::entrada_invalida(
            ERRO_OBSCURA_CONFIG_INVALIDA,
            format!("Subcomando do Obscura fora da allowlist fechada: \"{subcomando}\"."),
        )
        .com_regra("C7-12.3"));
    }

    let mut vistas: HashSet<&str> = HashSet::new();
    let mut tem_host_loopback = false;
    let mut tem_port_zero = false;
    let mut tem_uds = false;

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_ref();
        if arg.starts_with("---") {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                format!("Prefixo de flag inválido no Obscura (esperado exatamente --): \"{arg}\"."),
            )
            .com_regra("C7-12.3"));
        }
        let Some(sem_prefixo) = arg.strip_prefix("--") else {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                format!("Argumento posicional ou flag malformada no Obscura: \"{arg}\"."),
            )
            .com_regra("C7-12.3"));
        };

        let (chave, val_inline) = match sem_prefixo.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (sem_prefixo, None),
        };

        if !vistas.insert(chave) {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                format!("Flag duplicada não é permitida no Obscura: --{chave}."),
            )
            .com_regra("C7-12.3"));
        }

        match (subcomando, chave) {
            ("mcp", "stdio") => {
                if val_inline.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        "Flag --stdio não aceita valor.",
                    )
                    .com_regra("C7-12.3"));
                }
            }
            ("mcp" | "serve", "timeout") => {
                let v = consumir_valor_flag_obscura(args, &mut i, val_inline, "timeout")?;
                let secs = v.parse::<u64>().map_err(|_| {
                    ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!("Valor inválido para --timeout do Obscura: \"{v}\"."),
                    )
                    .com_regra("C7-12.3")
                })?;
                if !(OBSCURA_TIMEOUT_MIN_S..=OBSCURA_TIMEOUT_MAX_S).contains(&secs) {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!(
                            "--timeout do Obscura deve estar entre {OBSCURA_TIMEOUT_MIN_S} e {OBSCURA_TIMEOUT_MAX_S} s."
                        ),
                    )
                    .com_regra("C7-12.3"));
                }
            }
            ("mcp" | "serve", "max-tabs") => {
                let v = consumir_valor_flag_obscura(args, &mut i, val_inline, "max-tabs")?;
                let tabs = v.parse::<usize>().map_err(|_| {
                    ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!("Valor inválido para --max-tabs do Obscura: \"{v}\"."),
                    )
                    .com_regra("C7-12.3")
                })?;
                if tabs == 0 || tabs > OBSCURA_MAX_ABAS {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!("--max-tabs do Obscura deve estar entre 1 e {OBSCURA_MAX_ABAS}."),
                    )
                    .com_regra("C7-12.3"));
                }
            }
            ("mcp" | "serve", "stealth") => {
                if val_inline.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        "Flag --stealth não aceita valor.",
                    )
                    .com_regra("C7-12.3"));
                }
            }
            ("serve", "host") => {
                let v = consumir_valor_flag_obscura(args, &mut i, val_inline, "host")?;
                if v != "127.0.0.1" && v != "::1" {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_PROXY_BIND_NAO_LOOPBACK,
                        format!(
                            "--host do Obscura serve deve ser estritamente 127.0.0.1 ou ::1 (recebido: \"{v}\")."
                        ),
                    )
                    .com_regra("C7-12.3"));
                }
                tem_host_loopback = true;
            }
            ("serve", "port") => {
                let v = consumir_valor_flag_obscura(args, &mut i, val_inline, "port")?;
                if v != "0" {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!(
                            "--port do Obscura serve exige porta efêmera \"0\" (recebido: \"{v}\")."
                        ),
                    )
                    .com_regra("C7-12.3"));
                }
                tem_port_zero = true;
            }
            ("serve", "socket" | "uds") => {
                if tem_uds {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        "Obscura serve não permite combinar --socket e --uds simultaneamente.",
                    )
                    .com_regra("C7-12.3"));
                }
                let v = consumir_valor_flag_obscura(args, &mut i, val_inline, chave)?;
                if !eh_caminho_uds_obscura_valido(v) {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        format!(
                            "Caminho de soquete UDS do Obscura deve ser absoluto e seguro: \"{v}\"."
                        ),
                    )
                    .com_regra("C7-12.3"));
                }
                tem_uds = true;
            }
            ("serve", "allow-private-network") => {
                // Em SessaoAutonoma/Rotina já foi recusado na varredura inicial com 403.
                if val_inline.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_OBSCURA_CONFIG_INVALIDA,
                        "Flag --allow-private-network não aceita valor.",
                    )
                    .com_regra("C7-12.3"));
                }
            }
            _ => {
                return Err(ErroC7::proibido(
                    ERRO_OBSCURA_CONFIG_INVALIDA,
                    format!(
                        "Flag fora da allowlist fechada do Obscura para \"{subcomando}\": --{chave}."
                    ),
                )
                .com_regra("C7-12.3"));
            }
        }
        i += 1;
    }

    if subcomando == "serve" {
        let tcp_ok = tem_host_loopback && tem_port_zero;
        if tem_uds && (tem_host_loopback || tem_port_zero) {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                "Obscura serve não pode combinar transporte UDS (--socket/--uds) com --host/--port.",
            )
            .com_regra("C7-12.3"));
        }
        if !tem_uds && !tcp_ok {
            return Err(ErroC7::entrada_invalida(
                ERRO_OBSCURA_CONFIG_INVALIDA,
                "Obscura serve exige transporte UDS (--socket/--uds) ou loopback efêmero (--host 127.0.0.1|::1 com --port 0).",
            )
            .com_regra("C7-12.3"));
        }
    }

    Ok(())
}

/// Valida o teto de captura de imagem no `Obscura` (`<= 4 MiB`).
pub fn validar_tamanho_imagem_obscura(bytes: usize) -> Result<(), ErroC7> {
    if bytes > OBSCURA_MAX_IMAGEM_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!(
                "Imagem capturada pelo Obscura excede o teto de {OBSCURA_MAX_IMAGEM_BYTES} bytes (recebido: {bytes})."
            ),
        )
        .com_regra("C7-12.3"));
    }
    Ok(())
}

/// Valida uma URL para navegação no `Obscura` aplicando integralmente a tabela anti-SSRF `R12`
/// de `C7-10.2` sem nenhuma exceção local de desenvolvimento e sem `about:blank`.
pub fn validar_url_obscura_r12(
    url_crua: &str,
    politica: &PoliticaSsrfNavegador,
) -> Result<DestinoNavegadorValidado, ErroC7> {
    let politica_estrita = PoliticaSsrfNavegador {
        hosts_internos_bloqueados: politica.hosts_internos_bloqueados.clone(),
        ips_proprios_host: politica.ips_proprios_host.clone(),
        porta_nucleo: politica.porta_nucleo,
        porta_ajudante: politica.porta_ajudante,
        portas_reservadas_extras: politica.portas_reservadas_extras.clone(),
        excecoes_dev_local: Vec::new(),
    };
    validar_url_navegador_r12(
        url_crua,
        ContextoValidacaoR12 {
            tipo_perfil: TipoPerfil::Efemero,
            permitir_about_blank: false,
        },
        &politica_estrita,
    )
}

fn truncar_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut fim = max_bytes;
    while fim > 0 && !s.is_char_boundary(fim) {
        fim -= 1;
    }
    &s[..fim]
}

/// Envelopa a saída textual do `Obscura` (`browser_markdown`, `browser_snapshot`, `browser_extract`,
/// `browser_console`, `browser_network`) truncando a `256 KiB` em fronteira UTF-8 válida, removendo
/// qualquer tentativa de contrabando de tag em ponto fixo (`crate::nuvem::remover_tag_ponto_fixo`)
/// e prefixando o aviso de dado externo não confiável (`C7-12.3`).
pub fn envelopar_saida_obscura(texto: &str) -> String {
    let limpo = remover_tag_ponto_fixo(texto, TAG_RESULTADO_NAVEGADOR);
    let truncado = truncar_utf8_bytes(&limpo, OBSCURA_MAX_TEXTO_BYTES);
    let blindado = remover_tag_ponto_fixo(truncado, TAG_RESULTADO_NAVEGADOR);
    format!(
        "{AVISO_DADO_NAVEGADOR}\n<{TAG_RESULTADO_NAVEGADOR}>\n{blindado}\n</{TAG_RESULTADO_NAVEGADOR}>"
    )
}

// ============================================================================================
// C7-13 · Configuração WARP e validador das operações tipadas do `ajudante`
// ============================================================================================

/// Configuração do serviço gerenciado de proxy SOCKS5 local WARP (`C7-13.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigWarp {
    pub habilitado: bool,
    pub bind_host: String,
    pub bind_porta: u16,
    pub url_sonda: String,
    pub intervalo_sonda_s: u32,
}

impl Default for ConfigWarp {
    fn default() -> Self {
        Self {
            habilitado: true,
            bind_host: WARP_BIND_HOST_PADRAO.to_owned(),
            bind_porta: WARP_BIND_PORTA_PADRAO,
            url_sonda: WARP_URL_SONDA_PADRAO.to_owned(),
            intervalo_sonda_s: WARP_INTERVALO_SONDA_PADRAO_S,
        }
    }
}

/// Valida `bind_host` do proxy WARP: aceita estritamente `"127.0.0.1"` ou `"::1"`, recusando
/// `"0.0.0.0"`, `"::"`, IP externo ou Docker com `400 proxy.bind_nao_loopback` (`C7-13.1`).
pub fn validar_bind_host_warp(bind_host: &str) -> Result<IpAddr, ErroC7> {
    match bind_host.trim() {
        "127.0.0.1" => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "::1" => Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        outro => Err(ErroC7::entrada_invalida(
            ERRO_PROXY_BIND_NAO_LOOPBACK,
            format!(
                "bind_host do proxy WARP deve ser estritamente 127.0.0.1 ou ::1 (recebido: \"{outro}\")."
            ),
        )
        .com_regra("C7-13.1")),
    }
}

/// Valida `url_sonda` do WARP: estritamente `https://`, sem credenciais e sem destino privado (`C7-13`/`C7-14`).
pub fn validar_url_sonda_warp(url_sonda: &str) -> Result<String, ErroC7> {
    let trimmed = url_sonda.trim();
    if trimmed.is_empty()
        || trimmed.len() > WARP_URL_SONDA_MAX_LEN
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || trimmed.contains('@')
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            "url_sonda do WARP inválida, longa demais ou contendo credenciais.",
        )
        .com_regra("C7-13.1"));
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        ErroC7::entrada_invalida(ERRO_PROXY_CONFIG_INVALIDA, "url_sonda do WARP malformada.")
            .com_regra("C7-13.1")
    })?;

    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            "url_sonda do WARP exige estritamente https:// sem credenciais.",
        )
        .com_regra("C7-13.1"));
    }

    let politica_vazia = PoliticaSsrfNavegador::default();
    validar_url_navegador_r12(
        trimmed,
        ContextoValidacaoR12 {
            tipo_perfil: TipoPerfil::Efemero,
            permitir_about_blank: false,
        },
        &politica_vazia,
    )
    .map_err(|_| {
        ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            "url_sonda do WARP não pode apontar para host interno ou IP privado.",
        )
        .com_regra("C7-13.1")
    })?;

    Ok(parsed.to_string())
}

/// Valida integralmente a configuração do proxy WARP (`C7-13.1`, `C7-14.1`).
pub fn validar_config_warp(cfg: &ConfigWarp) -> Result<(), ErroC7> {
    let _ = validar_bind_host_warp(&cfg.bind_host)?;

    if !(WARP_BIND_PORTA_MIN..=WARP_BIND_PORTA_MAX).contains(&cfg.bind_porta) {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            format!(
                "bind_porta do WARP deve estar entre {WARP_BIND_PORTA_MIN} e {WARP_BIND_PORTA_MAX} (recebido: {}).",
                cfg.bind_porta
            ),
        )
        .com_regra("C7-13.1"));
    }

    let _ = validar_url_sonda_warp(&cfg.url_sonda)?;

    if !(WARP_INTERVALO_SONDA_MIN_S..=WARP_INTERVALO_SONDA_MAX_S).contains(&cfg.intervalo_sonda_s) {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            format!(
                "intervalo_sonda_s do WARP deve estar entre {WARP_INTERVALO_SONDA_MIN_S} e {WARP_INTERVALO_SONDA_MAX_S} s (recebido: {}).",
                cfg.intervalo_sonda_s
            ),
        )
        .com_regra("C7-13.1"));
    }

    Ok(())
}

/// Origem de autorização aceita para as operações C7 do `ajudante` (`C7-13.2` / emenda `C3-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemAutorizacao {
    Nivel3Direto,
    VigiaSaudeWarp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoProxyWarpGerir {
    Iniciar,
    Parar,
    Reiniciar,
    Recadastrar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoRuntimeNavegador {
    Instalar,
    Atualizar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlvoRuntimeNavegador {
    Playwright,
    Cloak,
}

/// Operações tipadas adicionadas à lista fechada do `ajudante` pela emenda `C7-13.2` (`C3-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operacao", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperacaoAjudanteC7 {
    ProxyWarpGerir {
        modo: ModoProxyWarpGerir,
        #[serde(default)]
        forcar_admin: bool,
    },
    NavegadorRuntimeGerir {
        modo: ModoRuntimeNavegador,
        alvo: AlvoRuntimeNavegador,
        versao: String,
        sha256_esperado: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assinatura_ed25519: Option<String>,
    },
}

impl OperacaoAjudanteC7 {
    /// Devolve o verbo canônico auditado em `proxy_warp_ajudante_ops` (`C7-13.2`).
    pub const fn verbo_canonico(&self) -> &'static str {
        match self {
            Self::ProxyWarpGerir { modo, .. } => match modo {
                ModoProxyWarpGerir::Iniciar => "proxy_warp_iniciar",
                ModoProxyWarpGerir::Parar => "proxy_warp_parar",
                ModoProxyWarpGerir::Reiniciar => "proxy_warp_reiniciar",
                ModoProxyWarpGerir::Recadastrar => "proxy_warp_recadastrar",
            },
            Self::NavegadorRuntimeGerir { modo, .. } => match modo {
                ModoRuntimeNavegador::Instalar => "navegador_runtime_instalar",
                ModoRuntimeNavegador::Atualizar => "navegador_runtime_atualizar",
            },
        }
    }
}

/// Metadados de autorização submetidos ao `ajudante` (`C7-13.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AutorizacaoAjudanteC7 {
    pub origem: OrigemAutorizacao,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solicitante_pessoa: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desafio_n3_hash: Option<String>,
}

/// Estado soberano de cooldown persistido no `ajudante` (`C7-13.2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoCooldownWarp {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_reinicio_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_recadastro_em: Option<i64>,
}

fn eh_versao_runtime_valida(versao: &str) -> bool {
    let bytes = versao.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if versao.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn dentro_de_cooldown(ultimo_em: Option<i64>, agora_s: i64, cooldown_s: i64) -> bool {
    match ultimo_em {
        Some(t) => agora_s < t.saturating_add(cooldown_s),
        None => false,
    }
}

/// Valida uma operação tipada do `ajudante` (`proxy_warp_gerir` ou `navegador_runtime_gerir`)
/// contra `OrigemAutorizacao` e os cooldowns soberanos (`300 s` reiniciar, `21.600 s` recadastrar).
pub fn validar_operacao_ajudante(
    op: &OperacaoAjudanteC7,
    auth: &AutorizacaoAjudanteC7,
    cooldown: &EstadoCooldownWarp,
    agora_s: i64,
) -> Result<&'static str, ErroC7> {
    match auth.origem {
        OrigemAutorizacao::VigiaSaudeWarp => {
            let OperacaoAjudanteC7::ProxyWarpGerir { modo, forcar_admin } = op else {
                return Err(ErroC7::proibido(
                    ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO,
                    "Origem vigia_saude_warp não pode executar navegador_runtime_gerir.",
                )
                .com_regra("C7-13.2"));
            };

            if *forcar_admin {
                return Err(ErroC7::proibido(
                    ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO,
                    "Origem vigia_saude_warp não pode definir forcar_admin=true.",
                )
                .com_regra("C7-13.2"));
            }

            match modo {
                ModoProxyWarpGerir::Reiniciar => {
                    if dentro_de_cooldown(
                        cooldown.ultimo_reinicio_em,
                        agora_s,
                        WARP_COOLDOWN_REINICIO_S,
                    ) {
                        return Err(ErroC7::muitas_requisicoes(
                            ERRO_PROXY_COOLDOWN_REINICIO,
                            format!(
                                "Cooldown soberano de reinício do WARP ativo ({WARP_COOLDOWN_REINICIO_S} s)."
                            ),
                        )
                        .com_regra("C7-13.2"));
                    }
                }
                ModoProxyWarpGerir::Recadastrar => {
                    if dentro_de_cooldown(
                        cooldown.ultimo_recadastro_em,
                        agora_s,
                        WARP_COOLDOWN_RECADASTRO_S,
                    ) {
                        return Err(ErroC7::muitas_requisicoes(
                            ERRO_PROXY_COOLDOWN_RECADASTRO,
                            format!(
                                "Cooldown soberano de recadastro do WARP ativo ({WARP_COOLDOWN_RECADASTRO_S} s)."
                            ),
                        )
                        .com_regra("C7-13.2"));
                    }
                }
                ModoProxyWarpGerir::Iniciar | ModoProxyWarpGerir::Parar => {
                    return Err(ErroC7::proibido(
                        ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO,
                        "Origem vigia_saude_warp só aceita reiniciar ou recadastrar.",
                    )
                    .com_regra("C7-13.2"));
                }
            }
        }
        OrigemAutorizacao::Nivel3Direto => {
            let solicitante_ok = auth
                .solicitante_pessoa
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let hash_ok = auth
                .desafio_n3_hash
                .as_deref()
                .is_some_and(|h| eh_hex_exato(h, 64));

            if !solicitante_ok || !hash_ok {
                return Err(ErroC7::proibido(
                    ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO,
                    "Origem nivel3_direto exige solicitante_pessoa e desafio_n3_hash (64 hex).",
                )
                .com_regra("C7-13.2"));
            }

            match op {
                OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Recadastrar,
                    forcar_admin: false,
                } => {
                    if dentro_de_cooldown(
                        cooldown.ultimo_recadastro_em,
                        agora_s,
                        WARP_COOLDOWN_RECADASTRO_S,
                    ) {
                        return Err(ErroC7::muitas_requisicoes(
                            ERRO_PROXY_COOLDOWN_RECADASTRO,
                            format!(
                                "Recadastro do WARP bloqueado pelo cooldown de {WARP_COOLDOWN_RECADASTRO_S} s (use forcar_admin=true sob auditoria Nível 3)."
                            ),
                        )
                        .com_regra("C7-15"));
                    }
                }
                OperacaoAjudanteC7::NavegadorRuntimeGerir {
                    alvo,
                    versao,
                    sha256_esperado,
                    assinatura_ed25519,
                    ..
                } => {
                    if !eh_versao_runtime_valida(versao) {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_PROXY_CONFIG_INVALIDA,
                            "Versão do runtime de navegador inválida (exigido ^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$ sem \"..\").",
                        )
                        .com_regra("C7-10.1"));
                    }
                    if !eh_hex_exato(sha256_esperado, 64) {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_PROXY_CONFIG_INVALIDA,
                            "sha256_esperado deve conter exatamente 64 caracteres hexadecimais.",
                        )
                        .com_regra("C7-10.1"));
                    }
                    if *alvo == AlvoRuntimeNavegador::Cloak
                        && assinatura_ed25519
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                    {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_PROXY_CONFIG_INVALIDA,
                            "Runtime cloak exige assinatura_ed25519 para verificação obrigatória.",
                        )
                        .com_regra("C7-10.1"));
                    }
                }
                OperacaoAjudanteC7::ProxyWarpGerir { .. } => {}
            }
        }
    }

    Ok(op.verbo_canonico())
}

// ============================================================================================
// C7-14 · Vigia de Saúde WARP, Máquina de Recuperação e Roteamento de Saída
// ============================================================================================

/// Estado operacional do serviço local WARP (`C7-14` / `proxy_warp_config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoWarp {
    Desligado,
    Iniciando,
    Saudavel,
    Degradado,
    VazamentoIp,
    Indisponivel,
}

impl EstadoWarp {
    pub const fn disponivel_para_rota(self) -> bool {
        matches!(self, Self::Saudavel)
    }
}

/// Amostra bruta retornada pela sonda HTTPS via `socks5h://127.0.0.1:<porta>` (`C7-14.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AmostraSondaWarp {
    pub respondeu_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_ip_saida: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_direto_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latencia_ms: Option<u32>,
}

/// Resultado da avaliação pura de uma sonda WARP (`C7-14.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoSondaWarp {
    pub estado: EstadoWarp,
    pub vazamento_detectado: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_saida_validado: Option<IpAddr>,
    pub motivo: String,
}

/// Avalia uma amostra da sonda WARP: se `ultimo_ip_saida == ip_direto_host`, pertencer aos IPs do
/// próprio host ou for privado/reservado/inválido/vazio, classifica obrigatoriamente como
/// `EstadoWarp::VazamentoIp` (nunca `Saudavel`).
pub fn avaliar_sonda_warp(
    amostra: &AmostraSondaWarp,
    ips_proprios_host: &[IpAddr],
) -> ResultadoSondaWarp {
    if !amostra.respondeu_ok {
        return ResultadoSondaWarp {
            estado: EstadoWarp::Degradado,
            vazamento_detectado: false,
            ip_saida_validado: None,
            motivo: "Sonda via túnel WARP falhou ou expirou.".to_owned(),
        };
    }

    let Some(ip_txt) = amostra
        .ultimo_ip_saida
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ResultadoSondaWarp {
            estado: EstadoWarp::VazamentoIp,
            vazamento_detectado: true,
            ip_saida_validado: None,
            motivo: "Sonda WARP respondeu sem IP de saída verificável.".to_owned(),
        };
    };

    let Ok(ip_saida) = ip_txt.parse::<IpAddr>() else {
        return ResultadoSondaWarp {
            estado: EstadoWarp::VazamentoIp,
            vazamento_detectado: true,
            ip_saida_validado: None,
            motivo: format!("IP de saída inválido retornado pela sonda WARP: \"{ip_txt}\"."),
        };
    };

    if ip_bloqueado_r12(ip_saida, ips_proprios_host) {
        return ResultadoSondaWarp {
            estado: EstadoWarp::VazamentoIp,
            vazamento_detectado: true,
            ip_saida_validado: None,
            motivo: "IP de saída do WARP é privado, reservado ou pertence ao próprio host."
                .to_owned(),
        };
    }

    let Some(ip_host_txt) = amostra
        .ip_direto_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ResultadoSondaWarp {
            estado: EstadoWarp::Degradado,
            vazamento_detectado: false,
            ip_saida_validado: None,
            motivo:
                "IP direto do host ausente; impossível comprovar ausência de vazamento do WARP."
                    .to_owned(),
        };
    };

    let Ok(ip_host) = ip_host_txt.parse::<IpAddr>() else {
        return ResultadoSondaWarp {
            estado: EstadoWarp::Degradado,
            vazamento_detectado: false,
            ip_saida_validado: None,
            motivo: format!(
                "IP direto do host ilegível (\"{ip_host_txt}\"); impossível comprovar ausência de vazamento do WARP."
            ),
        };
    };

    if ips_equivalentes_r12(ip_saida, ip_host) {
        return ResultadoSondaWarp {
            estado: EstadoWarp::VazamentoIp,
            vazamento_detectado: true,
            ip_saida_validado: None,
            motivo: "Vazamento detectado: IP de saída do WARP coincide com o IP direto do host."
                .to_owned(),
        };
    }

    ResultadoSondaWarp {
        estado: EstadoWarp::Saudavel,
        vazamento_detectado: false,
        ip_saida_validado: Some(ip_saida),
        motivo: "Túnel WARP saudável com IP público distinto do host.".to_owned(),
    }
}

/// Estado acumulado do vigia de saúde do WARP antes de processar uma nova sonda (`C7-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoVigiaWarp {
    pub falhas_seguidas: u32,
    pub reiniciou_neste_ciclo_falha: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_reinicio_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_recadastro_em: Option<i64>,
    pub intervalo_sonda_base_s: u32,
}

impl Default for EstadoVigiaWarp {
    fn default() -> Self {
        Self {
            falhas_seguidas: 0,
            reiniciou_neste_ciclo_falha: false,
            ultimo_reinicio_em: None,
            ultimo_recadastro_em: None,
            intervalo_sonda_base_s: WARP_INTERVALO_SONDA_PADRAO_S,
        }
    }
}

/// Ação de recuperação decidida pelo vigia de saúde WARP (`C7-14.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoRecuperacaoWarp {
    Nenhuma,
    Reiniciar,
    Recadastrar,
    AguardarCooldown,
    AlertarIndisponivel,
}

/// Saída da máquina pura de decisão de recuperação do vigia WARP (`C7-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DecisaoVigiaWarp {
    pub estado: EstadoWarp,
    pub falhas_seguidas: u32,
    pub reiniciou_neste_ciclo_falha: bool,
    pub acao: AcaoRecuperacaoWarp,
    pub avisar_admin: bool,
    pub proxima_sonda_s: u32,
}

/// Máquina pura de recuperação do vigia WARP (`C7-14.2`):
/// - `Saudavel`: zera contador e mantém cadência base;
/// - `2` falhas consecutivas ou `1` `VazamentoIp`: `Reiniciar` respeitando cooldown de `5 min`;
/// - persistência após reinício: `Recadastrar` respeitando cooldown de `6 h`;
/// - `>= 5` falhas consecutivas: reduz cadência para `600 s` e sinaliza `avisar_admin = true`
///   (`EstadoWarp::VazamentoIp` se houve vazamento de IP, senão `EstadoWarp::Indisponivel`),
///   continuando a tentar auto-recuperação (`Recadastrar` / `Reiniciar`) sempre que os respectivos
///   cooldowns (`6 h` / `5 min`) liberarem até recuperar.
pub fn decidir_recuperacao_warp(
    anterior: &EstadoVigiaWarp,
    sonda: &ResultadoSondaWarp,
    agora_s: i64,
) -> DecisaoVigiaWarp {
    let base_s = anterior
        .intervalo_sonda_base_s
        .clamp(WARP_INTERVALO_SONDA_MIN_S, WARP_INTERVALO_SONDA_MAX_S);

    if sonda.estado == EstadoWarp::Saudavel && !sonda.vazamento_detectado {
        return DecisaoVigiaWarp {
            estado: EstadoWarp::Saudavel,
            falhas_seguidas: 0,
            reiniciou_neste_ciclo_falha: false,
            acao: AcaoRecuperacaoWarp::Nenhuma,
            avisar_admin: false,
            proxima_sonda_s: base_s,
        };
    }

    let novas_falhas = anterior.falhas_seguidas.saturating_add(1);
    let eh_vazamento = sonda.vazamento_detectado || sonda.estado == EstadoWarp::VazamentoIp;
    let pode_reiniciar = !dentro_de_cooldown(
        anterior.ultimo_reinicio_em,
        agora_s,
        WARP_COOLDOWN_REINICIO_S,
    );
    let pode_recadastrar = !dentro_de_cooldown(
        anterior.ultimo_recadastro_em,
        agora_s,
        WARP_COOLDOWN_RECADASTRO_S,
    );

    if novas_falhas >= WARP_FALHAS_PARA_INDISPONIVEL {
        let estado_critico = if eh_vazamento {
            EstadoWarp::VazamentoIp
        } else {
            EstadoWarp::Indisponivel
        };

        let (acao, reiniciou) = if anterior.reiniciou_neste_ciclo_falha && pode_recadastrar {
            (AcaoRecuperacaoWarp::Recadastrar, true)
        } else if pode_reiniciar {
            (AcaoRecuperacaoWarp::Reiniciar, true)
        } else if pode_recadastrar {
            (AcaoRecuperacaoWarp::Recadastrar, true)
        } else {
            (
                AcaoRecuperacaoWarp::AlertarIndisponivel,
                anterior.reiniciou_neste_ciclo_falha,
            )
        };

        return DecisaoVigiaWarp {
            estado: estado_critico,
            falhas_seguidas: novas_falhas,
            reiniciou_neste_ciclo_falha: reiniciou,
            acao,
            avisar_admin: true,
            proxima_sonda_s: WARP_INTERVALO_INDISPONIVEL_S,
        };
    }

    let estado_falha = if eh_vazamento {
        EstadoWarp::VazamentoIp
    } else {
        EstadoWarp::Degradado
    };

    if anterior.reiniciou_neste_ciclo_falha {
        return DecisaoVigiaWarp {
            estado: estado_falha,
            falhas_seguidas: novas_falhas,
            reiniciou_neste_ciclo_falha: true,
            acao: if pode_recadastrar {
                AcaoRecuperacaoWarp::Recadastrar
            } else {
                AcaoRecuperacaoWarp::AguardarCooldown
            },
            avisar_admin: false,
            proxima_sonda_s: base_s,
        };
    }

    if eh_vazamento || novas_falhas >= WARP_FALHAS_PARA_REINICIAR {
        return DecisaoVigiaWarp {
            estado: estado_falha,
            falhas_seguidas: novas_falhas,
            reiniciou_neste_ciclo_falha: pode_reiniciar,
            acao: if pode_reiniciar {
                AcaoRecuperacaoWarp::Reiniciar
            } else {
                AcaoRecuperacaoWarp::AguardarCooldown
            },
            avisar_admin: false,
            proxima_sonda_s: base_s,
        };
    }

    DecisaoVigiaWarp {
        estado: estado_falha,
        falhas_seguidas: novas_falhas,
        reiniciou_neste_ciclo_falha: false,
        acao: AcaoRecuperacaoWarp::Nenhuma,
        avisar_admin: false,
        proxima_sonda_s: base_s,
    }
}

/// Preferência de roteamento de saída por domínio configurada pela pessoa (`C7-14.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferenciaRotaSaida {
    PcDepoisWarp,
    Warp,
    Pc,
    Direto,
}

/// Regra pessoal de roteamento em `navegador_rotas_saida` (`C7-14.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RotaSaidaPessoa {
    pub dominio_registravel: String,
    pub preferencia: PreferenciaRotaSaida,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_id: Option<String>,
    pub exigir_proxy: bool,
    pub incluir_subdominios: bool,
}

/// Estado observado do proxy do computador pareado para o host consultado (`C7-14.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoPcSaida {
    pub no_id: String,
    pub online: bool,
    pub proxy_habilitado_no_pc: bool,
    pub consentimento_pc08_valido: bool,
}

impl EstadoPcSaida {
    pub fn elegivel_para_rota(&self, no_id_rota: Option<&str>) -> bool {
        if let Some(esperado) = no_id_rota
            && self.no_id != esperado
        {
            return false;
        }
        self.online && self.proxy_habilitado_no_pc && self.consentimento_pc08_valido
    }
}

/// Saída efetiva escolhida pelo roteador de `C7-14.3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum SaidaRotaEscolhida {
    Pc { no_id: String },
    Warp,
    Direto,
}

fn extrair_host_para_rota(host_ou_url: &str) -> Result<String, ErroC7> {
    if host_ou_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            format!("Host ou URL contém caracteres de controle proibidos: \"{host_ou_url}\"."),
        )
        .com_regra("C7-14.3"));
    }
    let trimmed = host_ou_url.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            format!("Host ou URL inválido para escolha de rota de saída: \"{host_ou_url}\"."),
        )
        .com_regra("C7-14.3"));
    }

    let parsed = if trimmed.contains("://") {
        let u = Url::parse(trimmed).map_err(|_| {
            ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!("URL malformada para escolha de rota de saída: \"{host_ou_url}\"."),
            )
            .com_regra("C7-14.3")
        })?;
        if (u.scheme() != "http" && u.scheme() != "https")
            || !u.username().is_empty()
            || u.password().is_some()
        {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!(
                    "Esquema ou credenciais não permitidos em escolha de rota: \"{host_ou_url}\"."
                ),
            )
            .com_regra("C7-14.3"));
        }
        u
    } else {
        let autoridade = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
        if autoridade.is_empty() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                "Autoridade vazia para escolha de rota de saída.",
            )
            .com_regra("C7-14.3"));
        }
        if !autoridade.starts_with('[')
            && let Some((_, depois)) = autoridade.split_once(':')
            && (depois.is_empty() || !depois.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!(
                    "Autoridade malformada (porta ou esquema inválido) na rota: \"{host_ou_url}\"."
                ),
            )
            .com_regra("C7-14.3"));
        }
        let u = Url::parse(&format!("https://{trimmed}")).map_err(|_| {
            ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!("Host malformado para escolha de rota de saída: \"{host_ou_url}\"."),
            )
            .com_regra("C7-14.3")
        })?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!("Credenciais não permitidas no alvo de rota: \"{host_ou_url}\"."),
            )
            .com_regra("C7-14.3"));
        }
        u
    };

    let Some(h) = parsed.host_str() else {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            format!("Host ausente para escolha de rota de saída: \"{host_ou_url}\"."),
        )
        .com_regra("C7-14.3"));
    };
    let norm = normalizar_host_r12(h);
    if norm.is_empty() {
        return Err(ErroC7::entrada_invalida(
            ERRO_PROXY_CONFIG_INVALIDA,
            "Host vazio após normalização na escolha de rota de saída.",
        )
        .com_regra("C7-14.3"));
    }
    Ok(norm)
}

fn rota_casa_com_host(host_norm: &str, rota: &RotaSaidaPessoa) -> Option<(usize, bool)> {
    let dom = normalizar_host_r12(&rota.dominio_registravel);
    if dom.is_empty() || host_norm.is_empty() {
        return None;
    }
    if host_norm == dom {
        return Some((dom.len(), true));
    }
    if rota.incluir_subdominios && host_norm.ends_with(&format!(".{dom}")) {
        return Some((dom.len(), false));
    }
    None
}

/// Roteador puro de saída (`C7-14.3`): aplica `pc_depois_warp`, `warp`, `pc` e `direto` sobre
/// as rotas da pessoa respeitando `incluir_subdominios`, consentimento `PC-08` para PC e falha
/// fechada `503 proxy.saida_indisponivel` quando `exigir_proxy == true` (ou em preferência `pc`).
pub fn escolher_saida_rota(
    host: &str,
    rotas_pessoa: &[RotaSaidaPessoa],
    estado_pc: Option<&EstadoPcSaida>,
    estado_warp: EstadoWarp,
) -> Result<SaidaRotaEscolhida, ErroC7> {
    let host_norm = extrair_host_para_rota(host)?;

    let mut melhor: Option<(&RotaSaidaPessoa, usize, bool)> = None;
    for rota in rotas_pessoa {
        if let Some((len_dom, exato)) = rota_casa_com_host(&host_norm, rota) {
            let substituir = match melhor {
                None => true,
                Some((_, melhor_len, melhor_exato)) => {
                    len_dom > melhor_len || (len_dom == melhor_len && exato && !melhor_exato)
                }
            };
            if substituir {
                melhor = Some((rota, len_dom, exato));
            }
        }
    }

    let Some((rota, _, _)) = melhor else {
        return Ok(SaidaRotaEscolhida::Direto);
    };

    let pc_disponivel = estado_pc.filter(|pc| pc.elegivel_para_rota(rota.no_id.as_deref()));
    let warp_disponivel = estado_warp.disponivel_para_rota();

    match rota.preferencia {
        PreferenciaRotaSaida::Direto => Ok(SaidaRotaEscolhida::Direto),
        PreferenciaRotaSaida::Pc => {
            if let Some(pc) = pc_disponivel {
                Ok(SaidaRotaEscolhida::Pc {
                    no_id: pc.no_id.clone(),
                })
            } else {
                Err(ErroC7::indisponivel(
                    ERRO_PROXY_SAIDA_INDISPONIVEL,
                    "Saída exclusiva pelo proxy do PC indisponível (PC offline, proxy desligado ou sem consentimento PC-08 válido).",
                )
                .com_regra("C7-14.3"))
            }
        }
        PreferenciaRotaSaida::Warp => {
            if warp_disponivel {
                Ok(SaidaRotaEscolhida::Warp)
            } else if rota.exigir_proxy {
                Err(ErroC7::indisponivel(
                    ERRO_PROXY_SAIDA_INDISPONIVEL,
                    "Proxy WARP indisponível e a rota exige saída por proxy.",
                )
                .com_regra("C7-14.3"))
            } else {
                Ok(SaidaRotaEscolhida::Direto)
            }
        }
        PreferenciaRotaSaida::PcDepoisWarp => {
            if let Some(pc) = pc_disponivel {
                Ok(SaidaRotaEscolhida::Pc {
                    no_id: pc.no_id.clone(),
                })
            } else if warp_disponivel {
                Ok(SaidaRotaEscolhida::Warp)
            } else if rota.exigir_proxy {
                Err(ErroC7::indisponivel(
                    ERRO_PROXY_SAIDA_INDISPONIVEL,
                    "Proxy do PC e proxy WARP indisponíveis e a rota exige saída por proxy.",
                )
                .com_regra("C7-14.3"))
            } else {
                Ok(SaidaRotaEscolhida::Direto)
            }
        }
    }
}
