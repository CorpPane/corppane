//! Catálogo versionado e pinado das `8` CLIs oficiais de agentes (`AGT-08`, `M-63`, `P11`),
//! incluindo entrada homologada `antigravity` (`EP12-06(a)`), endurecimento `B-1` da em `origem_url`,
//! instalação `--ignore-scripts`, sanitização de ambiente anti-autoupdate e `spawn guard` fail-closed
//! com `O_NOFOLLOW` + cache por tupla `(dev, ino, size, mtime_ns, ctime_ns)` (`C8-20`, `C8-21`, `C8-22`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use nucleo_arquivos_eventos::texto::bytes_para_hex;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    EsquemaHttp, host_interno, ip_privado_ou_reservado, validar_url_sintaxe,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use url::Url;

use super::antidowngrade::mapear_erro_sqlite;
use super::{comparar_tempo_constante, detectar_sinais_m73, eh_hex_exato, validar_semver_estrito};

pub const TOTAL_CLIS_CATALOGO: usize = 8;
pub const ANTIGRAVITY_VERSAO_HOMOLOGADA: &str = "1.5.17";
pub const ANTIGRAVITY_SHA256_LINUX_X86_64: &str =
    "f3f384bd2c15a74a036ebc3b0a2f48695cc6e56523ba0f9524fb6e4c4adb3baa";
pub const ANTIGRAVITY_FLAGS_ACP: &[&str] = &["acp", "--stdio", "--disable-telemetry"];

const ALLOWLIST_HOSTS_OFICIAIS_CLI: &[&str] = &[
    "downloads.claude.ai",
    "releases.anthropic.com",
    "registry.npmjs.org",
    "dl.google.com",
    "edgedl.me.gvt1.com",
    "storage.googleapis.com",
    "github.com",
    "objects.githubusercontent.com",
    "nodejs.org",
    "releases.x.ai",
];

const VARIAVEIS_PERIGOSAS_REMOVER: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "ELECTRON_RUN_AS_NODE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Conjunto estritamente fechado dos `8` identificadores oficiais de CLI (`C8-20.2`, `053`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CliId {
    #[serde(rename = "claude")]
    Claude,
    #[serde(rename = "claude-agent-acp")]
    ClaudeAgentAcp,
    #[serde(rename = "gemini")]
    Gemini,
    #[serde(rename = "antigravity")]
    Antigravity,
    #[serde(rename = "opencode")]
    Opencode,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "grok")]
    Grok,
    #[serde(rename = "node-lts")]
    NodeLts,
}

impl CliId {
    pub const TODOS: [Self; TOTAL_CLIS_CATALOGO] = [
        Self::Claude,
        Self::ClaudeAgentAcp,
        Self::Gemini,
        Self::Antigravity,
        Self::Opencode,
        Self::Codex,
        Self::Grok,
        Self::NodeLts,
    ];

    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::ClaudeAgentAcp => "claude-agent-acp",
            Self::Gemini => "gemini",
            Self::Antigravity => "antigravity",
            Self::Opencode => "opencode",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::NodeLts => "node-lts",
        }
    }

    pub fn de_str(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "claude" => Ok(Self::Claude),
            "claude-agent-acp" => Ok(Self::ClaudeAgentAcp),
            "gemini" => Ok(Self::Gemini),
            "antigravity" => Ok(Self::Antigravity),
            "opencode" => Ok(Self::Opencode),
            "codex" => Ok(Self::Codex),
            "grok" => Ok(Self::Grok),
            "node-lts" => Ok(Self::NodeLts),
            _ => Err(Recusa::entrada_invalida(
                "cli.versao_nao_pinada: cli_id fora do catálogo fechado de 8 CLIs",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatoCli {
    #[serde(rename = "tar.gz")]
    TarGz,
    #[serde(rename = "tar.zst")]
    TarZst,
    #[serde(rename = "zip")]
    Zip,
    #[serde(rename = "tgz_npm")]
    TgzNpm,
    #[serde(rename = "binario")]
    Binario,
}

/// Entrada pinada de uma CLI no catálogo assinado (`C8-20.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaCatalogoCli {
    pub cli_id: CliId,
    pub versao_exata: String,
    pub alvo_plataforma: String,
    pub origem_url: String,
    pub formato: FormatoCli,
    pub tamanho_bytes: u64,
    pub sha256_artefato: String,
    pub sha256_binario_final: String,
    pub args_invocacao_pinados: Vec<String>,
    pub env_desabilitar_autoupdate: BTreeMap<String, String>,
}

fn env_padrao_anti_autoupdate() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("DISABLE_AUTOUPDATER".to_owned(), "1".to_owned());
    m.insert("GEMINI_CLI_DISABLE_AUTO_UPDATE".to_owned(), "1".to_owned());
    m.insert("GEMINI_TELEMETRY_ENABLED".to_owned(), "false".to_owned());
    m.insert("OPENCODE_DISABLE_AUTOUPDATE".to_owned(), "1".to_owned());
    m.insert("CODEX_DISABLE_UPDATE_CHECK".to_owned(), "1".to_owned());
    m.insert("NO_UPDATE_NOTIFIER".to_owned(), "1".to_owned());
    m.insert("npm_config_update_notifier".to_owned(), "false".to_owned());
    m
}

fn env_antigravity_ep12_06() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("DISABLE_AUTOUPDATER".to_owned(), "1".to_owned());
    m.insert("GEMINI_CLI_DISABLE_AUTO_UPDATE".to_owned(), "1".to_owned());
    m.insert("GEMINI_TELEMETRY_ENABLED".to_owned(), "false".to_owned());
    m.insert("NO_UPDATE_NOTIFIER".to_owned(), "1".to_owned());
    m
}

/// Catálogo oficial pinado compilado com exatamente as `8` CLIs homologadas (`C8-20.2`),
/// incluindo a entrada `antigravity` pós-`B1` (`EP12-06(a)`).
pub fn catalogo_pinado_oficial() -> Vec<EntradaCatalogoCli> {
    vec![
        EntradaCatalogoCli {
            cli_id: CliId::Claude,
            versao_exata: "2.1.45".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://registry.npmjs.org/@anthropic-ai/claude-code/-/claude-code-2.1.45.tgz"
                .to_owned(),
            formato: FormatoCli::TgzNpm,
            tamanho_bytes: 12_582_912,
            sha256_artefato: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
            sha256_binario_final:
                "1212121212121212121212121212121212121212121212121212121212121212".to_owned(),
            args_invocacao_pinados: vec!["--output-format".to_owned(), "stream-json".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::ClaudeAgentAcp,
            versao_exata: "0.9.3".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://registry.npmjs.org/@zed-industries/claude-code-acp/-/claude-code-acp-0.9.3.tgz"
                .to_owned(),
            formato: FormatoCli::TgzNpm,
            tamanho_bytes: 2_097_152,
            sha256_artefato: "2121212121212121212121212121212121212121212121212121212121212121"
                .to_owned(),
            sha256_binario_final:
                "2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
            args_invocacao_pinados: vec!["--stdio".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::Gemini,
            versao_exata: "0.18.4".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://registry.npmjs.org/@google/gemini-cli/-/gemini-cli-0.18.4.tgz"
                .to_owned(),
            formato: FormatoCli::TgzNpm,
            tamanho_bytes: 8_388_608,
            sha256_artefato: "3131313131313131313131313131313131313131313131313131313131313131"
                .to_owned(),
            sha256_binario_final:
                "3232323232323232323232323232323232323232323232323232323232323232".to_owned(),
            args_invocacao_pinados: vec!["--acp".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::Antigravity,
            versao_exata: ANTIGRAVITY_VERSAO_HOMOLOGADA.to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://dl.google.com/antigravity/releases/1.5.17/antigravity-linux-x86_64"
                .to_owned(),
            formato: FormatoCli::Binario,
            tamanho_bytes: 28_311_552,
            sha256_artefato: ANTIGRAVITY_SHA256_LINUX_X86_64.to_owned(),
            sha256_binario_final: ANTIGRAVITY_SHA256_LINUX_X86_64.to_owned(),
            args_invocacao_pinados: ANTIGRAVITY_FLAGS_ACP
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            env_desabilitar_autoupdate: env_antigravity_ep12_06(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::Opencode,
            versao_exata: "0.14.2".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://github.com/anomalyco/opencode/releases/download/v0.14.2/opencode-linux-x86_64.tar.gz"
                .to_owned(),
            formato: FormatoCli::TarGz,
            tamanho_bytes: 18_874_368,
            sha256_artefato: "4141414141414141414141414141414141414141414141414141414141414141"
                .to_owned(),
            sha256_binario_final:
                "4242424242424242424242424242424242424242424242424242424242424242".to_owned(),
            args_invocacao_pinados: vec!["acp".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::Codex,
            versao_exata: "0.42.0".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://registry.npmjs.org/@openai/codex/-/codex-0.42.0.tgz".to_owned(),
            formato: FormatoCli::TgzNpm,
            tamanho_bytes: 16_777_216,
            sha256_artefato: "5151515151515151515151515151515151515151515151515151515151515151"
                .to_owned(),
            sha256_binario_final:
                "5252525252525252525252525252525252525252525252525252525252525252".to_owned(),
            args_invocacao_pinados: vec!["app-server".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::Grok,
            versao_exata: "1.2.0".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://releases.x.ai/grok-cli/1.2.0/grok-linux-x86_64.tar.gz".to_owned(),
            formato: FormatoCli::TarGz,
            tamanho_bytes: 14_680_064,
            sha256_artefato: "6161616161616161616161616161616161616161616161616161616161616161"
                .to_owned(),
            sha256_binario_final:
                "6262626262626262626262626262626262626262626262626262626262626262".to_owned(),
            args_invocacao_pinados: vec!["acp".to_owned(), "--stdio".to_owned()],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
        EntradaCatalogoCli {
            cli_id: CliId::NodeLts,
            versao_exata: "22.14.0".to_owned(),
            alvo_plataforma: "linux-x86_64".to_owned(),
            origem_url: "https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-x64.tar.gz".to_owned(),
            formato: FormatoCli::TarGz,
            tamanho_bytes: 25_165_824,
            sha256_artefato: "7171717171717171717171717171717171717171717171717171717171717171"
                .to_owned(),
            sha256_binario_final:
                "7272727272727272727272727272727272727272727272727272727272727272".to_owned(),
            args_invocacao_pinados: vec![],
            env_desabilitar_autoupdate: env_padrao_anti_autoupdate(),
        },
    ]
}

/// Valida que `(cli_id, versao_exata, alvo_plataforma)` existe no catálogo pinado assinado,
/// recusando `latest`, faixas (`^`, `~`, `*`, `>=`), path traversal (`..`) ou versões fora do catálogo (`400 cli.versao_nao_pinada`).
pub fn validar_versao_cli_pinada<'a>(
    catalogo: &'a [EntradaCatalogoCli],
    cli_id: CliId,
    versao_exata: &str,
    alvo_plataforma: &str,
) -> Result<&'a EntradaCatalogoCli, Recusa> {
    if !validar_semver_estrito(versao_exata, 3) {
        return Err(Recusa::entrada_invalida(
            "cli.versao_nao_pinada: versão deve ser SemVer literal exata (proibido latest/faixas/..)",
        ));
    }
    catalogo
        .iter()
        .find(|e| {
            e.cli_id == cli_id
                && e.versao_exata == versao_exata
                && e.alvo_plataforma == alvo_plataforma
        })
        .ok_or_else(|| {
            Recusa::entrada_invalida(
                "cli.versao_nao_pinada: versão ou alvo fora do catálogo pinado assinado",
            )
        })
}

/// Validação sintática e de allowlist oficial fechada (`B-1`, `#5`):
/// - rejeita `<= 0x20`, `0x7F`, `\`, `@`, `?`, `#`, `%` (impede bypass por `%2e%2e`/`%00`/`%20`/`%2f`/`%5c`),
///   whitespace Unicode e `M-73`;
/// - exige `https://`, porta estritamente `443`, sem userinfo/query/fragmento, sem `..` e host na allowlist fechada.
pub fn validar_origem_url_sintaxe_b1(url_str: &str) -> Result<Url, Recusa> {
    if url_str.is_empty() || url_str.len() > 512 {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: tamanho fora do limite",
        ));
    }
    if url_str
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'\\' | b'@' | b'?' | b'#' | b'%'))
    {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: espaço, controle, '%', barra invertida, '@', '?' ou '#' proibido (B-1)",
        ));
    }
    if url_str.chars().any(char::is_whitespace) || !detectar_sinais_m73(url_str).is_empty() {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: whitespace Unicode ou caractere M-73 proibido (B-1)",
        ));
    }
    if !url_str.starts_with("https://") {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: esquema exige estritamente https://",
        ));
    }
    // Valida o caminho bruto antes da normalização de dot-segments feita pelo parser `Url::parse` (`R2-D` / `B-1`).
    let resto_bruto = &url_str["https://".len()..];
    let Some(pos_barra) = resto_bruto.find('/') else {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: caminho de artefato ausente",
        ));
    };
    let caminho_bruto = &resto_bruto[pos_barra..];
    if caminho_bruto.len() <= 1
        || caminho_bruto
            .split('/')
            .skip(1)
            .any(|seg| seg == "." || seg == "..")
    {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: caminho bruto contém segmento '.' ou '..' proibido (B-1)",
        ));
    }

    let validada = validar_url_sintaxe(url_str)?;
    if validada.esquema != EsquemaHttp::Https || validada.porta != 443 {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: exige estritamente https:// na porta 443",
        ));
    }
    if !validada.url.username().is_empty()
        || validada.url.password().is_some()
        || validada.url.query().is_some()
        || validada.url.fragment().is_some()
    {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: userinfo, query ou fragmento proibidos",
        ));
    }
    if validada.url.path().len() <= 1 || validada.url.path().contains("..") {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: caminho de artefato ausente ou inválido",
        ));
    }
    for seg in validada.url.path().split('/').skip(1) {
        if seg == "." || seg == ".." {
            return Err(Recusa::entrada_invalida(
                "cli.origem_url_invalida: segmento de caminho proibido",
            ));
        }
    }

    let host_norm = validada.host.to_ascii_lowercase();
    if host_interno(&host_norm) {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: host interno proibido (R12)",
        ));
    }
    if !ALLOWLIST_HOSTS_OFICIAIS_CLI.contains(&host_norm.as_str()) {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: host fora da allowlist oficial fechada de CLIs",
        ));
    }
    Ok(validada.url)
}

/// Validador Rust correspondente ao endurecimento **`B-1` (`#5`)** + guarda SSRF `R12` (`C8-21.2`).
pub fn validar_origem_url(url_str: &str, ips_resolvidos: &[IpAddr]) -> Result<Url, Recusa> {
    let url = validar_origem_url_sintaxe_b1(url_str)?;
    if ips_resolvidos.is_empty() {
        return Err(Recusa::entrada_invalida(
            "cli.origem_url_invalida: resolução DNS vazia",
        ));
    }
    for &ip in ips_resolvidos {
        if ip_privado_ou_reservado(ip) {
            return Err(Recusa::entrada_invalida(
                "cli.origem_url_invalida: host resolve para IP privado ou reservado (R12)",
            ));
        }
    }

    Ok(url)
}

/// Sanitiza o ambiente de execução de uma CLI gerenciada (`C8-20.3`):
/// remove variáveis de injeção/proxy (`LD_PRELOAD`, `NODE_OPTIONS`, etc.) e injeta
/// todas as travas de auto-update/telemetria obrigatórias do catálogo.
pub fn sanitizar_ambiente_cli(
    ambiente_base: &BTreeMap<String, String>,
    entrada: &EntradaCatalogoCli,
) -> BTreeMap<String, String> {
    let mut limpo = BTreeMap::new();
    for (k, v) in ambiente_base {
        if VARIAVEIS_PERIGOSAS_REMOVER
            .iter()
            .any(|p| p.eq_ignore_ascii_case(k))
        {
            continue;
        }
        if k.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            continue;
        }
        limpo.insert(k.clone(), v.clone());
    }

    for (k, v) in env_padrao_anti_autoupdate() {
        limpo.insert(k, v);
    }
    for (k, v) in &entrada.env_desabilitar_autoupdate {
        limpo.insert(k.clone(), v.clone());
    }
    limpo
}

/// Monta os argumentos determinísticos para extração/instalação de tarball npm pinado,
/// garantindo `--ignore-scripts` em todas as invocações (`C8-21.2`).
pub fn montar_args_instalacao_npm_tgz(
    tarball_local: &Path,
    prefixo_destino: &Path,
) -> Result<Vec<String>, Recusa> {
    let tb = tarball_local
        .to_str()
        .ok_or_else(|| Recusa::entrada_invalida("cli.caminho_invalido"))?;
    let pref = prefixo_destino
        .to_str()
        .ok_or_else(|| Recusa::entrada_invalida("cli.caminho_invalido"))?;
    if tb.is_empty() || pref.is_empty() || tb.contains('\0') || pref.contains('\0') {
        return Err(Recusa::entrada_invalida("cli.caminho_invalido"));
    }
    Ok(vec![
        "install".to_owned(),
        "--ignore-scripts".to_owned(),
        "--offline".to_owned(),
        "--no-audit".to_owned(),
        "--no-fund".to_owned(),
        "--prefix".to_owned(),
        pref.to_owned(),
        tb.to_owned(),
    ])
}

/// Tupla de metadados do descritor aberto usada pelo cache do `spawn guard` (`C8-21.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TuplaMetadadosArquivo {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoGuardaSpawn {
    pub veio_do_cache: bool,
    pub sha256_confirmado: String,
    pub tupla: TuplaMetadadosArquivo,
}

/// Limite máximo de entradas em memória no cache do `GuardaSpawnCli` (`#16`).
pub const MAX_ENTRADAS_CACHE_SPAWN_CLI: usize = 256;

/// Guarda fail-closed pré-`spawn` para CLIs gerenciadas (`C8-21.3`, `TC8-14`, `TC8-31`, `#5`, `#16`):
/// - rejeita symlinks em qualquer componente ancestral ou na folha e abre com `O_NOFOLLOW | O_NONBLOCK`;
/// - confirma `is_file()` e ausência total de bits de escrita e SUID/SGID (`(mode & 0o6222) == 0`, ex. `0555`/`0444`);
/// - calcula `SHA-256` em streaming (buffer `64 KiB`) e compara em tempo constante contra `sha256_esperado`;
/// - cacheia resultados válidos (teto `<= 256` entradas) por `(caminho, dev, ino, size, mtime_ns, ctime_ns)`.
#[derive(Debug, Default)]
pub struct GuardaSpawnCli {
    cache: Mutex<HashMap<PathBuf, (TuplaMetadadosArquivo, String)>>,
}

#[cfg(all(unix, target_os = "linux", target_arch = "x86_64"))]
const FLAG_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(all(unix, target_os = "linux", target_arch = "aarch64"))]
const FLAG_O_NOFOLLOW: i32 = 0x0001_0000;
#[cfg(all(unix, target_os = "macos"))]
const FLAG_O_NOFOLLOW: i32 = 0x0000_0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        target_os = "macos"
    ))
))]
const FLAG_O_NOFOLLOW: i32 = 0x0002_0000;

#[cfg(all(unix, target_os = "linux"))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0800;
#[cfg(all(unix, target_os = "macos"))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0004;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0800;

fn abrir_sem_seguir_symlink(caminho: &Path) -> Result<File, Recusa> {
    // Valida todos os componentes ancestrais contra symlinks (`#5`).
    let mut prefixo = PathBuf::new();
    for comp in caminho.components() {
        prefixo.push(comp.as_os_str());
        if prefixo == caminho {
            break;
        }
        let meta = fs::symlink_metadata(&prefixo).map_err(|_| {
            Recusa::erro_interno(
                "cli.integridade_violada: diretório ancestral da CLI ausente ou inacessível",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Recusa::erro_interno(
                "cli.integridade_violada: componente ancestral da CLI é symlink ou não-diretório",
            ));
        }
    }

    let lmeta = fs::symlink_metadata(caminho).map_err(|_| {
        Recusa::erro_interno("cli.integridade_violada: executável da CLI ausente ou inacessível")
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(Recusa::erro_interno(
            "cli.integridade_violada: executável da CLI é symlink ou não é arquivo regular",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(FLAG_O_NOFOLLOW | FLAG_O_NONBLOCK);
    }
    opts.open(caminho).map_err(|_| {
        Recusa::erro_interno(
            "cli.integridade_violada: falha ao abrir executável da CLI com O_NOFOLLOW | O_NONBLOCK",
        )
    })
}

fn extrair_tupla_e_validar_somente_leitura(
    arquivo: &File,
) -> Result<TuplaMetadadosArquivo, Recusa> {
    let meta = arquivo.metadata().map_err(|_| {
        Recusa::erro_interno("cli.integridade_violada: falha ao executar fstat no executável")
    })?;
    if !meta.is_file() {
        return Err(Recusa::erro_interno(
            "cli.integridade_violada: descritor aberto não corresponde a arquivo regular",
        ));
    }

    #[cfg(unix)]
    {
        let modo = meta.mode();
        if (modo & 0o6222) != 0 {
            return Err(Recusa::erro_interno(format!(
                "cli.integridade_violada: executável possui bit de escrita ou SUID/SGID ativo (modo {:04o}; exigido 0555/0444)",
                modo & 0o7777
            )));
        }
        let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
        let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
        Ok(TuplaMetadadosArquivo {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns,
            ctime_ns,
        })
    }
    #[cfg(not(unix))]
    {
        if !meta.permissions().readonly() {
            return Err(Recusa::erro_interno(
                "cli.integridade_violada: executável da CLI gravável (exigido somente leitura)",
            ));
        }
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        Ok(TuplaMetadadosArquivo {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_ns,
            ctime_ns: mtime_ns,
        })
    }
}

fn calcular_sha256_streaming(mut arquivo: File) -> Result<String, Recusa> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = arquivo.read(&mut buf).map_err(|_| {
            Recusa::erro_interno("cli.integridade_violada: falha ao ler bytes do executável")
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(bytes_para_hex(&digest))
}

impl GuardaSpawnCli {
    pub fn nova() -> Self {
        Self::default()
    }

    fn invalidar_entrada_cache(&self, caminho_binario: &Path) {
        match self.cache.lock() {
            Ok(mut guard) => {
                guard.remove(caminho_binario);
            }
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.remove(caminho_binario);
            }
        }
    }

    /// Verifica o executável da CLI antes do `spawn`. Se `forcar_recalculo = true`, ignora o cache.
    /// Em qualquer erro (permissão gravável/SUID/SGID, symlink, `fstat`, I/O ou divergência de SHA-256),
    /// invalida imediatamente a entrada em cache antes de propagar `Err` (`R3-A`).
    pub fn verificar_antes_de_executar(
        &self,
        caminho_binario: &Path,
        sha256_esperado: &str,
        forcar_recalculo: bool,
    ) -> Result<ResultadoGuardaSpawn, Recusa> {
        let res = self.verificar_interno(caminho_binario, sha256_esperado, forcar_recalculo);
        if res.is_err() {
            self.invalidar_entrada_cache(caminho_binario);
        }
        res
    }

    fn verificar_interno(
        &self,
        caminho_binario: &Path,
        sha256_esperado: &str,
        forcar_recalculo: bool,
    ) -> Result<ResultadoGuardaSpawn, Recusa> {
        if !eh_hex_exato(sha256_esperado, 64, true) {
            return Err(Recusa::erro_interno(
                "cli.integridade_violada: sha256 esperado inválido",
            ));
        }

        let arquivo = abrir_sem_seguir_symlink(caminho_binario)?;
        let tupla = extrair_tupla_e_validar_somente_leitura(&arquivo)?;

        if !forcar_recalculo
            && let Ok(guard) = self.cache.lock()
            && let Some((tupla_cached, hash_cached)) = guard.get(caminho_binario)
            && *tupla_cached == tupla
            && comparar_tempo_constante(hash_cached.as_bytes(), sha256_esperado.as_bytes())
        {
            return Ok(ResultadoGuardaSpawn {
                veio_do_cache: true,
                sha256_confirmado: hash_cached.clone(),
                tupla,
            });
        }

        let calculado = calcular_sha256_streaming(arquivo)?;
        if !comparar_tempo_constante(calculado.as_bytes(), sha256_esperado.as_bytes()) {
            return Err(Recusa::erro_interno(
                "cli.integridade_violada: divergência de SHA-256 detectada antes do spawn",
            ));
        }

        if let Ok(mut guard) = self.cache.lock() {
            if !guard.contains_key(caminho_binario)
                && guard.len() >= MAX_ENTRADAS_CACHE_SPAWN_CLI
                && let Some(chave_antiga) = guard.keys().next().cloned()
            {
                guard.remove(&chave_antiga);
            }
            guard.insert(caminho_binario.to_path_buf(), (tupla, calculado.clone()));
        }
        Ok(ResultadoGuardaSpawn {
            veio_do_cache: false,
            sha256_confirmado: calculado,
            tupla,
        })
    }
}

/// Registro para persistir uma CLI instalada na tabela `clis_instaladas` (`053`).
#[derive(Debug, Clone)]
pub struct RegistroCliInstalada {
    pub id: String,
    pub cli_id: CliId,
    pub no_id: Option<String>,
    pub alvo_plataforma: String,
    pub versao_exata: String,
    pub origem_url: String,
    pub sha256_artefato: String,
    pub sha256_binario_final: String,
    pub caminho_rel: String,
    pub ativa: bool,
    pub instalada_por: String,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: String,
    pub agora_s: i64,
}

/// Operações SQLite tipadas sobre `clis_instaladas` (`053`).
#[derive(Debug, Clone)]
pub struct RepositorioClis {
    pool: SqlitePool,
}

impl RepositorioClis {
    pub fn novo(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn registrar_cli_instalada(&self, reg: &RegistroCliInstalada) -> Result<(), Recusa> {
        if !validar_semver_estrito(&reg.versao_exata, 3) {
            return Err(Recusa::entrada_invalida("cli.versao_nao_pinada"));
        }
        validar_origem_url_sintaxe_b1(&reg.origem_url)?;
        if !eh_hex_exato(&reg.sha256_artefato, 64, true)
            || !eh_hex_exato(&reg.sha256_binario_final, 64, true)
            || !eh_hex_exato(&reg.desafio_n3_hash, 64, true)
        {
            return Err(Recusa::entrada_invalida("cli.hash_invalido"));
        }

        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão clis"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar transação clis"))?;

        let resultado: Result<(), Recusa> = async {
            if reg.ativa {
                sqlx::query(
                    "UPDATE clis_instaladas
                        SET ativa = 0, verificada_em = ?1
                      WHERE cli_id = ?2 AND COALESCE(no_id, '__base__') = COALESCE(?3, '__base__') AND ativa = 1",
                )
                .bind(reg.agora_s)
                .bind(reg.cli_id.como_str())
                .bind(&reg.no_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "falha ao desativar CLI anterior"))?;
            }

            sqlx::query(
                "INSERT INTO clis_instaladas (
                    id, cli_id, no_id, alvo_plataforma, versao_exata, origem_url,
                    sha256_artefato, sha256_binario_final, caminho_rel,
                    autoupdate_desligado, somente_leitura_ok, ativa, estado,
                    instalada_por, desafio_n3_id, desafio_n3_hash, instalada_em, verificada_em
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9,
                    1, 1, ?10, 'instalada',
                    ?11, ?12, ?13, ?14, ?14
                 )",
            )
            .bind(&reg.id)
            .bind(reg.cli_id.como_str())
            .bind(&reg.no_id)
            .bind(&reg.alvo_plataforma)
            .bind(&reg.versao_exata)
            .bind(&reg.origem_url)
            .bind(&reg.sha256_artefato)
            .bind(&reg.sha256_binario_final)
            .bind(&reg.caminho_rel)
            .bind(i64::from(reg.ativa))
            .bind(&reg.instalada_por)
            .bind(&reg.desafio_n3_id)
            .bind(&reg.desafio_n3_hash)
            .bind(reg.agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao inserir clis_instaladas"))?;
            Ok(())
        }
        .await;

        match resultado {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar clis_instaladas"))?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Marca uma CLI como `corrompida` e `ativa = 0` quando o `spawn guard` detectar adulteração (`C8-21.3`).
    pub async fn marcar_corrompida(&self, id: &str, agora_s: i64) -> Result<(), Recusa> {
        let res = sqlx::query(
            "UPDATE clis_instaladas
                SET estado = 'corrompida',
                    ativa = 0,
                    somente_leitura_ok = 0,
                    verificada_em = ?1
              WHERE id = ?2",
        )
        .bind(agora_s)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao marcar CLI corrompida"))?;
        if res.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("cli.nao_encontrada"));
        }
        Ok(())
    }

    /// Marca uma versão inativa como `removida` (recusa `409` se `ativa == 1`, `C8-22`).
    pub async fn remover_versao_inativa(&self, id: &str, agora_s: i64) -> Result<(), Recusa> {
        let row = sqlx::query("SELECT ativa FROM clis_instaladas WHERE id = ?1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao consultar CLI para remoção"))?
            .ok_or_else(|| Recusa::nao_encontrado("cli.nao_encontrada"))?;
        let ativa: i64 = row
            .try_get("ativa")
            .map_err(|e| Recusa::erro_interno(format!("coluna ativa: {e}")))?;
        if ativa == 1 {
            return Err(Recusa::conflito(
                "cli.ativa_nao_pode_remover: versão ativa não pode ser removida",
            ));
        }
        sqlx::query(
            "UPDATE clis_instaladas SET estado = 'removida', verificada_em = ?1 WHERE id = ?2",
        )
        .bind(agora_s)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao remover CLI inativa"))?;
        Ok(())
    }
}
