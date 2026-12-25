#![forbid(unsafe_code)]

//! Domínio puro do navegador gerenciado e captura CDP (`C7-06`, `C7-07`, `C7-08`, `C7-10.2`):
//! - **C7-06:** perfis isolados (`persistente_pessoa`, `persistente_funcionario`, `persistente_site`,
//!   `efemero`), motor opcional `cloak` com recuo estruturado para `chrome`, limites de ociosidade,
//!   instâncias simultâneas e abas, sanitização de URLs de restauração (`<= 15`, `<= 24 h`) e
//!   recusa de importação de cookies em perfil efêmero;
//! - **C7-07:** construtor determinístico das 11 flags obrigatórias do Chrome (`--remote-debugging-pipe`),
//!   validador contra flags proibidas (`=valor`/case) e enum fechada dos 20 comandos UDS com rejeição
//!   explícita de CDP cru;
//! - **C7-08:** validação de screencast, cadência adaptativa (`12 → 2 → 0 FPS`), lote de entrada
//!   interativa, guarda `modo_controle == observar`, auditoria de URL sem vazamento e opções
//!   tipadas de `ler_pagina`/`localizar_elemento` (`C7-08.4`, mundo isolado e script fixo);
//! - **C7-10.2:** guarda anti-SSRF `R12` de navegador com faixas IPv4/IPv6 (incluindo IPv4 embutido
//!   em `::ffff:0:0/96`, NAT64 `64:ff9b::/96` e 6to4 `2002::/16`), IPs próprios do host, nomes
//!   internos e exceção estrita de desenvolvimento local (`ExcecaoDevLocal`).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use nucleo_fundacao::ssrf::{ipv4_privado_ou_reservado, ipv6_privado_ou_reservado};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::c7::{
    ERRO_CDP_CRU_PROIBIDO, ERRO_COMANDO_UDS_INVALIDO, ERRO_EFEMERO_SEM_COOKIES,
    ERRO_ENTRADA_INVALIDA, ERRO_EXCECAO_DEV_INVALIDA, ERRO_FLAG_CHROME_OBRIGATORIA_AUSENTE,
    ERRO_FLAG_CHROME_PROIBIDA, ERRO_LIMITE_ABAS, ERRO_PAYLOAD_EXCEDIDO, ERRO_PERFIL_INVALIDO,
    ERRO_SCREENCAST_INVALIDO, ERRO_SOMENTE_OBSERVACAO, ERRO_SSRF_DESTINO_BLOQUEADO,
    ERRO_SSRF_ESQUEMA_PROIBIDO, ErroC7, eh_hex_exato,
};
use crate::cookies_util::dominio_raiz;

// ── Constantes normativas C7-06 ─────────────────────────────────────────────────────────────

pub const OCIOSO_MIN_MIN: u32 = 2;
pub const OCIOSO_MIN_MAX: u32 = 120;
pub const OCIOSO_MIN_PADRAO: u32 = 15;
pub const OCIOSO_MIN_EFEMERO_PADRAO: u32 = 10;
pub const OCIOSO_MIN_EFEMERO_MAX: u32 = 10;

pub const MAX_LIGADOS_MIN: usize = 1;
pub const MAX_LIGADOS_MAX: usize = 8;
pub const MAX_LIGADOS_PADRAO: usize = 2;

pub const MAX_ABAS_MIN: usize = 1;
pub const MAX_ABAS_MAX: usize = 8;
pub const MAX_ABAS_PADRAO: usize = 8;

pub const MAX_URLS_RESTAURACAO: usize = 15;
pub const RETENCAO_URLS_RESTAURACAO_S: i64 = 86_400;
pub const TIMEOUT_BROWSER_CLOSE_S: u64 = 5;

// ── Constantes normativas C7-07 ─────────────────────────────────────────────────────────────

pub const IP_PROXY_SAIDA_PADRAO: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 7);
pub const PORTA_PROXY_SAIDA_PADRAO: u16 = 3_128;

/// Flags de linha de comando do Chromium estritamente proibidas em `C7-07.1`.
pub const FLAGS_CHROME_PROIBIDAS: &[&str] = &[
    "remote-debugging-port",
    "remote-debugging-address",
    "remote-allow-origins",
    "no-sandbox",
    "disable-setuid-sandbox",
    "disable-namespace-sandbox",
    "disable-seccomp-filter-sandbox",
    "disable-gpu-sandbox",
    "single-process",
    "no-zygote",
    "disable-web-security",
    "disable-site-isolation-trials",
    "disable-features",
    "ignore-certificate-errors",
    "ignore-certificate-errors-spki-list",
    "allow-running-insecure-content",
    "load-extension",
    "disable-extensions-except",
    "no-proxy-server",
    "proxy-pac-url",
    "proxy-auto-detect",
];

/// Prefixos de domínios CDP crus nunca expostos diretamente no soquete UDS (`C7-07.3`).
pub const DOMINIOS_CDP_CRUS_PROIBIDOS: &[&str] = &[
    "network.",
    "storage.",
    "target.",
    "browser.",
    "runtime.",
    "page.",
    "input.",
    "fetch.",
    "emulation.",
    "dom.",
    "debugger.",
    "security.",
    "systeminfo.",
    "io.",
    "profiler.",
    "tracing.",
];

// ── Constantes normativas C7-08 ─────────────────────────────────────────────────────────────

pub const SCREENCAST_QUALIDADE_MIN: u8 = 1;
pub const SCREENCAST_QUALIDADE_MAX: u8 = 72;
pub const SCREENCAST_MAX_LARGURA: u32 = 1_920;
pub const SCREENCAST_MAX_ALTURA: u32 = 1_200;

pub const VIEWPORT_LARGURA_MIN: u32 = 320;
pub const VIEWPORT_LARGURA_MAX: u32 = 2_560;
pub const VIEWPORT_ALTURA_MIN: u32 = 320;
pub const VIEWPORT_ALTURA_MAX: u32 = 1_600;
pub const DPR_MIN: f64 = 1.0;
pub const DPR_MAX: f64 = 2.0;

pub const MAX_QUADRO_BYTES: usize = 512 * 1024;
pub const MAX_QUADROS_EM_VOO: usize = 1;
pub const DURACAO_MAX_SESSAO_ASSISTIDA_S: u64 = 28_800;

pub const FPS_ATIVO: u8 = 12;
pub const FPS_OCIOSO: u8 = 2;
pub const FPS_PAUSADO: u8 = 0;
pub const TEMPO_PARA_OCIOSO_S: u64 = 5;
pub const PAUSA_ABA_OCULTA_DESKTOP_S: u64 = 120;
pub const PAUSA_ABA_OCULTA_MOBILE_S: u64 = 30;

pub const ENTRADA_LOTE_MIN: usize = 1;
pub const ENTRADA_LOTE_MAX: usize = 32;
pub const MAX_PONTOS_TOQUE: usize = 10;
pub const MAX_COLAR_BYTES: usize = 64 * 1024;
pub const MAX_COPIAR_BYTES: usize = 256 * 1024;
pub const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;

// ── Leitura da página e localização de elemento (`C7-08.4`) ─────────────────────────────────

/// Teto da resposta serializada de `ler_pagina` (texto, links, campos e botões).
pub const MAX_LER_PAGINA_BYTES: usize = 256 * 1024;
/// Teto de seletor CSS e de texto de busca aceitos em `ler_pagina`/`localizar_elemento`.
pub const MAX_SELETOR_ELEMENTO_BYTES: usize = 512;
pub const MAX_TEXTO_ELEMENTO_BYTES: usize = 512;
pub const LER_PAGINA_CARACTERES_PADRAO: u32 = 20_000;
pub const LER_PAGINA_CARACTERES_MAX: u32 = 100_000;
pub const LER_PAGINA_ITENS_PADRAO: u32 = 150;
pub const LER_PAGINA_ITENS_MAX: u32 = 500;
pub const LOCALIZAR_INDICE_MAX: u32 = 999;

// ── Constantes normativas C7-10.2 ───────────────────────────────────────────────────────────

pub const MAX_URL_NAVEGADOR_LEN: usize = 2_048;

/// Portas reservadas de infraestrutura que jamais podem ser liberadas em `ExcecaoDevLocal`.
pub const PORTAS_RESERVADAS_DEV_LOCAL: &[u16] = &[
    22,     // sshd
    3_128,  // proxy de saída R12
    3_306,  // MySQL / MariaDB
    5_432,  // PostgreSQL
    6_379,  // Redis
    9_200,  // Elasticsearch / OpenSearch HTTP
    9_300,  // Elasticsearch / OpenSearch transport
    11_211, // Memcached
    27_017, // MongoDB
    40_100, // proxy local WARP
];

const IP_METADATA_CLOUD: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

// ============================================================================================
// C7-06 · Perfis isolados, motor opcional `cloak`, cotas e restauração de abas
// ============================================================================================

/// Classificação fechada dos perfis gerenciados de navegador no nó (`C7-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoPerfil {
    PersistentePessoa,
    PersistenteFuncionario,
    PersistenteSite,
    Efemero,
}

impl TipoPerfil {
    pub const fn eh_efemero(self) -> bool {
        matches!(self, Self::Efemero)
    }

    pub const fn eh_persistente(self) -> bool {
        !self.eh_efemero()
    }

    pub const fn ocioso_min_padrao(self) -> u32 {
        match self {
            Self::Efemero => OCIOSO_MIN_EFEMERO_PADRAO,
            Self::PersistentePessoa | Self::PersistenteFuncionario | Self::PersistenteSite => {
                OCIOSO_MIN_PADRAO
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PersistentePessoa => "persistente_pessoa",
            Self::PersistenteFuncionario => "persistente_funcionario",
            Self::PersistenteSite => "persistente_site",
            Self::Efemero => "efemero",
        }
    }
}

/// Motor de execução CDP suportado pelo daemon (`C7-06.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotorNavegador {
    Chrome,
    Cloak,
}

impl MotorNavegador {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Cloak => "cloak",
        }
    }
}

/// Estado observado dos pré-requisitos do motor opcional `cloak` (sem carregar a chave bruta).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DisponibilidadeCloak {
    pub binario_verificado: bool,
    pub assinatura_ed25519_valida: bool,
    pub chave_licenca_presente: bool,
    pub sessoes_cloak_ativas: usize,
    pub limite_sessoes_plano: usize,
}

/// Motivo estruturado para recuo determinístico `cloak -> chrome` (`C7-06.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoRecuoMotor {
    BinarioNaoVerificado,
    AssinaturaEd25519Invalida,
    ChaveLicencaAusente,
    LimiteSessoesPlanoAtingido,
}

/// Aviso estruturado emitido quando o lançamento recua de `cloak` para `chrome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AvisoRecuoMotor {
    pub motor_solicitado: MotorNavegador,
    pub motor_efetivo: MotorNavegador,
    pub motivo: MotivoRecuoMotor,
    pub mensagem: String,
}

/// Resultado da seleção do motor de navegador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResolucaoMotor {
    pub motor_efetivo: MotorNavegador,
    pub recuou_para_chrome: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aviso: Option<AvisoRecuoMotor>,
}

/// Resolve o motor efetivo de lançamento; quando `cloak` é solicitado sem binário verificado,
/// assinatura Ed25519 válida, chave de licença ou vaga no plano, recua para `chrome` com aviso
/// estruturado (nunca falha silenciosamente nem expõe segredos).
pub fn resolver_motor_navegador(
    solicitado: MotorNavegador,
    disponibilidade_cloak: Option<&DisponibilidadeCloak>,
) -> ResolucaoMotor {
    if solicitado == MotorNavegador::Chrome {
        return ResolucaoMotor {
            motor_efetivo: MotorNavegador::Chrome,
            recuou_para_chrome: false,
            aviso: None,
        };
    }

    let recuo = |motivo: MotivoRecuoMotor, mensagem: &str| ResolucaoMotor {
        motor_efetivo: MotorNavegador::Chrome,
        recuou_para_chrome: true,
        aviso: Some(AvisoRecuoMotor {
            motor_solicitado: MotorNavegador::Cloak,
            motor_efetivo: MotorNavegador::Chrome,
            motivo,
            mensagem: mensagem.to_owned(),
        }),
    };

    let Some(disp) = disponibilidade_cloak else {
        return recuo(
            MotivoRecuoMotor::BinarioNaoVerificado,
            "Motor cloak indisponível sem binário verificado; recuando para chrome.",
        );
    };

    if !disp.binario_verificado {
        return recuo(
            MotivoRecuoMotor::BinarioNaoVerificado,
            "Binário do motor cloak ausente ou não verificado; recuando para chrome.",
        );
    }

    if !disp.assinatura_ed25519_valida {
        return recuo(
            MotivoRecuoMotor::AssinaturaEd25519Invalida,
            "Assinatura Ed25519 do motor cloak inválida; recuando para chrome.",
        );
    }

    if !disp.chave_licenca_presente {
        return recuo(
            MotivoRecuoMotor::ChaveLicencaAusente,
            "Chave de licença do motor cloak ausente no cofre; recuando para chrome.",
        );
    }

    if disp.limite_sessoes_plano == 0 || disp.sessoes_cloak_ativas >= disp.limite_sessoes_plano {
        return recuo(
            MotivoRecuoMotor::LimiteSessoesPlanoAtingido,
            "Limite de sessões simultâneas do motor cloak atingido; recuando para chrome.",
        );
    }

    ResolucaoMotor {
        motor_efetivo: MotorNavegador::Cloak,
        recuou_para_chrome: false,
        aviso: None,
    }
}

/// Parâmetros de entrada para criação/validação de perfil de navegador (`C7-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigPerfilNavegador {
    pub tipo: TipoPerfil,
    pub motor: MotorNavegador,
    pub ocioso_min: Option<u32>,
    pub max_ligados: Option<usize>,
    pub max_abas: Option<usize>,
    pub semente_fp_sha256: Option<String>,
}

/// Política de perfil já validada com padrões resolvidos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaPerfilValidada {
    pub tipo: TipoPerfil,
    pub motor: MotorNavegador,
    pub ocioso_min: u32,
    pub max_ligados: usize,
    pub max_abas: usize,
}

/// Valida `ocioso_min` (`2..=120`, padrão `15`; para perfil `efemero`, padrão `10` e teto `10`).
pub fn validar_ocioso_min(tipo: TipoPerfil, ocioso_min: Option<u32>) -> Result<u32, ErroC7> {
    let valor = ocioso_min.unwrap_or_else(|| tipo.ocioso_min_padrao());
    if !(OCIOSO_MIN_MIN..=OCIOSO_MIN_MAX).contains(&valor) {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!(
                "ocioso_min deve estar entre {OCIOSO_MIN_MIN} e {OCIOSO_MIN_MAX} minutos (recebido: {valor})."
            ),
        )
        .com_regra("C7-06"));
    }
    if tipo.eh_efemero() && valor > OCIOSO_MIN_EFEMERO_MAX {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!(
                "Perfil efêmero aceita ocioso_min no máximo {OCIOSO_MIN_EFEMERO_MAX} minutos (recebido: {valor})."
            ),
        )
        .com_regra("C7-06"));
    }
    Ok(valor)
}

/// Valida `max_ligados` (`1..=8`, padrão `2`).
pub fn validar_max_ligados(max_ligados: Option<usize>) -> Result<usize, ErroC7> {
    let valor = max_ligados.unwrap_or(MAX_LIGADOS_PADRAO);
    if !(MAX_LIGADOS_MIN..=MAX_LIGADOS_MAX).contains(&valor) {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!(
                "max_ligados deve estar entre {MAX_LIGADOS_MIN} e {MAX_LIGADOS_MAX} (recebido: {valor})."
            ),
        )
        .com_regra("C7-06"));
    }
    Ok(valor)
}

/// Valida o teto configurado de `max_abas` (`1..=8`, padrão `8`).
pub fn validar_max_abas(max_abas: Option<usize>) -> Result<usize, ErroC7> {
    let valor = max_abas.unwrap_or(MAX_ABAS_PADRAO);
    if valor < MAX_ABAS_MIN {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!("max_abas deve ser ao menos {MAX_ABAS_MIN}."),
        )
        .com_regra("C7-06"));
    }
    if valor > MAX_ABAS_MAX {
        return Err(ErroC7::muitas_requisicoes(
            ERRO_LIMITE_ABAS,
            format!(
                "Limite máximo de {MAX_ABAS_MAX} abas por perfil excedido (recebido: {valor})."
            ),
        )
        .com_regra("C7-06"));
    }
    Ok(valor)
}

/// Confere se é permitido abrir uma nova aba sem ultrapassar o teto do perfil (`<= 8`).
pub fn verificar_abertura_aba(abas_abertas: usize, max_abas_perfil: usize) -> Result<(), ErroC7> {
    let teto = max_abas_perfil.min(MAX_ABAS_MAX);
    if teto == 0 || abas_abertas >= teto {
        return Err(ErroC7::muitas_requisicoes(
            ERRO_LIMITE_ABAS,
            format!(
                "Limite de abas do perfil atingido ({abas_abertas}/{teto}, máximo normativo {MAX_ABAS_MAX})."
            ),
        )
        .com_regra("C7-06"));
    }
    Ok(())
}

/// Valida toda a configuração de perfil do navegador (`C7-06`).
pub fn validar_config_perfil(
    cfg: &ConfigPerfilNavegador,
) -> Result<PoliticaPerfilValidada, ErroC7> {
    let ocioso_min = validar_ocioso_min(cfg.tipo, cfg.ocioso_min)?;
    let max_ligados = validar_max_ligados(cfg.max_ligados)?;
    let max_abas = validar_max_abas(cfg.max_abas)?;

    if let Some(semente) = cfg.semente_fp_sha256.as_deref()
        && !semente.is_empty()
        && !eh_hex_exato(semente, 64)
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            "semente_fp_sha256 deve ser vazia ou conter exatamente 64 dígitos hexadecimais.",
        )
        .com_regra("C7-06"));
    }

    Ok(PoliticaPerfilValidada {
        tipo: cfg.tipo,
        motor: cfg.motor,
        ocioso_min,
        max_ligados,
        max_abas,
    })
}

/// Recusa importação de cookies em perfil `efemero` (`C7-06.2`).
pub fn validar_importacao_cookies_perfil(tipo: TipoPerfil) -> Result<(), ErroC7> {
    if tipo.eh_efemero() {
        return Err(ErroC7::entrada_invalida(
            ERRO_EFEMERO_SEM_COOKIES,
            "Perfil efêmero não aceita importação de cookies.",
        )
        .com_regra("C7-06"));
    }
    Ok(())
}

/// Entrada candidata à lista de abas salvas para restauração opcional (`C7-06.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UrlRestauracaoEntrada {
    pub url: String,
    pub salva_em: i64,
}

/// Sanitiza uma URL de restauração de aba: aceita apenas `http:`/`https:`, remove credenciais
/// (`user:pass@`) e fragmentos (`#...`), e rejeita caracteres de controle ou host vazio.
pub fn sanitizar_url_restauracao(url_crua: &str) -> Option<String> {
    let trimmed = url_crua.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_URL_NAVEGADOR_LEN
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }

    let mut parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    parsed.host()?;

    if parsed.set_username("").is_err() || parsed.set_password(None).is_err() {
        return None;
    }
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// Sanitiza e filtra até `15` URLs de restauração dentro da retenção máxima de `24 h` (`86.400 s`).
/// Perfis `efemero` nunca retêm URLs de restauração.
pub fn sanitizar_urls_restauracao(
    tipo: TipoPerfil,
    entradas: &[UrlRestauracaoEntrada],
    agora_s: i64,
) -> Vec<String> {
    if tipo.eh_efemero() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(entradas.len().min(MAX_URLS_RESTAURACAO));
    for item in entradas {
        if out.len() >= MAX_URLS_RESTAURACAO {
            break;
        }
        let Some(idade_s) = agora_s.checked_sub(item.salva_em) else {
            continue;
        };
        if !(0..=RETENCAO_URLS_RESTAURACAO_S).contains(&idade_s) {
            continue;
        }
        if let Some(limpa) = sanitizar_url_restauracao(&item.url) {
            out.push(limpa);
        }
    }
    out
}

// ============================================================================================
// C7-07 · Lançamento `--remote-debugging-pipe` e API tipada sobre UDS
// ============================================================================================

fn formatar_host_proxy_url(ip_proxy: IpAddr) -> String {
    match ip_proxy {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn validar_proxy_lancamento(ip_proxy: IpAddr, porta_proxy: u16) -> Result<(), ErroC7> {
    if !ip_proxy.is_loopback() {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!("ip_proxy do navegador deve ser endereço de loopback (recebido: {ip_proxy})."),
        )
        .com_regra("C7-07.1"));
    }
    if porta_proxy < 1_024 {
        return Err(ErroC7::entrada_invalida(
            ERRO_PERFIL_INVALIDO,
            format!("porta_proxy deve estar entre 1024 e 65535 (recebido: {porta_proxy})."),
        )
        .com_regra("C7-07.1"));
    }
    Ok(())
}

/// Constrói de forma determinística as exatamente 11 flags obrigatórias de `C7-07.1`
/// para o lançamento do Chromium via `--remote-debugging-pipe` e proxy local de saída.
pub fn construir_flags_chrome(ip_proxy: IpAddr, porta_proxy: u16) -> Result<Vec<String>, ErroC7> {
    validar_proxy_lancamento(ip_proxy, porta_proxy)?;
    let host_proxy_url = formatar_host_proxy_url(ip_proxy);
    let ip_exclude = ip_proxy.to_string();

    Ok(vec![
        "--headless=new".to_owned(),
        "--remote-debugging-pipe".to_owned(),
        format!("--proxy-server=http://{host_proxy_url}:{porta_proxy}"),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        format!("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {ip_exclude}"),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
        "--disable-quic".to_owned(),
        "--disable-extensions".to_owned(),
        "--disable-sync".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
    ])
}

fn normalizar_nome_flag_denylist(arg: &str) -> String {
    let trimmed = arg.trim();
    let chave = trimmed.split('=').next().unwrap_or(trimmed);
    chave.trim_start_matches('-').to_ascii_lowercase()
}

fn extrair_ip_e_porta_proxy_flag(val: &str) -> Option<(IpAddr, u16)> {
    let resto = val.strip_prefix("http://")?;
    if resto.is_empty()
        || resto.bytes().any(|b| {
            matches!(b, b'/' | b',' | b';' | b'?' | b'#' | b'@') || b.is_ascii_whitespace()
        })
    {
        return None;
    }
    let sa = resto.parse::<SocketAddr>().ok()?;
    let ip = sa.ip();
    let porta = sa.port();
    if !ip.is_loopback() || porta < 1_024 {
        return None;
    }
    Some((ip, porta))
}

fn eh_user_data_dir_seguro(val: &str) -> bool {
    if val.is_empty() || val.len() > 512 || val != val.trim() || val.starts_with('-') {
        return false;
    }
    if val
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'"' || b == b'\'')
    {
        return false;
    }
    !val.split('/').any(|seg| seg == "..")
}

fn eh_lang_bcp47_valido(val: &str) -> bool {
    let bytes = val.as_bytes();
    if !(2..=35).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    if val.contains("--") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Valida uma lista de argumentos do Chrome em modo **allowlist fechada** segundo `C7-07.1`:
/// 1. Recusa todas as flags proibidas, espaços nas bordas, prefixos `---`, caixa maiúscula na
///    chave, flags repetidas e qualquer flag fora da allowlist fechada;
/// 2. Exige a presença integral das 11 flags obrigatórias com valores exatos (`--proxy-server`
///    estrito `http://<ip-loopback>:<porta>` sem barra/vírgula/path/query/fragmento e
///    `--host-resolver-rules` coerente com o mesmo IP do proxy);
/// 3. Permite como extras opcionais exclusivamente `--user-data-dir=<caminho>` e `--lang=<bcp47>`.
pub fn validar_flags_chrome<S: AsRef<str>>(args: &[S]) -> Result<(), ErroC7> {
    let mut vistas: HashSet<&str> = HashSet::with_capacity(args.len());
    let mut tem_headless_new = false;
    let mut tem_pipe = false;
    let mut proxy_ip: Option<IpAddr> = None;
    let mut tem_bypass_loopback = false;
    let mut resolver_exclude: Option<IpAddr> = None;
    let mut tem_webrtc_policy = false;
    let mut tem_disable_quic = false;
    let mut tem_disable_extensions = false;
    let mut tem_disable_sync = false;
    let mut tem_no_first_run = false;
    let mut tem_no_default_browser_check = false;

    for raw in args {
        let arg = raw.as_ref();
        if arg.is_empty() || arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                "Argumento do Chrome vazio ou contendo caractere de controle proibido.",
            )
            .com_regra("C7-07.1"));
        }

        let nome_denylist = normalizar_nome_flag_denylist(arg);
        if FLAGS_CHROME_PROIBIDAS.contains(&nome_denylist.as_str()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                format!("Flag proibida detectada no lançamento do Chrome: --{nome_denylist}."),
            )
            .com_regra("C7-07.1"));
        }

        if arg != arg.trim() {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                format!("Argumento do Chrome não pode conter espaços nas bordas: \"{arg}\"."),
            )
            .com_regra("C7-07.1"));
        }

        if arg.starts_with("---") {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                format!("Prefixo de flag inválido (esperado exatamente --): \"{arg}\"."),
            )
            .com_regra("C7-07.1"));
        }

        let Some(sem_prefixo) = arg.strip_prefix("--") else {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                format!("Argumento fora do formato --flag na allowlist do Chrome: \"{arg}\"."),
            )
            .com_regra("C7-07.1"));
        };

        let (nome, val_opt) = match sem_prefixo.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (sem_prefixo, None),
        };

        if !vistas.insert(nome) {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_PROIBIDA,
                format!("Flag duplicada não é permitida no lançamento do Chrome: --{nome}."),
            )
            .com_regra("C7-07.1"));
        }

        match nome {
            "headless" => {
                if val_opt != Some("new") {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!("Valor inválido para --headless (exigido exatamente --headless=new): \"{arg}\"."),
                    )
                    .com_regra("C7-07.1"));
                }
                tem_headless_new = true;
            }
            "remote-debugging-pipe" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--remote-debugging-pipe não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_pipe = true;
            }
            "proxy-server" => {
                let Some(val) = val_opt else {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_OBRIGATORIA_AUSENTE,
                        "Flag --proxy-server requer http://<ip-loopback>:<porta>.",
                    )
                    .com_regra("C7-07.1"));
                };
                let Some((ip, _porta)) = extrair_ip_e_porta_proxy_flag(val) else {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!(
                            "--proxy-server inválido, não loopback ou com sufixo proibido: {val}."
                        ),
                    )
                    .com_regra("C7-07.1"));
                };
                proxy_ip = Some(ip);
            }
            "proxy-bypass-list" => {
                if val_opt != Some("<-loopback>") {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!(
                            "--proxy-bypass-list aceita exclusivamente <-loopback>: \"{arg}\"."
                        ),
                    )
                    .com_regra("C7-07.1"));
                }
                tem_bypass_loopback = true;
            }
            "host-resolver-rules" => {
                let Some(v) = val_opt else {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "Flag --host-resolver-rules exige valor \"MAP * ~NOTFOUND, EXCLUDE <ip-proxy>\".",
                    )
                    .com_regra("C7-07.1"));
                };
                let Some(resto) = v.strip_prefix("MAP * ~NOTFOUND, EXCLUDE ") else {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!("Valor inválido para --host-resolver-rules: \"{v}\"."),
                    )
                    .com_regra("C7-07.1"));
                };
                let Ok(ip_excluido) = resto.parse::<IpAddr>() else {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!("EXCLUDE inválido em --host-resolver-rules: \"{resto}\"."),
                    )
                    .com_regra("C7-07.1"));
                };
                resolver_exclude = Some(ip_excluido);
            }
            "force-webrtc-ip-handling-policy" => {
                if val_opt != Some("disable_non_proxied_udp") {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        format!(
                            "--force-webrtc-ip-handling-policy aceita exclusivamente disable_non_proxied_udp: \"{arg}\"."
                        ),
                    )
                    .com_regra("C7-07.1"));
                }
                tem_webrtc_policy = true;
            }
            "disable-quic" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--disable-quic não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_disable_quic = true;
            }
            "disable-extensions" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--disable-extensions não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_disable_extensions = true;
            }
            "disable-sync" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--disable-sync não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_disable_sync = true;
            }
            "no-first-run" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--no-first-run não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_no_first_run = true;
            }
            "no-default-browser-check" => {
                if val_opt.is_some() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "--no-default-browser-check não aceita valor.",
                    )
                    .com_regra("C7-07.1"));
                }
                tem_no_default_browser_check = true;
            }
            "user-data-dir" => {
                if !val_opt.is_some_and(eh_user_data_dir_seguro) {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "Valor inválido ou inseguro para --user-data-dir.",
                    )
                    .com_regra("C7-07.1"));
                }
            }
            "lang" => {
                if !val_opt.is_some_and(eh_lang_bcp47_valido) {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_FLAG_CHROME_PROIBIDA,
                        "Valor inválido para --lang (esperado código BCP-47 simples).",
                    )
                    .com_regra("C7-07.1"));
                }
            }
            _ => {
                return Err(ErroC7::entrada_invalida(
                    ERRO_FLAG_CHROME_PROIBIDA,
                    format!("Flag fora da allowlist fechada do Chrome: --{nome}."),
                )
                .com_regra("C7-07.1"));
            }
        }
    }

    let Some(ip_proxy_validado) = proxy_ip else {
        return Err(ErroC7::entrada_invalida(
            ERRO_FLAG_CHROME_OBRIGATORIA_AUSENTE,
            "Flag obrigatória --proxy-server=http://<ip-loopback>:<porta> ausente.",
        )
        .com_regra("C7-07.1"));
    };

    let resolver_ok = resolver_exclude.is_some_and(|ip| ip == ip_proxy_validado);

    let ausentes: &[(&str, bool)] = &[
        ("--headless=new", tem_headless_new),
        ("--remote-debugging-pipe", tem_pipe),
        ("--proxy-bypass-list=<-loopback>", tem_bypass_loopback),
        ("--host-resolver-rules", resolver_ok),
        (
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            tem_webrtc_policy,
        ),
        ("--disable-quic", tem_disable_quic),
        ("--disable-extensions", tem_disable_extensions),
        ("--disable-sync", tem_disable_sync),
        ("--no-first-run", tem_no_first_run),
        ("--no-default-browser-check", tem_no_default_browser_check),
    ];

    for (flag, presente) in ausentes {
        if !presente {
            return Err(ErroC7::entrada_invalida(
                ERRO_FLAG_CHROME_OBRIGATORIA_AUSENTE,
                format!("Flag obrigatória do Chrome ausente ou incompatível: {flag}."),
            )
            .com_regra("C7-07.1"));
        }
    }

    Ok(())
}

/// Lista fechada dos 20 comandos tipados aceitos sobre o UDS do daemon `nucleo-navegador` (`C7-07.3`).
/// `ler_pagina` e `localizar_elemento` (`C7-08.4`) rodam script **fixo** em mundo isolado; o cliente
/// manda só opções tipadas, nunca código nem método CDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComandoUdsNavegador {
    AbrirPerfil,
    EncerrarPerfil,
    ListarAbas,
    AbrirAba,
    FecharAba,
    AtivarAba,
    Navegar,
    Voltar,
    Avancar,
    Recarregar,
    Redimensionar,
    EnviarEntrada,
    IniciarScreencast,
    PararScreencast,
    Capturar,
    CopiarSelecao,
    FornecerUpload,
    AplicarCookiesInterno,
    LerPagina,
    LocalizarElemento,
}

impl ComandoUdsNavegador {
    pub const TODOS: [Self; 20] = [
        Self::AbrirPerfil,
        Self::EncerrarPerfil,
        Self::ListarAbas,
        Self::AbrirAba,
        Self::FecharAba,
        Self::AtivarAba,
        Self::Navegar,
        Self::Voltar,
        Self::Avancar,
        Self::Recarregar,
        Self::Redimensionar,
        Self::EnviarEntrada,
        Self::IniciarScreencast,
        Self::PararScreencast,
        Self::Capturar,
        Self::CopiarSelecao,
        Self::FornecerUpload,
        Self::AplicarCookiesInterno,
        Self::LerPagina,
        Self::LocalizarElemento,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbrirPerfil => "abrir_perfil",
            Self::EncerrarPerfil => "encerrar_perfil",
            Self::ListarAbas => "listar_abas",
            Self::AbrirAba => "abrir_aba",
            Self::FecharAba => "fechar_aba",
            Self::AtivarAba => "ativar_aba",
            Self::Navegar => "navegar",
            Self::Voltar => "voltar",
            Self::Avancar => "avancar",
            Self::Recarregar => "recarregar",
            Self::Redimensionar => "redimensionar",
            Self::EnviarEntrada => "enviar_entrada",
            Self::IniciarScreencast => "iniciar_screencast",
            Self::PararScreencast => "parar_screencast",
            Self::Capturar => "capturar",
            Self::CopiarSelecao => "copiar_selecao",
            Self::FornecerUpload => "fornecer_upload",
            Self::AplicarCookiesInterno => "aplicar_cookies_interno",
            Self::LerPagina => "ler_pagina",
            Self::LocalizarElemento => "localizar_elemento",
        }
    }
}

/// Retorna `true` se o identificador corresponder a um método CDP cru proibido no UDS (`C7-07.3`).
pub fn eh_metodo_cdp_cru(identificador: &str) -> bool {
    let norm = identificador.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if DOMINIOS_CDP_CRUS_PROIBIDOS
        .iter()
        .any(|prefixo| norm.starts_with(prefixo))
    {
        return true;
    }
    // Qualquer `<Dominio>.<metodo>` no formato CDP cru é proibido no UDS tipado.
    if let Some((dom, metodo)) = norm.split_once('.') {
        return !dom.is_empty()
            && !metodo.is_empty()
            && dom.bytes().all(|b| b.is_ascii_alphanumeric())
            && metodo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    false
}

/// Rejeita explicitamente qualquer tentativa de enviar comando CDP cru pelo UDS (`C7-07.3`).
pub fn rejeitar_cdp_cru(metodo: &str) -> Result<(), ErroC7> {
    if eh_metodo_cdp_cru(metodo) {
        return Err(ErroC7::proibido(
            ERRO_CDP_CRU_PROIBIDO,
            format!("Método CDP cru proibido na interface UDS tipada: \"{metodo}\"."),
        )
        .com_regra("C7-07.3"));
    }
    Ok(())
}

/// Valida um nome de comando recebido no UDS contra a lista fechada dos 20 comandos (`C7-07.3`),
/// recusando com `403 navegador.cdp_cru_proibido` qualquer método CDP cru (`Network.getAllCookies`,
/// `Storage.*`, `Target.*`, `Browser.setDownloadBehavior`, `Runtime.evaluate`, etc.).
pub fn validar_comando_uds(nome: &str) -> Result<ComandoUdsNavegador, ErroC7> {
    let trimmed = nome.trim();
    rejeitar_cdp_cru(trimmed)?;

    match trimmed {
        "abrir_perfil" => Ok(ComandoUdsNavegador::AbrirPerfil),
        "encerrar_perfil" => Ok(ComandoUdsNavegador::EncerrarPerfil),
        "listar_abas" => Ok(ComandoUdsNavegador::ListarAbas),
        "abrir_aba" => Ok(ComandoUdsNavegador::AbrirAba),
        "fechar_aba" => Ok(ComandoUdsNavegador::FecharAba),
        "ativar_aba" => Ok(ComandoUdsNavegador::AtivarAba),
        "navegar" => Ok(ComandoUdsNavegador::Navegar),
        "voltar" => Ok(ComandoUdsNavegador::Voltar),
        "avancar" => Ok(ComandoUdsNavegador::Avancar),
        "recarregar" => Ok(ComandoUdsNavegador::Recarregar),
        "redimensionar" => Ok(ComandoUdsNavegador::Redimensionar),
        "enviar_entrada" => Ok(ComandoUdsNavegador::EnviarEntrada),
        "iniciar_screencast" => Ok(ComandoUdsNavegador::IniciarScreencast),
        "parar_screencast" => Ok(ComandoUdsNavegador::PararScreencast),
        "capturar" => Ok(ComandoUdsNavegador::Capturar),
        "copiar_selecao" => Ok(ComandoUdsNavegador::CopiarSelecao),
        "fornecer_upload" => Ok(ComandoUdsNavegador::FornecerUpload),
        "aplicar_cookies_interno" => Ok(ComandoUdsNavegador::AplicarCookiesInterno),
        "ler_pagina" => Ok(ComandoUdsNavegador::LerPagina),
        "localizar_elemento" => Ok(ComandoUdsNavegador::LocalizarElemento),
        _ => Err(ErroC7::entrada_invalida(
            ERRO_COMANDO_UDS_INVALIDO,
            format!("Comando UDS desconhecido ou fora da lista fechada: \"{trimmed}\"."),
        )
        .com_regra("C7-07.3")),
    }
}

// ============================================================================================
// C7-08 · Screencast adaptativo, entrada interativa e auditoria de URL sem vazamento
// ============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatoScreencast {
    Jpeg,
    Webp,
}

impl FormatoScreencast {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
    }
}

/// Parseia e valida estritamente o formato de screencast (`"jpeg"` ou `"webp"`).
pub fn validar_formato_screencast(formato: &str) -> Result<FormatoScreencast, ErroC7> {
    match formato.trim() {
        "jpeg" => Ok(FormatoScreencast::Jpeg),
        "webp" => Ok(FormatoScreencast::Webp),
        outro => Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!("Formato de screencast inválido: \"{outro}\". Use \"jpeg\" ou \"webp\"."),
        )
        .com_regra("C7-08.1")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuperficieSessao {
    Desktop,
    Mobile,
    Web,
}

impl SuperficieSessao {
    pub const fn limite_aba_oculta_s(self) -> u64 {
        match self {
            Self::Mobile => PAUSA_ABA_OCULTA_MOBILE_S,
            Self::Desktop | Self::Web => PAUSA_ABA_OCULTA_DESKTOP_S,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoControle {
    Observar,
    Assumido,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ParametrosScreencast {
    pub format: FormatoScreencast,
    pub quality: u8,
    pub max_width: u32,
    pub max_height: u32,
    pub viewport_largura: u32,
    pub viewport_altura: u32,
    pub dpr: f64,
    pub duracao_max_s: u64,
}

impl Default for ParametrosScreencast {
    fn default() -> Self {
        Self {
            format: FormatoScreencast::Webp,
            quality: SCREENCAST_QUALIDADE_MAX,
            max_width: 1_280,
            max_height: 800,
            viewport_largura: 1_280,
            viewport_altura: 800,
            dpr: 1.0,
            duracao_max_s: DURACAO_MAX_SESSAO_ASSISTIDA_S,
        }
    }
}

/// Valida os parâmetros de screencast, viewport, DPR e duração máxima (`C7-08.1`).
pub fn validar_parametros_screencast(p: &ParametrosScreencast) -> Result<(), ErroC7> {
    if !(SCREENCAST_QUALIDADE_MIN..=SCREENCAST_QUALIDADE_MAX).contains(&p.quality) {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "quality deve estar entre {SCREENCAST_QUALIDADE_MIN} e {SCREENCAST_QUALIDADE_MAX} (recebido: {}).",
                p.quality
            ),
        )
        .com_regra("C7-08.1"));
    }
    if p.max_width == 0 || p.max_width > SCREENCAST_MAX_LARGURA {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "max_width deve estar entre 1 e {SCREENCAST_MAX_LARGURA} (recebido: {}).",
                p.max_width
            ),
        )
        .com_regra("C7-08.1"));
    }
    if p.max_height == 0 || p.max_height > SCREENCAST_MAX_ALTURA {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "max_height deve estar entre 1 e {SCREENCAST_MAX_ALTURA} (recebido: {}).",
                p.max_height
            ),
        )
        .com_regra("C7-08.1"));
    }
    if !(VIEWPORT_LARGURA_MIN..=VIEWPORT_LARGURA_MAX).contains(&p.viewport_largura) {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "viewport_largura deve estar entre {VIEWPORT_LARGURA_MIN} e {VIEWPORT_LARGURA_MAX} (recebido: {}).",
                p.viewport_largura
            ),
        )
        .com_regra("C7-08.1"));
    }
    if !(VIEWPORT_ALTURA_MIN..=VIEWPORT_ALTURA_MAX).contains(&p.viewport_altura) {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "viewport_altura deve estar entre {VIEWPORT_ALTURA_MIN} e {VIEWPORT_ALTURA_MAX} (recebido: {}).",
                p.viewport_altura
            ),
        )
        .com_regra("C7-08.1"));
    }
    if !p.dpr.is_finite() || !(DPR_MIN..=DPR_MAX).contains(&p.dpr) {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!("dpr deve estar entre {DPR_MIN:.1} e {DPR_MAX:.1}."),
        )
        .com_regra("C7-08.1"));
    }
    if p.duracao_max_s == 0 || p.duracao_max_s > DURACAO_MAX_SESSAO_ASSISTIDA_S {
        return Err(ErroC7::entrada_invalida(
            ERRO_SCREENCAST_INVALIDO,
            format!(
                "duracao_max_s deve estar entre 1 e {DURACAO_MAX_SESSAO_ASSISTIDA_S} s (recebido: {}).",
                p.duracao_max_s
            ),
        )
        .com_regra("C7-08.1"));
    }
    Ok(())
}

/// Valida o teto de tamanho de quadro de screencast (`<= 512 KiB`).
pub fn validar_tamanho_quadro(bytes: usize) -> Result<(), ErroC7> {
    if bytes > MAX_QUADRO_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!(
                "Quadro excede o limite máximo de {MAX_QUADRO_BYTES} bytes (recebido: {bytes})."
            ),
        )
        .com_regra("C7-08.1"));
    }
    Ok(())
}

/// Entrada pura para o cálculo da cadência adaptativa de screencast (`C7-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoCadenciaScreencast {
    pub assinantes_ativos: usize,
    pub superficie: SuperficieSessao,
    pub aba_visivel: bool,
    pub segundos_aba_oculta: u64,
    pub segundos_sem_entrada: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoCadencia {
    InteracaoAtiva,
    OciosoSemEntrada,
    SemAssinante,
    AbaOcultaExpirada,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DecisaoCadencia {
    pub fps: u8,
    pub screencast_ativo: bool,
    pub motivo: MotivoCadencia,
}

/// Calcula a cadência adaptativa pura (`12 FPS` ativo → `2 FPS` após `5 s` sem entrada →
/// `0 FPS` sem assinante ou aba oculta `>= 120 s` desktop / `>= 30 s` mobile).
pub fn calcular_cadencia_screencast(estado: EstadoCadenciaScreencast) -> DecisaoCadencia {
    if estado.assinantes_ativos == 0 {
        return DecisaoCadencia {
            fps: FPS_PAUSADO,
            screencast_ativo: false,
            motivo: MotivoCadencia::SemAssinante,
        };
    }

    if !estado.aba_visivel && estado.segundos_aba_oculta >= estado.superficie.limite_aba_oculta_s()
    {
        return DecisaoCadencia {
            fps: FPS_PAUSADO,
            screencast_ativo: false,
            motivo: MotivoCadencia::AbaOcultaExpirada,
        };
    }

    if estado.segundos_sem_entrada >= TEMPO_PARA_OCIOSO_S {
        return DecisaoCadencia {
            fps: FPS_OCIOSO,
            screencast_ativo: true,
            motivo: MotivoCadencia::OciosoSemEntrada,
        };
    }

    DecisaoCadencia {
        fps: FPS_ATIVO,
        screencast_ativo: true,
        motivo: MotivoCadencia::InteracaoAtiva,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEventoMouse {
    Move,
    Down,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEventoTecla {
    Down,
    Up,
    Char,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEventoToque {
    Start,
    Move,
    End,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PontoToque {
    pub id: i32,
    pub x: f64,
    pub y: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raio_x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raio_y: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forca: Option<f64>,
}

/// Evento individual do lote interativo aceito por `POST .../entrada` (`C7-08.2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "categoria", rename_all = "snake_case")]
pub enum EventoEntradaCdp {
    Mouse {
        tipo: TipoEventoMouse,
        x: f64,
        y: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        botao: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cliques: Option<u8>,
        #[serde(default)]
        modificadores: u8,
    },
    Roda {
        x: f64,
        y: f64,
        dx: f64,
        dy: f64,
        #[serde(default)]
        modificadores: u8,
    },
    Tecla {
        tipo: TipoEventoTecla,
        key: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default)]
        modificadores: u8,
    },
    Toque {
        tipo: TipoEventoToque,
        pontos: Vec<PontoToque>,
        #[serde(default)]
        modificadores: u8,
    },
    Colar {
        texto: String,
    },
}

/// Guarda de controle: recusa entrada quando `modo_controle == observar` (`403 navegador.somente_observacao`).
pub fn exigir_modo_assumido(modo_controle: ModoControle) -> Result<(), ErroC7> {
    if modo_controle == ModoControle::Observar {
        return Err(ErroC7::proibido(
            ERRO_SOMENTE_OBSERVACAO,
            "Entrada interativa bloqueada enquanto a sessão está em modo somente observação.",
        )
        .com_regra("C7-08.2"));
    }
    Ok(())
}

/// Valida o teto de texto colado (`<= 64 KiB`).
pub fn validar_tamanho_colar(bytes: usize) -> Result<(), ErroC7> {
    if bytes > MAX_COLAR_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!("Texto para colar excede o limite de {MAX_COLAR_BYTES} bytes."),
        )
        .com_regra("C7-08.2"));
    }
    Ok(())
}

/// Valida o teto de texto retornado em `copiar_selecao` (`<= 256 KiB`).
pub fn validar_tamanho_copiar(bytes: usize) -> Result<(), ErroC7> {
    if bytes > MAX_COPIAR_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!("Seleção copiada excede o limite de {MAX_COPIAR_BYTES} bytes."),
        )
        .com_regra("C7-08.3"));
    }
    Ok(())
}

/// Valida o teto de arquivo de upload temporário (`<= 50 MiB`).
pub fn validar_tamanho_upload(bytes: usize) -> Result<(), ErroC7> {
    if bytes > MAX_UPLOAD_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!("Arquivo de upload excede o limite de {MAX_UPLOAD_BYTES} bytes."),
        )
        .com_regra("C7-08.3"));
    }
    Ok(())
}

fn coord_valida(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

/// Valida um lote de entrada interativa (`1..=32` eventos, `colar <= 64 KiB`) sob guarda de
/// `modo_controle == assumido` (`C7-08.2`).
pub fn validar_lote_entrada(
    modo_controle: ModoControle,
    eventos: &[EventoEntradaCdp],
) -> Result<(), ErroC7> {
    exigir_modo_assumido(modo_controle)?;

    if !(ENTRADA_LOTE_MIN..=ENTRADA_LOTE_MAX).contains(&eventos.len()) {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!(
                "Lote de entrada deve conter entre {ENTRADA_LOTE_MIN} e {ENTRADA_LOTE_MAX} eventos (recebido: {}).",
                eventos.len()
            ),
        )
        .com_regra("C7-08.2"));
    }

    for ev in eventos {
        match ev {
            EventoEntradaCdp::Mouse { x, y, .. } => {
                if !coord_valida(*x) || !coord_valida(*y) {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        "Coordenadas de mouse inválidas.",
                    )
                    .com_regra("C7-08.2"));
                }
            }
            EventoEntradaCdp::Roda { x, y, dx, dy, .. } => {
                if !coord_valida(*x) || !coord_valida(*y) || !dx.is_finite() || !dy.is_finite() {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        "Parâmetros de rolagem inválidos.",
                    )
                    .com_regra("C7-08.2"));
                }
            }
            EventoEntradaCdp::Tecla { key, text, .. } => {
                if key.is_empty() || key.len() > 64 {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        "Campo key de evento de teclado deve ter entre 1 e 64 bytes.",
                    )
                    .com_regra("C7-08.2"));
                }
                if let Some(t) = text {
                    validar_tamanho_colar(t.len())?;
                }
            }
            EventoEntradaCdp::Toque { tipo, pontos, .. } => {
                let min_pontos = match tipo {
                    TipoEventoToque::Start | TipoEventoToque::Move => 1,
                    TipoEventoToque::End | TipoEventoToque::Cancel => 0,
                };
                if pontos.len() < min_pontos || pontos.len() > MAX_PONTOS_TOQUE {
                    return Err(ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        format!(
                            "Evento de toque exige entre {min_pontos} e {MAX_PONTOS_TOQUE} pontos (recebido: {}).",
                            pontos.len()
                        ),
                    )
                    .com_regra("C7-08.2"));
                }
                for p in pontos {
                    if !coord_valida(p.x) || !coord_valida(p.y) {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "Coordenadas de toque inválidas.",
                        )
                        .com_regra("C7-08.2"));
                    }
                    if let Some(r) = p.raio_x
                        && !coord_valida(r)
                    {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "raio_x de toque inválido.",
                        )
                        .com_regra("C7-08.2"));
                    }
                    if let Some(r) = p.raio_y
                        && !coord_valida(r)
                    {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "raio_y de toque inválido.",
                        )
                        .com_regra("C7-08.2"));
                    }
                    if let Some(f) = p.forca
                        && (!f.is_finite() || !(0.0..=1.0).contains(&f))
                    {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "forca de toque deve estar entre 0.0 e 1.0.",
                        )
                        .com_regra("C7-08.2"));
                    }
                }
            }
            EventoEntradaCdp::Colar { texto } => {
                validar_tamanho_colar(texto.len())?;
            }
        }
    }

    Ok(())
}

/// Código virtual (`windowsVirtualKeyCode`) das teclas nomeadas e dos caracteres ASCII simples.
/// Sem ele o Chrome entrega o evento DOM mas não executa a ação padrão de edição (apagar com
/// `Backspace`, enviar formulário com `Enter`, mover foco com `Tab`), como fazem Puppeteer e
/// Playwright ao mandar a mesma tecla.
pub fn codigo_virtual_tecla(key: &str) -> Option<u32> {
    let nomeada = match key {
        "Backspace" => 8,
        "Tab" => 9,
        "Enter" => 13,
        "Shift" => 16,
        "Control" => 17,
        "Alt" => 18,
        "Escape" => 27,
        " " | "Space" => 32,
        "PageUp" => 33,
        "PageDown" => 34,
        "End" => 35,
        "Home" => 36,
        "ArrowLeft" => 37,
        "ArrowUp" => 38,
        "ArrowRight" => 39,
        "ArrowDown" => 40,
        "Insert" => 45,
        "Delete" => 46,
        "Meta" => 91,
        _ => 0,
    };
    if nomeada != 0 {
        return Some(nomeada);
    }
    if let Some(n) = key.strip_prefix('F')
        && let Ok(num) = n.parse::<u32>()
        && (1..=12).contains(&num)
    {
        return Some(111 + num);
    }
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Some(u32::from(c.to_ascii_uppercase())),
        (Some(c), None) if c.is_ascii_digit() => Some(u32::from(c)),
        _ => None,
    }
}

// ── C7-08.4 · Leitura da página e localização de elemento (script fixo em mundo isolado) ────

/// Opções tipadas de `ler_pagina` (`C7-08.4`). O script de leitura é fixo e roda em mundo
/// isolado; o cliente manda só a raiz opcional (seletor CSS) e os tetos, nunca código.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpcoesLerPagina {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seletor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_caracteres: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_itens: Option<u32>,
}

impl OpcoesLerPagina {
    /// Seletor não vazio `<= 512 B` e sem caractere de controle; tetos recortados para
    /// `1..=100_000` caracteres de texto e `1..=500` itens por lista.
    pub fn normalizar(&self) -> Result<Self, ErroC7> {
        let seletor = normalizar_texto_alvo(
            self.seletor.as_deref(),
            MAX_SELETOR_ELEMENTO_BYTES,
            "seletor",
        )?;
        Ok(Self {
            seletor,
            max_caracteres: Some(
                self.max_caracteres
                    .unwrap_or(LER_PAGINA_CARACTERES_PADRAO)
                    .clamp(1, LER_PAGINA_CARACTERES_MAX),
            ),
            max_itens: Some(
                self.max_itens
                    .unwrap_or(LER_PAGINA_ITENS_PADRAO)
                    .clamp(1, LER_PAGINA_ITENS_MAX),
            ),
        })
    }
}

/// Alvo tipado de `localizar_elemento` (`C7-08.4`): seletor CSS, texto visível e/ou a referência
/// `eN` que `ler_pagina` atribuiu, com `indice` entre as ocorrências visíveis (0 = primeira).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlvoElementoPagina {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seletor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub texto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referencia: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indice: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exato: Option<bool>,
}

impl AlvoElementoPagina {
    pub fn normalizar(&self) -> Result<Self, ErroC7> {
        let seletor = normalizar_texto_alvo(
            self.seletor.as_deref(),
            MAX_SELETOR_ELEMENTO_BYTES,
            "seletor",
        )?;
        let texto =
            normalizar_texto_alvo(self.texto.as_deref(), MAX_TEXTO_ELEMENTO_BYTES, "texto")?;
        let referencia = match self
            .referencia
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(r) if referencia_elemento_valida(r) => Some(r.to_owned()),
            Some(_) => {
                return Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Referência de elemento inválida: use o \"ref\" que ler devolveu (ex.: e12).",
                )
                .com_regra("C7-08.4"));
            }
        };
        if seletor.is_none() && texto.is_none() && referencia.is_none() {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Informe o elemento por seletor, texto ou ref.",
            )
            .com_regra("C7-08.4"));
        }
        let indice = self.indice.unwrap_or(0);
        if indice > LOCALIZAR_INDICE_MAX {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("indice deve ficar entre 0 e {LOCALIZAR_INDICE_MAX}."),
            )
            .com_regra("C7-08.4"));
        }
        Ok(Self {
            seletor,
            texto,
            referencia,
            indice: Some(indice),
            exato: Some(self.exato.unwrap_or(false)),
        })
    }
}

/// Referência `eN` (1 a 6 dígitos) atribuída por `ler_pagina` a link, campo ou botão.
pub fn referencia_elemento_valida(r: &str) -> bool {
    r.strip_prefix('e')
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn normalizar_texto_alvo(
    valor: Option<&str>,
    teto: usize,
    campo: &str,
) -> Result<Option<String>, ErroC7> {
    let Some(t) = valor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if t.len() > teto {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!("Campo \"{campo}\" excede o limite de {teto} bytes."),
        )
        .com_regra("C7-08.4"));
    }
    if t.chars().any(char::is_control) {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Campo \"{campo}\" não pode ter caractere de controle."),
        )
        .com_regra("C7-08.4"));
    }
    Ok(Some(t.to_owned()))
}

/// Valida o teto da leitura serializada devolvida por `ler_pagina` (`<= 256 KiB`).
pub fn validar_tamanho_leitura(bytes: usize) -> Result<(), ErroC7> {
    if bytes > MAX_LER_PAGINA_BYTES {
        return Err(ErroC7::payload_grande(
            ERRO_PAYLOAD_EXCEDIDO,
            format!(
                "Leitura da página excede o limite de {MAX_LER_PAGINA_BYTES} bytes; use seletor ou max_caracteres menores."
            ),
        )
        .com_regra("C7-08.4"));
    }
    Ok(())
}

/// Representação de URL segura para auditoria (`C7-08.3`): retém exclusivamente `host` e
/// `dominio_registravel` (`eTLD+1`), descartando caminho, query string, `code=` OAuth, fragmentos
/// e credenciais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuditoriaUrlSegura {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dominio_registravel: Option<String>,
}

/// Extrai apenas `host` e `dominio_registravel` (`cookies_util::dominio_raiz`) de uma URL
/// `http:`/`https:`, garantindo zero vazamento de query string, `code=` OAuth, caminho ou credenciais.
pub fn auditoria_url_sem_vazamento(url_crua: &str) -> Result<AuditoriaUrlSegura, ErroC7> {
    let trimmed = url_crua.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "URL vazia ou com caracteres de controle.",
        )
        .com_regra("C7-08.3"));
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        ErroC7::entrada_invalida(ERRO_SSRF_ESQUEMA_PROIBIDO, "URL inválida para auditoria.")
            .com_regra("C7-08.3")
    })?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            format!("Esquema não auditável: {}.", parsed.scheme()),
        )
        .com_regra("C7-08.3"));
    }

    let host = match parsed.host() {
        Some(Host::Domain(d)) => d.trim().trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => {
            return Err(ErroC7::entrada_invalida(
                ERRO_SSRF_ESQUEMA_PROIBIDO,
                "URL sem host para auditoria.",
            )
            .com_regra("C7-08.3"));
        }
    };

    if host.is_empty() {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "URL sem host válido para auditoria.",
        )
        .com_regra("C7-08.3"));
    }

    let dominio_registravel = dominio_raiz(&host);
    Ok(AuditoriaUrlSegura {
        host,
        dominio_registravel,
    })
}

// ============================================================================================
// C7-10.2 · Guarda Anti-SSRF R12 de navegador e Exceção Local de Desenvolvimento
// ============================================================================================

/// Par exato `(host_local, porta_exata)` para exceção de desenvolvimento local (`C7-10.2`),
/// desligada por padrão e aplicável somente a `TipoPerfil::Efemero`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ExcecaoDevLocal {
    pub host_local: String,
    pub porta_exata: u16,
}

/// Configuração da guarda anti-SSRF `R12` para navegação gerenciada (`C7-10.2`).
/// Nasce fail-closed com `0` exceções locais habilitadas.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaSsrfNavegador {
    #[serde(default)]
    pub hosts_internos_bloqueados: Vec<String>,
    #[serde(default)]
    pub ips_proprios_host: Vec<IpAddr>,
    #[serde(default)]
    pub porta_nucleo: Option<u16>,
    #[serde(default)]
    pub porta_ajudante: Option<u16>,
    #[serde(default)]
    pub portas_reservadas_extras: Vec<u16>,
    #[serde(default)]
    pub excecoes_dev_local: Vec<ExcecaoDevLocal>,
}

/// Contexto da navegação avaliada pela guarda `R12`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContextoValidacaoR12 {
    pub tipo_perfil: TipoPerfil,
    pub permitir_about_blank: bool,
}

/// Resultado de uma URL aprovada pela guarda `R12` de navegador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DestinoNavegadorValidado {
    pub url_normalizada: String,
    pub esquema: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub porta: Option<u16>,
    pub usou_excecao_dev_local: bool,
}

/// Normaliza um nome de host (lowercase e sem trailing dots).
pub fn normalizar_host_r12(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Extrai IPv4 embutido em formatos IPv6 (`::ffff:0:0/96`, `::/96`, NAT64 `64:ff9b::/96` e
/// 6to4 `2002::/16`) para reaplicar todas as regras IPv4, inclusive IPs próprios do host.
pub fn extrair_ipv4_embutido(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible obsoleto (::/96), excluindo :: e ::1
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !ip.is_unspecified() && !ip.is_loopback() {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known (64:ff9b::/96)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // 6to4 (2002::/16)
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }
    None
}

/// Compara dois IPs considerando equivalência de IPv4 embutido em IPv6.
pub fn ips_equivalentes_r12(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V6(v6), IpAddr::V4(v4)) | (IpAddr::V4(v4), IpAddr::V6(v6)) => {
            extrair_ipv4_embutido(v6) == Some(v4)
        }
        (IpAddr::V6(x), IpAddr::V6(y)) => {
            matches!((extrair_ipv4_embutido(x), extrair_ipv4_embutido(y)), (Some(vx), Some(vy)) if vx == vy)
        }
        (IpAddr::V4(_), IpAddr::V4(_)) => false,
    }
}

/// Retorna `true` se o endereço IP (v4 ou v6) estiver bloqueado pela política `R12` (`C7-10.2`),
/// cobrindo todas as faixas reservadas/privadas, IPv4 embutido em IPv6 e IPs próprios do host.
pub fn ip_bloqueado_r12(ip: IpAddr, ips_proprios_host: &[IpAddr]) -> bool {
    if ips_proprios_host
        .iter()
        .any(|proprio| ips_equivalentes_r12(ip, *proprio))
    {
        return true;
    }

    match ip {
        IpAddr::V4(v4) => ipv4_privado_ou_reservado(v4),
        IpAddr::V6(v6) => {
            if ipv6_privado_ou_reservado(v6) {
                return true;
            }
            if let Some(v4) = extrair_ipv4_embutido(v6) {
                return ipv4_privado_ou_reservado(v4)
                    || ips_proprios_host
                        .iter()
                        .any(|proprio| ips_equivalentes_r12(IpAddr::V4(v4), *proprio));
            }
            false
        }
    }
}

/// Retorna `true` se o nome de host pertencer às zonas locais/internas bloqueadas por `C7-10.2`
/// ou à lista de hosts internos do portal/apps/publicados.
pub fn host_nome_bloqueado_r12(host: &str, hosts_internos_bloqueados: &[String]) -> bool {
    let norm = normalizar_host_r12(host);
    if norm.is_empty() {
        return true;
    }
    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm == "local"
        || norm.ends_with(".local")
        || norm == "internal"
        || norm.ends_with(".internal")
        || norm == "home.arpa"
        || norm.ends_with(".home.arpa")
        || norm == "arpa"
        || norm.ends_with(".arpa")
    {
        return true;
    }

    for bloqueado in hosts_internos_bloqueados {
        let b_limpo = normalizar_host_r12(bloqueado);
        let b = b_limpo.strip_prefix("*.").unwrap_or(&b_limpo);
        if b.is_empty() {
            continue;
        }
        if norm == b || norm.ends_with(&format!(".{b}")) {
            return true;
        }
    }
    false
}

fn portas_nucleo_configuradas(politica: &PoliticaSsrfNavegador) -> bool {
    matches!(politica.porta_nucleo, Some(p) if p > 0)
        && matches!(politica.porta_ajudante, Some(p) if p > 0)
}

fn eh_porta_reservada(porta: u16, politica: &PoliticaSsrfNavegador) -> bool {
    if porta == 0 || PORTAS_RESERVADAS_DEV_LOCAL.contains(&porta) {
        return true;
    }
    if politica.porta_nucleo == Some(porta) || politica.porta_ajudante == Some(porta) {
        return true;
    }
    politica.portas_reservadas_extras.contains(&porta)
}

fn eh_host_local_elegivel_dev(host_norm: &str) -> bool {
    if host_norm == "localhost" {
        return true;
    }
    match host_norm.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4 == Ipv4Addr::LOCALHOST,
        Ok(IpAddr::V6(v6)) => v6 == Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Valida uma entrada de `ExcecaoDevLocal` (`C7-10.2`): exige `porta_nucleo` e `porta_ajudante`
/// explicitamente configuradas (fail-closed), aceita apenas host local estrito
/// (`localhost`, `127.0.0.1`, `::1`), recusa `169.254.169.254` e qualquer porta reservada
/// (núcleo, ajudante, `40100`, `3128`, `22`, `3306`, `5432`, `6379`, `9200`, `9300`, `11211`,
/// `27017`).
pub fn validar_excecao_dev_local(
    exc: &ExcecaoDevLocal,
    politica: &PoliticaSsrfNavegador,
) -> Result<ExcecaoDevLocal, ErroC7> {
    if !portas_nucleo_configuradas(politica) {
        return Err(ErroC7::entrada_invalida(
            ERRO_EXCECAO_DEV_INVALIDA,
            "Exceção de desenvolvimento local recusada (fail-closed): configure porta_nucleo e porta_ajudante antes de liberar portas locais.",
        )
        .com_regra("C7-10.2"));
    }
    let host_norm = normalizar_host_r12(&exc.host_local);
    if host_norm.is_empty() || host_norm == IP_METADATA_CLOUD.to_string() {
        return Err(ErroC7::entrada_invalida(
            ERRO_EXCECAO_DEV_INVALIDA,
            "Host inválido ou endereço de metadata cloud proibido em exceção local.",
        )
        .com_regra("C7-10.2"));
    }
    if !eh_host_local_elegivel_dev(&host_norm) {
        return Err(ErroC7::entrada_invalida(
            ERRO_EXCECAO_DEV_INVALIDA,
            format!(
                "Exceção de desenvolvimento aceita apenas host local de loopback (localhost, 127.0.0.1 ou ::1), recebido: \"{}\".",
                exc.host_local
            ),
        )
        .com_regra("C7-10.2"));
    }
    if eh_porta_reservada(exc.porta_exata, politica) {
        return Err(ErroC7::entrada_invalida(
            ERRO_EXCECAO_DEV_INVALIDA,
            format!(
                "Porta reservada {} não pode ser liberada em exceção de desenvolvimento local.",
                exc.porta_exata
            ),
        )
        .com_regra("C7-10.2"));
    }
    Ok(ExcecaoDevLocal {
        host_local: host_norm,
        porta_exata: exc.porta_exata,
    })
}

fn casa_excecao_dev_local_valida(
    host_norm: &str,
    porta: u16,
    tipo_perfil: TipoPerfil,
    politica: &PoliticaSsrfNavegador,
) -> bool {
    if !tipo_perfil.eh_efemero() || !portas_nucleo_configuradas(politica) {
        return false;
    }
    if host_norm == IP_METADATA_CLOUD.to_string() {
        return false;
    }
    if eh_porta_reservada(porta, politica) {
        return false;
    }
    politica.excecoes_dev_local.iter().any(|exc| {
        validar_excecao_dev_local(exc, politica)
            .is_ok_and(|valida| valida.host_local == host_norm && valida.porta_exata == porta)
    })
}

/// Valida uma URL de navegação sob a guarda anti-SSRF `R12` de navegador (`C7-10.2`).
pub fn validar_url_navegador_r12(
    url_crua: &str,
    contexto: ContextoValidacaoR12,
    politica: &PoliticaSsrfNavegador,
) -> Result<DestinoNavegadorValidado, ErroC7> {
    let trimmed = url_crua.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_URL_NAVEGADOR_LEN
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "URL vazia, longa demais ou contendo caracteres de controle.",
        )
        .com_regra("C7-10.2"));
    }

    if trimmed.eq_ignore_ascii_case("about:blank") {
        if contexto.permitir_about_blank {
            return Ok(DestinoNavegadorValidado {
                url_normalizada: "about:blank".to_owned(),
                esquema: "about".to_owned(),
                host: String::new(),
                porta: None,
                usou_excecao_dev_local: false,
            });
        }
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "about:blank não é permitido neste contexto.",
        )
        .com_regra("C7-10.2"));
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        ErroC7::entrada_invalida(ERRO_SSRF_ESQUEMA_PROIBIDO, "URL inválida.").com_regra("C7-10.2")
    })?;

    let esquema = parsed.scheme();
    if esquema != "http" && esquema != "https" {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            format!("Esquema \"{esquema}:\" proibido pela guarda R12; use apenas http: ou https:."),
        )
        .com_regra("C7-10.2"));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "URL com credenciais embutidas não é permitida.",
        )
        .com_regra("C7-10.2"));
    }

    let porta = parsed
        .port_or_known_default()
        .unwrap_or(if esquema == "https" { 443 } else { 80 });
    if porta == 0 {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            "Porta 0 não é permitida.",
        )
        .com_regra("C7-10.2"));
    }

    let Some(host_enum) = parsed.host() else {
        return Err(
            ErroC7::entrada_invalida(ERRO_SSRF_DESTINO_BLOQUEADO, "URL sem host válido.")
                .com_regra("C7-10.2"),
        );
    };

    let (host_norm, usou_excecao) = match host_enum {
        Host::Domain(d) => {
            let norm = normalizar_host_r12(d);
            if host_nome_bloqueado_r12(&norm, &politica.hosts_internos_bloqueados) {
                if casa_excecao_dev_local_valida(&norm, porta, contexto.tipo_perfil, politica) {
                    (norm, true)
                } else {
                    return Err(ErroC7::proibido(
                        ERRO_SSRF_DESTINO_BLOQUEADO,
                        format!("Host interno bloqueado pela guarda R12: \"{norm}\"."),
                    )
                    .com_regra("C7-10.2"));
                }
            } else {
                (norm, false)
            }
        }
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            let norm = v4.to_string();
            if ip_bloqueado_r12(ip, &politica.ips_proprios_host) {
                if !v4.is_link_local()
                    && v4 == Ipv4Addr::LOCALHOST
                    && casa_excecao_dev_local_valida(&norm, porta, contexto.tipo_perfil, politica)
                {
                    (norm, true)
                } else {
                    return Err(ErroC7::proibido(
                        ERRO_SSRF_DESTINO_BLOQUEADO,
                        format!("Endereço IPv4 bloqueado pela guarda R12: {v4}."),
                    )
                    .com_regra("C7-10.2"));
                }
            } else {
                (norm, false)
            }
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            let norm = v6.to_string();
            if ip_bloqueado_r12(ip, &politica.ips_proprios_host) {
                if v6 == Ipv6Addr::LOCALHOST
                    && casa_excecao_dev_local_valida(&norm, porta, contexto.tipo_perfil, politica)
                {
                    (norm, true)
                } else {
                    return Err(ErroC7::proibido(
                        ERRO_SSRF_DESTINO_BLOQUEADO,
                        format!("Endereço IPv6 bloqueado pela guarda R12: {v6}."),
                    )
                    .com_regra("C7-10.2"));
                }
            } else {
                (norm, false)
            }
        }
    };

    Ok(DestinoNavegadorValidado {
        url_normalizada: parsed.to_string(),
        esquema: esquema.to_owned(),
        host: host_norm,
        porta: Some(porta),
        usou_excecao_dev_local: usou_excecao,
    })
}

/// Valida o conjunto de IPs retornados pela resolução DNS única (Camada 1 — DNS pinning)
/// contra todas as faixas bloqueadas de `C7-10.2` e contra os IPs próprios do host.
/// Retorna `Ok(true)` quando autorizado via `ExcecaoDevLocal` válida em perfil `efemero`.
pub fn validar_ips_resolvidos_r12(
    host: &str,
    porta: u16,
    ips: &[IpAddr],
    contexto: ContextoValidacaoR12,
    politica: &PoliticaSsrfNavegador,
) -> Result<bool, ErroC7> {
    if ips.is_empty() {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            "Resolução DNS retornou lista vazia de endereços.",
        )
        .com_regra("C7-10.2"));
    }

    let host_norm = normalizar_host_r12(host);
    let excecao_host_ok =
        casa_excecao_dev_local_valida(&host_norm, porta, contexto.tipo_perfil, politica);
    let mut usou_excecao = false;

    for &ip in ips {
        if ip_bloqueado_r12(ip, &politica.ips_proprios_host) {
            let eh_loopback_exato =
                ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST);
            if excecao_host_ok && eh_loopback_exato {
                usou_excecao = true;
                continue;
            }
            return Err(ErroC7::proibido(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                format!(
                    "Destino \"{host_norm}\" resolveu para IP bloqueado pela guarda R12: {ip}."
                ),
            )
            .com_regra("C7-10.2"));
        }
    }

    Ok(usou_excecao)
}
