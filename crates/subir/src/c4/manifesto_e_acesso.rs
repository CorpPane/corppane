#![forbid(unsafe_code)]

//! Domínio puro do manifesto `nucleo-app.json` (`C4-09`), subcaminhos públicos e webhooks
//! (`C4-13`), resolução determinística de `papel_app` e guarda `so_apps` (`C4-12`) e
//! identidade assinada `x-nucleo-identidade` via HMAC-SHA256 (`C4-11`).

use std::collections::{BTreeMap, HashSet};
use std::hint::black_box;

use nucleo_fundacao::cron_valido;
use serde::{Deserialize, Serialize};

use crate::c4::dominios_e_proxy::{
    RotaPublicaProxy, TipoRotaPublicaProxy, eh_cookie_reservado_nucleo, filtrar_cookies_entrada,
};
use crate::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_ACESSO_NEGADO,
    ERRO_APP_IDENTIDADE_INVALIDA, ERRO_APP_LIMITE_TAREFAS, ERRO_APP_MANIFESTO_INVALIDO,
    ERRO_APP_ROTA_PUBLICA_INVALIDA, ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL, ErroC4,
    codificar_base64url_sem_padding, contem_segmento_ponto, decodificar_base64url_sem_padding,
    eh_hex_minusculo_exato, hmac_sha256, igual_tempo_constante_32, tem_controle_c0_c1,
    tem_controle_ou_m73, validar_slug_com_max,
};

// ── Constantes normativas (`C4-09`, `C4-11`, `C4-13`) ───────────────────────────────────────

pub const MAX_MANIFESTO_APP_BYTES: usize = 64 * 1024;
pub const VERSAO_MANIFESTO_ATUAL: u32 = 1;
pub const MAX_PAPEIS_APP: usize = 10;
pub const MAX_COMANDO_ARGV: usize = 32;
pub const MAX_ROTAS_PUBLICAS: usize = 20;
pub const MAX_CARTOES_PREFIXOS: usize = 10;
pub const MAX_COOKIES_PROPRIOS: usize = 10;
pub const MAX_PACOTES_SISTEMA: usize = 20;
pub const MAX_CHAVES_APP: usize = 40;
pub const MAX_ENV_PUBLICO: usize = 40;
pub const MAX_TAREFAS_PERIODICAS_APP: usize = 10;
pub const MAX_PASTAS_PRIVADAS_APP: usize = 20;

pub const PORTA_APP_MIN: u16 = 1024;
pub const PORTA_APP_MAX: u16 = 65535;
pub const SAUDE_TIMEOUT_MIN_S: u16 = 5;
pub const SAUDE_TIMEOUT_MAX_S: u16 = 60;
pub const SAUDE_INTERVALO_MIN_S: u16 = 10;
pub const SAUDE_INTERVALO_MAX_S: u16 = 300;
pub const TAXA_ROTA_PUBLICA_MIN: u16 = 1;
pub const TAXA_ROTA_PUBLICA_MAX: u16 = 600;
pub const TAXA_ROTA_PUBLICA_PADRAO: u16 = 120;
pub const RECURSOS_MEMORIA_MIN_MB: u32 = 64;
pub const RECURSOS_MEMORIA_MAX_MB: u32 = 4096;
pub const RECURSOS_MEMORIA_PADRAO_MB: u32 = 512;
pub const RECURSOS_CPU_MIN_PCT: u16 = 10;
pub const RECURSOS_CPU_MAX_PCT: u16 = 400;
pub const RECURSOS_CPU_PADRAO_PCT: u16 = 50;
pub const RECURSOS_TAREFAS_MIN: u16 = 16;
pub const RECURSOS_TAREFAS_MAX: u16 = 512;
pub const RECURSOS_TAREFAS_PADRAO: u16 = 128;
pub const TAREFA_INTERVALO_MIN: u32 = 1;
pub const TAREFA_INTERVALO_MAX: u32 = 10_080;
pub const TAREFA_TIMEOUT_MIN: u16 = 1;
pub const TAREFA_TIMEOUT_PADRAO_MIN: u16 = 30;
pub const TAREFA_TIMEOUT_MAX_MIN: u16 = 60;

pub const TTL_IDENTIDADE_MAX_S: i64 = 60;
pub const TOLERANCIA_RELOGIO_IAT_S: i64 = 5;
pub const NONCE_IDENTIDADE_BYTES: usize = 12; // 96 bits
pub const MIN_SEGREDO_HMAC_BYTES: usize = 32; // 256 bits

pub const CABECALHO_IDENTIDADE: &str = "x-nucleo-identidade";
pub const CABECALHO_TEMA: &str = "x-nucleo-tema";
pub const CABECALHO_IP_CLIENTE: &str = "x-nucleo-ip-cliente";

const METODOS_HTTP_PERMITIDOS: &[&str] =
    &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

const ENV_VAR_PERIGOSAS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "RUSTFLAGS",
    "GCONV_PATH",
    "SHELLOPTS",
    "GIT_SSH_COMMAND",
];

// ── C4-09: Esquema estrito `nucleo-app.json` (`deny_unknown_fields`) ────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilidadeAreas {
    #[default]
    AreaOrigem,
    TodasAreas,
    Explicita,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcessoPadraoApp {
    #[default]
    Area,
    TodosCompletos,
    SomenteAdmins,
    ListaExplicita,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoTransporteApp {
    TcpLoopback,
    Uds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct TransporteApp {
    pub tipo: TipoTransporteApp,
    #[serde(default)]
    pub porta: Option<u16>,
    #[serde(default)]
    pub socket_nome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ComandosApp {
    #[serde(default)]
    pub preparar: Option<Vec<String>>,
    pub iniciar: Vec<String>,
}

const fn padrao_timeout_saude() -> u16 {
    SAUDE_TIMEOUT_MAX_S
}

const fn padrao_intervalo_saude() -> u16 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SaudeApp {
    pub caminho: String,
    #[serde(default = "padrao_timeout_saude")]
    pub timeout_inicial_s: u16,
    #[serde(default = "padrao_intervalo_saude")]
    pub intervalo_s: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RotaPublicaApp {
    pub prefixo: String,
    pub metodos: Vec<String>,
    pub tipo: TipoRotaPublicaProxy,
    #[serde(default)]
    pub taxa_max_ip_min: Option<u16>,
}

impl RotaPublicaApp {
    pub fn taxa_efetiva_ip_min(&self) -> u16 {
        self.taxa_max_ip_min.unwrap_or(TAXA_ROTA_PUBLICA_PADRAO)
    }

    pub fn para_regra_proxy(&self) -> RotaPublicaProxy {
        RotaPublicaProxy {
            prefixo: self.prefixo.clone(),
            metodos: self.metodos.clone(),
            tipo: self.tipo,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ChaveDeclaradaApp {
    pub nome: String,
    pub obrigatoria: bool,
    pub descricao: String,
}

const fn padrao_memoria_max_mb() -> u32 {
    RECURSOS_MEMORIA_PADRAO_MB
}

const fn padrao_cpu_quota_pct() -> u16 {
    RECURSOS_CPU_PADRAO_PCT
}

const fn padrao_tarefas_max() -> u16 {
    RECURSOS_TAREFAS_PADRAO
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RecursosApp {
    #[serde(default = "padrao_memoria_max_mb")]
    pub memoria_max_mb: u32,
    #[serde(default = "padrao_cpu_quota_pct")]
    pub cpu_quota_pct: u16,
    #[serde(default = "padrao_tarefas_max")]
    pub tarefas_max: u16,
}

impl Default for RecursosApp {
    fn default() -> Self {
        Self {
            memoria_max_mb: RECURSOS_MEMORIA_PADRAO_MB,
            cpu_quota_pct: RECURSOS_CPU_PADRAO_PCT,
            tarefas_max: RECURSOS_TAREFAS_PADRAO,
        }
    }
}

const fn padrao_timeout_tarefa_min() -> u16 {
    TAREFA_TIMEOUT_PADRAO_MIN
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct TarefaPeriodicaApp {
    pub id: String,
    pub titulo: String,
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default)]
    pub intervalo_min: Option<u32>,
    pub comando: Vec<String>,
    #[serde(default = "padrao_timeout_tarefa_min")]
    pub timeout_min: u16,
    #[serde(default)]
    pub recuperar_perdida: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct McpApp {
    pub habilitado: bool,
    #[serde(default)]
    pub caminho: Option<String>,
    #[serde(default)]
    pub instrucoes_rel: Option<String>,
}

pub const ROTEADOR_APP_MOTIVO_MAX_CHARS: usize = 200;
pub const ROTEADOR_APP_RODANDO_MIN: u8 = 1;
pub const ROTEADOR_APP_RODANDO_MAX: u8 = 12;
pub const ROTEADOR_APP_RODANDO_PADRAO: u8 = 3;

const fn padrao_rodando_roteador_app() -> u8 {
    ROTEADOR_APP_RODANDO_PADRAO
}

/// Teto de permissão que um app declara precisar ao acionar o roteador do CorpPane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoRoteadorApp {
    #[default]
    #[serde(alias = "pedir")]
    PerguntaSempre,
    #[serde(alias = "edicoes")]
    AceitaEdicoes,
    Automatico,
    #[serde(alias = "total", alias = "bypass")]
    SemPermissao,
}

impl ModoRoteadorApp {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::PerguntaSempre => "pergunta_sempre",
            Self::AceitaEdicoes => "aceita_edicoes",
            Self::Automatico => "automatico",
            Self::SemPermissao => "sem_permissao",
        }
    }

    pub fn do_str(s: &str) -> Option<Self> {
        match s.trim() {
            "pergunta_sempre" | "pedir" | "manual" => Some(Self::PerguntaSempre),
            "aceita_edicoes" | "edicoes" => Some(Self::AceitaEdicoes),
            "automatico" | "auto" => Some(Self::Automatico),
            "sem_permissao" | "total" | "bypass" => Some(Self::SemPermissao),
            _ => None,
        }
    }

    /// Nível numérico crescente de autonomia (para comparar tetos e impedir escalonamento).
    pub const fn nivel(self) -> u8 {
        match self {
            Self::PerguntaSempre => 0,
            Self::AceitaEdicoes => 1,
            Self::Automatico => 2,
            Self::SemPermissao => 3,
        }
    }

    /// Menor autonomia entre dois modos (teto efetivo).
    pub const fn minimo(self, outro: Self) -> Self {
        if self.nivel() <= outro.nivel() {
            self
        } else {
            outro
        }
    }
}

/// Visibilidade de chats que um app declara poder criar pelo roteador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilidadeChatApp {
    #[default]
    Visivel,
    Oculto,
    Escolha,
}

impl VisibilidadeChatApp {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Visivel => "visivel",
            Self::Oculto => "oculto",
            Self::Escolha => "escolha",
        }
    }

    pub fn do_str(s: &str) -> Option<Self> {
        match s.trim() {
            "visivel" => Some(Self::Visivel),
            "oculto" => Some(Self::Oculto),
            "escolha" => Some(Self::Escolha),
            _ => None,
        }
    }

    pub const fn permite_visivel(self) -> bool {
        matches!(self, Self::Visivel | Self::Escolha)
    }

    pub const fn permite_oculto(self) -> bool {
        matches!(self, Self::Oculto | Self::Escolha)
    }

    /// Indica se uma política aprovada (`self`) cobre o pedido do manifesto (`pedido`).
    pub const fn cobre(self, pedido: Self) -> bool {
        match self {
            Self::Escolha => true,
            Self::Visivel => matches!(pedido, Self::Visivel),
            Self::Oculto => matches!(pedido, Self::Oculto),
        }
    }
}

/// Declaração no manifesto `nucleo-app.json` (campo `roteador` ou alias `conversas`) para
/// habilitar o app a acionar o roteador do CorpPane (etapa 1 de 3: manifesto → admin → pessoa).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RoteadorApp {
    pub motivo: String,
    #[serde(default)]
    pub modo: ModoRoteadorApp,
    #[serde(default)]
    pub visibilidade: VisibilidadeChatApp,
    #[serde(default = "padrao_rodando_roteador_app")]
    pub rodando: u8,
}

pub fn validar_roteador_app(r: &RoteadorApp) -> Result<(), ErroC4> {
    let m = r.motivo.trim();
    let chars = m.chars().count();
    if m.is_empty() || chars > ROTEADOR_APP_MOTIVO_MAX_CHARS || tem_controle_ou_m73(m) {
        return Err(erro_manifesto(
            "roteador.motivo",
            format!(
                "roteador.motivo obrigatório com 1 a {ROTEADOR_APP_MOTIVO_MAX_CHARS} caracteres válidos."
            ),
        ));
    }
    if !(ROTEADOR_APP_RODANDO_MIN..=ROTEADOR_APP_RODANDO_MAX).contains(&r.rodando) {
        return Err(erro_manifesto(
            "roteador.rodando",
            format!(
                "roteador.rodando deve estar entre {ROTEADOR_APP_RODANDO_MIN} e {ROTEADOR_APP_RODANDO_MAX}."
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ManifestoApp {
    pub versao_manifesto: u32,
    pub nome: String,
    pub titulo: String,
    #[serde(default)]
    pub descricao: Option<String>,
    #[serde(default)]
    pub icone: Option<String>,
    #[serde(default)]
    pub visibilidade_areas: VisibilidadeAreas,
    #[serde(default)]
    pub suporta_areas: bool,
    #[serde(default)]
    pub acesso_padrao: AcessoPadraoApp,
    pub papeis: Vec<String>,
    pub transporte: TransporteApp,
    pub comandos: ComandosApp,
    pub saude: SaudeApp,
    #[serde(default)]
    pub rotas_publicas: Vec<RotaPublicaApp>,
    #[serde(default)]
    pub websocket: bool,
    #[serde(default)]
    pub palco_permitido: bool,
    #[serde(default)]
    pub cartoes_prefixos: Vec<String>,
    #[serde(default)]
    pub coop_popups: bool,
    #[serde(default)]
    pub cookies_proprios: Vec<String>,
    #[serde(default)]
    pub pacotes_sistema: Vec<String>,
    #[serde(default)]
    pub chaves: Vec<ChaveDeclaradaApp>,
    #[serde(default)]
    pub env_publico: BTreeMap<String, String>,
    #[serde(default)]
    pub recursos: RecursosApp,
    #[serde(default)]
    pub tarefas_periodicas: Vec<TarefaPeriodicaApp>,
    #[serde(default)]
    pub mcp: Option<McpApp>,
    #[serde(default, alias = "conversas")]
    pub roteador: Option<RoteadorApp>,
    #[serde(default)]
    pub dados_compartilhados_area: Option<bool>,
    #[serde(default)]
    pub privado: Vec<String>,
}

impl ManifestoApp {
    /// Valor efetivo de `dados_compartilhados_area` (`true` se `acesso_padrao == area`, `false` nos
    /// demais casos quando omitido, `C4-09.3`).
    pub fn dados_compartilhados_area_efetivo(&self) -> bool {
        self.dados_compartilhados_area
            .unwrap_or(self.acesso_padrao == AcessoPadraoApp::Area)
    }

    /// Indica se `caminho_rel` coincide com uma pasta declarada em `privado` ou é descendente
    /// dela (comparação estrita por segmento: `"contas"` casa `"contas/leo"`, mas não `"contas2"`).
    pub fn caminho_e_privado(&self, caminho_rel: &str) -> bool {
        let alvo = caminho_rel.trim_matches('/');
        if alvo.is_empty() {
            return false;
        }
        self.privado.iter().any(|p| {
            let base = p.trim_matches('/');
            !base.is_empty()
                && (alvo == base
                    || alvo
                        .strip_prefix(base)
                        .is_some_and(|resto| resto.starts_with('/')))
        })
    }

    pub fn regras_rotas_publicas_proxy(&self) -> Vec<RotaPublicaProxy> {
        self.rotas_publicas
            .iter()
            .map(RotaPublicaApp::para_regra_proxy)
            .collect()
    }
}

fn erro_manifesto(campo: &str, msg: impl Into<String>) -> ErroC4 {
    ErroC4::entrada_invalida(ERRO_APP_MANIFESTO_INVALIDO, msg)
        .com_regra("C4-09.3")
        .com_campo(campo)
}

fn eh_papel_slug_valido(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        && s != "sem_acesso"
}

fn eh_socket_nome_valido(s: &str) -> bool {
    let Some(base) = s.strip_suffix(".sock") else {
        return false;
    };
    let bytes = base.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn eh_caminho_saude_ou_mcp_valido(caminho: &str, exigir_nao_raiz: bool) -> bool {
    let Some(resto) = caminho.strip_prefix('/') else {
        return false;
    };
    if exigir_nao_raiz && resto.is_empty() {
        return false;
    }
    if resto.len() > 120 {
        return false;
    }
    if !resto
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
    {
        return false;
    }
    if caminho.contains("..") || caminho.contains("//") {
        return false;
    }
    let lower = caminho.to_ascii_lowercase();
    if lower == "/_nucleo" || lower.starts_with("/_nucleo") {
        return false;
    }
    true
}

fn eh_caminho_relativo_interno_valido(rel: &str, max_bytes: usize) -> bool {
    if rel.is_empty()
        || rel.len() > max_bytes
        || rel.starts_with('/')
        || rel.contains("..")
        || rel.contains("//")
        || rel.contains('\\')
        || tem_controle_ou_m73(rel)
    {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return false;
        }
    }
    true
}

/// Valida uma entrada de `ManifestoApp.privado`: caminho relativo limpo sob a pasta de dados
/// do app (sem barra inicial/final, sem `..`, sem `.`, sem `.git`, sem `//`, sem `\`, sem
/// controles/M-73 e com segmentos estritamente `[a-zA-Z0-9._-]`).
pub fn eh_pasta_privada_app_valida(rel: &str) -> bool {
    if !eh_caminho_relativo_interno_valido(rel, 160) || rel.ends_with('/') {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".git")
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    true
}

fn validar_argv(argv: &[String], campo: &str) -> Result<(), ErroC4> {
    if argv.is_empty() || argv.len() > MAX_COMANDO_ARGV {
        return Err(erro_manifesto(
            campo,
            format!("{campo} deve conter entre 1 e {MAX_COMANDO_ARGV} argumentos."),
        ));
    }
    for (idx, arg) in argv.iter().enumerate() {
        if arg.is_empty() || arg.contains('\0') {
            return Err(erro_manifesto(
                campo,
                format!("{campo}[{idx}] é vazio ou contém byte NUL."),
            ));
        }
        if idx == 0 && (tem_controle_c0_c1(arg) || arg.trim().is_empty()) {
            return Err(erro_manifesto(
                campo,
                format!("Executável em {campo}[0] contém controles ou espaço vazio."),
            ));
        }
    }
    Ok(())
}

fn eh_nome_cookie_valido(nome: &str) -> bool {
    let bytes = nome.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let lower = nome.to_ascii_lowercase();
    if lower.starts_with("__host-") || eh_cookie_reservado_nucleo(&lower) {
        return false;
    }
    bytes.iter().all(|&b| {
        (0x21..=0x7e).contains(&b)
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    })
}

fn eh_pacote_sistema_valido(pkg: &str) -> bool {
    let bytes = pkg.as_bytes();
    if !(2..=64).contains(&bytes.len()) {
        return false;
    }
    let Some(&primeiro) = bytes.first() else {
        return false;
    };
    if !(primeiro.is_ascii_lowercase() || primeiro.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'))
}

fn eh_chave_declarada_nome_valido(nome: &str) -> bool {
    let bytes = nome.as_bytes();
    (2..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        && !nome.starts_with("NUCLEO_")
}

fn eh_env_publico_chave_valida(chave: &str) -> bool {
    let bytes = chave.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let Some(&primeiro) = bytes.first() else {
        return false;
    };
    if !(primeiro.is_ascii_alphabetic() || primeiro == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    let upper = chave.to_ascii_uppercase();
    if upper.starts_with("NUCLEO_")
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || ENV_VAR_PERIGOSAS.contains(&upper.as_str())
    {
        return false;
    }
    for proibido in ["TOKEN", "SECRET", "PASSWORD", "KEY"] {
        if upper.contains(proibido) {
            return false;
        }
    }
    true
}

fn eh_id_tarefa_valido(id: &str) -> bool {
    let bytes = id.as_bytes();
    if !(1..=32).contains(&bytes.len()) {
        return false;
    }
    let Some(&primeiro) = bytes.first() else {
        return false;
    };
    if !(primeiro.is_ascii_lowercase() || primeiro.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Valida uma entrada de `rotas_publicas` conforme `C4-13.1`..`.3`, retornando
/// `400 app.rota_publica_invalida` para qualquer prefixo ou método proibido.
pub fn validar_rota_publica_app(rota: &RotaPublicaApp, idx: usize) -> Result<(), ErroC4> {
    let campo = format!("rotas_publicas[{idx}]");
    let p = rota.prefixo.as_str();
    let lower = p.to_ascii_lowercase();

    let invalido = !p.starts_with('/')
        || p.len() > 160
        || p == "/"
        || lower == "/api"
        || lower == "/api/"
        || lower == "/_nucleo"
        || lower.starts_with("/_nucleo")
        || contem_segmento_ponto(p)
        || p.contains("..")
        || p.contains("//")
        || p.contains('\\')
        || p.contains('*')
        || p.contains('?')
        || p.contains('#')
        || p.contains('%')
        || p.contains(';')
        || p.bytes().any(|b| b.is_ascii_whitespace())
        || tem_controle_ou_m73(p);

    if invalido {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ROTA_PUBLICA_INVALIDA,
            format!("Prefixo de rota pública inválido: \"{p}\"."),
        )
        .com_regra("C4-13.1")
        .com_campo(campo));
    }

    if rota.metodos.is_empty() {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ROTA_PUBLICA_INVALIDA,
            "rotas_publicas deve declarar ao menos um método HTTP.",
        )
        .com_regra("C4-13.1")
        .com_campo(campo));
    }

    for metodo in &rota.metodos {
        let up = metodo.to_ascii_uppercase();
        if !METODOS_HTTP_PERMITIDOS.contains(&up.as_str()) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_ROTA_PUBLICA_INVALIDA,
                format!("Método HTTP inválido em rotas_publicas: \"{metodo}\"."),
            )
            .com_regra("C4-13.1")
            .com_campo(campo));
        }
        if rota.tipo == TipoRotaPublicaProxy::LeituraPublica && up != "GET" && up != "HEAD" {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_ROTA_PUBLICA_INVALIDA,
                format!("Rota leitura_publica aceita apenas GET e HEAD; recusado \"{metodo}\"."),
            )
            .com_regra("C4-13.2")
            .com_campo(campo));
        }
    }

    if let Some(taxa) = rota.taxa_max_ip_min
        && !(TAXA_ROTA_PUBLICA_MIN..=TAXA_ROTA_PUBLICA_MAX).contains(&taxa)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ROTA_PUBLICA_INVALIDA,
            format!(
                "taxa_max_ip_min deve estar entre {TAXA_ROTA_PUBLICA_MIN} e {TAXA_ROTA_PUBLICA_MAX}."
            ),
        )
        .com_regra("C4-09.3")
        .com_campo(campo));
    }

    Ok(())
}

/// Faz o parse estrito (`#[serde(deny_unknown_fields)]`, `<= 64 KiB`, UTF-8) e valida todos os
/// campos do manifesto `nucleo-app.json` (`C4-09`, `C4-13`, `C4-18.2`).
pub fn parsear_e_validar_manifesto_app(bytes: &[u8]) -> Result<ManifestoApp, ErroC4> {
    if bytes.len() > MAX_MANIFESTO_APP_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            format!("Manifesto excede o teto de {MAX_MANIFESTO_APP_BYTES} bytes (64 KiB)."),
        )
        .com_regra("C4-09.1"));
    }

    let texto = std::str::from_utf8(bytes).map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "Manifesto nucleo-app.json deve ser UTF-8 válido.",
        )
        .com_regra("C4-09.1")
    })?;

    let manifesto: ManifestoApp = serde_json::from_str(texto).map_err(|e| {
        ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            format!("Erro ao analisar nucleo-app.json (modo estrito deny_unknown_fields): {e}"),
        )
        .com_regra("C4-09.2")
    })?;

    validar_manifesto_app(&manifesto)?;
    Ok(manifesto)
}

/// Valida todas as invariantes semânticas de um [`ManifestoApp`] já deserializado (`C4-09`, `C4-13`).
pub fn validar_manifesto_app(m: &ManifestoApp) -> Result<(), ErroC4> {
    if m.versao_manifesto != VERSAO_MANIFESTO_ATUAL {
        return Err(erro_manifesto(
            "versao_manifesto",
            format!("versao_manifesto deve ser {VERSAO_MANIFESTO_ATUAL}."),
        ));
    }

    if !validar_slug_com_max(&m.nome, 32) {
        return Err(erro_manifesto(
            "nome",
            format!(
                "Slug de app inválido, reservado ou com prefixo proibido pv: \"{}\".",
                m.nome
            ),
        ));
    }

    let titulo_chars = m.titulo.chars().count();
    if m.titulo.trim().is_empty()
        || !(1..=60).contains(&titulo_chars)
        || tem_controle_ou_m73(&m.titulo)
    {
        return Err(erro_manifesto(
            "titulo",
            "titulo deve ter entre 1 e 60 caracteres UTF-8 sem controles ou anomalias M-73.",
        ));
    }

    if let Some(desc) = &m.descricao
        && (desc.chars().count() > 240 || tem_controle_ou_m73(desc))
    {
        return Err(erro_manifesto(
            "descricao",
            "descricao deve ter até 240 caracteres UTF-8 sem controles ou anomalias M-73.",
        ));
    }

    if let Some(icone) = &m.icone {
        let lower = icone.to_ascii_lowercase();
        let ext_ok = lower.ends_with(".png") || lower.ends_with(".webp") || lower.ends_with(".svg");
        if !eh_caminho_relativo_interno_valido(icone, 240) || !ext_ok {
            return Err(erro_manifesto(
                "icone",
                "icone deve ser caminho relativo seguro com extensão .png, .webp ou .svg.",
            ));
        }
    }

    // papeis: 1..=10 únicos ^[a-z0-9_]{2,32}$
    if m.papeis.is_empty() || m.papeis.len() > MAX_PAPEIS_APP {
        return Err(erro_manifesto(
            "papeis",
            format!("papeis deve conter entre 1 e {MAX_PAPEIS_APP} papéis."),
        ));
    }
    let mut papeis_vistos = HashSet::with_capacity(m.papeis.len());
    for papel in &m.papeis {
        if !eh_papel_slug_valido(papel) || !papeis_vistos.insert(papel.as_str()) {
            return Err(erro_manifesto(
                "papeis",
                format!("Papel inválido ou duplicado no manifesto: \"{papel}\"."),
            ));
        }
    }

    // transporte
    match m.transporte.tipo {
        TipoTransporteApp::TcpLoopback => {
            if m.transporte.socket_nome.is_some() {
                return Err(erro_manifesto(
                    "transporte.socket_nome",
                    "socket_nome não deve ser definido quando transporte.tipo == tcp_loopback.",
                ));
            }
            match m.transporte.porta {
                Some(p) if (PORTA_APP_MIN..=PORTA_APP_MAX).contains(&p) => {}
                _ => {
                    return Err(erro_manifesto(
                        "transporte.porta",
                        format!(
                            "transporte.porta obrigatória na faixa {PORTA_APP_MIN}..={PORTA_APP_MAX}."
                        ),
                    ));
                }
            }
        }
        TipoTransporteApp::Uds => {
            if m.transporte.porta.is_some() {
                return Err(erro_manifesto(
                    "transporte.porta",
                    "porta não deve ser definida quando transporte.tipo == uds.",
                ));
            }
            match m.transporte.socket_nome.as_deref() {
                Some(sock) if eh_socket_nome_valido(sock) => {}
                _ => {
                    return Err(erro_manifesto(
                        "transporte.socket_nome",
                        "transporte.socket_nome obrigatório no formato ^[a-z0-9_-]{1,32}\\.sock$.",
                    ));
                }
            }
        }
    }

    // comandos
    if let Some(prep) = &m.comandos.preparar {
        validar_argv(prep, "comandos.preparar")?;
    }
    validar_argv(&m.comandos.iniciar, "comandos.iniciar")?;

    // saude
    if !eh_caminho_saude_ou_mcp_valido(&m.saude.caminho, false) {
        return Err(erro_manifesto(
            "saude.caminho",
            "saude.caminho inválido (esperado ^/[a-zA-Z0-9/_.-]{0,120}$, sem .. ou /_nucleo).",
        ));
    }
    if !(SAUDE_TIMEOUT_MIN_S..=SAUDE_TIMEOUT_MAX_S).contains(&m.saude.timeout_inicial_s) {
        return Err(erro_manifesto(
            "saude.timeout_inicial_s",
            format!(
                "saude.timeout_inicial_s deve estar entre {SAUDE_TIMEOUT_MIN_S} e {SAUDE_TIMEOUT_MAX_S}."
            ),
        ));
    }
    if !(SAUDE_INTERVALO_MIN_S..=SAUDE_INTERVALO_MAX_S).contains(&m.saude.intervalo_s) {
        return Err(erro_manifesto(
            "saude.intervalo_s",
            format!(
                "saude.intervalo_s deve estar entre {SAUDE_INTERVALO_MIN_S} e {SAUDE_INTERVALO_MAX_S}."
            ),
        ));
    }

    // rotas_publicas (`C4-13`)
    if m.rotas_publicas.len() > MAX_ROTAS_PUBLICAS {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ROTA_PUBLICA_INVALIDA,
            format!("rotas_publicas excede o limite de {MAX_ROTAS_PUBLICAS} itens."),
        )
        .com_regra("C4-13.1")
        .com_campo("rotas_publicas"));
    }
    for (idx, rota) in m.rotas_publicas.iter().enumerate() {
        validar_rota_publica_app(rota, idx)?;
    }

    // cartoes_prefixos (<= 10, proíbe / e /_nucleo*)
    if m.cartoes_prefixos.len() > MAX_CARTOES_PREFIXOS {
        return Err(erro_manifesto(
            "cartoes_prefixos",
            format!("cartoes_prefixos excede o limite de {MAX_CARTOES_PREFIXOS} itens."),
        ));
    }
    for pref in &m.cartoes_prefixos {
        let lower = pref.to_ascii_lowercase();
        let invalido = !pref.starts_with('/')
            || pref == "/"
            || pref.len() > 120
            || lower == "/_nucleo"
            || lower.starts_with("/_nucleo")
            || contem_segmento_ponto(pref)
            || pref.contains("..")
            || pref.contains("//")
            || pref.contains('\\')
            || pref.contains('*')
            || pref.contains('?')
            || pref.contains('#')
            || pref.contains('%')
            || pref.contains(';')
            || tem_controle_ou_m73(pref);
        if invalido {
            return Err(erro_manifesto(
                "cartoes_prefixos",
                format!("Prefixo inválido em cartoes_prefixos: \"{pref}\"."),
            ));
        }
    }

    // cookies_proprios (<= 10)
    if m.cookies_proprios.len() > MAX_COOKIES_PROPRIOS {
        return Err(erro_manifesto(
            "cookies_proprios",
            format!("cookies_proprios excede o limite de {MAX_COOKIES_PROPRIOS} itens."),
        ));
    }
    let mut cookies_vistos = HashSet::with_capacity(m.cookies_proprios.len());
    for c in &m.cookies_proprios {
        if !eh_nome_cookie_valido(c) || !cookies_vistos.insert(c.as_str()) {
            return Err(erro_manifesto(
                "cookies_proprios",
                format!("Cookie auxiliar inválido, duplicado ou com prefixo proibido: \"{c}\"."),
            ));
        }
    }

    // pacotes_sistema (<= 20)
    if m.pacotes_sistema.len() > MAX_PACOTES_SISTEMA {
        return Err(erro_manifesto(
            "pacotes_sistema",
            format!("pacotes_sistema excede o limite de {MAX_PACOTES_SISTEMA} itens."),
        ));
    }
    for pkg in &m.pacotes_sistema {
        if !eh_pacote_sistema_valido(pkg) {
            return Err(erro_manifesto(
                "pacotes_sistema",
                format!("Nome de pacote de sistema inválido: \"{pkg}\"."),
            ));
        }
    }

    // chaves (<= 40)
    if m.chaves.len() > MAX_CHAVES_APP {
        return Err(erro_manifesto(
            "chaves",
            format!("chaves excede o limite de {MAX_CHAVES_APP} itens."),
        ));
    }
    let mut chaves_vistas = HashSet::with_capacity(m.chaves.len());
    for chave in &m.chaves {
        if !eh_chave_declarada_nome_valido(&chave.nome)
            || !chaves_vistas.insert(chave.nome.as_str())
        {
            return Err(erro_manifesto(
                "chaves",
                format!(
                    "Nome de chave inválido, duplicado ou reservado (NUCLEO_): \"{}\".",
                    chave.nome
                ),
            ));
        }
        if chave.descricao.chars().count() > 160 || tem_controle_ou_m73(&chave.descricao) {
            return Err(erro_manifesto(
                "chaves",
                format!("Descrição inválida para a chave \"{}\".", chave.nome),
            ));
        }
    }

    // env_publico (<= 40)
    if m.env_publico.len() > MAX_ENV_PUBLICO {
        return Err(erro_manifesto(
            "env_publico",
            format!("env_publico excede o limite de {MAX_ENV_PUBLICO} pares."),
        ));
    }
    for (k, v) in &m.env_publico {
        if !eh_env_publico_chave_valida(k) {
            return Err(erro_manifesto(
                "env_publico",
                format!("Chave proibida ou inválida em env_publico: \"{k}\"."),
            ));
        }
        if v.len() > 4096 || v.contains('\0') || v.contains('\r') || v.contains('\n') {
            return Err(erro_manifesto(
                "env_publico",
                format!("Valor inválido em env_publico[\"{k}\"]."),
            ));
        }
    }

    // recursos
    if !(RECURSOS_MEMORIA_MIN_MB..=RECURSOS_MEMORIA_MAX_MB).contains(&m.recursos.memoria_max_mb) {
        return Err(erro_manifesto(
            "recursos.memoria_max_mb",
            format!(
                "recursos.memoria_max_mb deve estar entre {RECURSOS_MEMORIA_MIN_MB} e {RECURSOS_MEMORIA_MAX_MB}."
            ),
        ));
    }
    if !(RECURSOS_CPU_MIN_PCT..=RECURSOS_CPU_MAX_PCT).contains(&m.recursos.cpu_quota_pct) {
        return Err(erro_manifesto(
            "recursos.cpu_quota_pct",
            format!(
                "recursos.cpu_quota_pct deve estar entre {RECURSOS_CPU_MIN_PCT} e {RECURSOS_CPU_MAX_PCT}."
            ),
        ));
    }
    if !(RECURSOS_TAREFAS_MIN..=RECURSOS_TAREFAS_MAX).contains(&m.recursos.tarefas_max) {
        return Err(erro_manifesto(
            "recursos.tarefas_max",
            format!(
                "recursos.tarefas_max deve estar entre {RECURSOS_TAREFAS_MIN} e {RECURSOS_TAREFAS_MAX}."
            ),
        ));
    }

    // tarefas_periodicas (`C4-09.3` + `C4-18.2`: <= 10 itens, timeout_min 1..=60 -> 422 app.limite_tarefas)
    if m.tarefas_periodicas.len() > MAX_TAREFAS_PERIODICAS_APP {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_APP_LIMITE_TAREFAS,
            format!("App excede o teto de {MAX_TAREFAS_PERIODICAS_APP} tarefas periódicas."),
        )
        .com_regra("C4-18.2")
        .com_campo("tarefas_periodicas"));
    }
    let mut ids_tarefas = HashSet::with_capacity(m.tarefas_periodicas.len());
    for (idx, t) in m.tarefas_periodicas.iter().enumerate() {
        let campo = format!("tarefas_periodicas[{idx}]");
        if !eh_id_tarefa_valido(&t.id) || !ids_tarefas.insert(t.id.as_str()) {
            return Err(erro_manifesto(
                &campo,
                format!(
                    "id de tarefa periódica inválido ou duplicado: \"{}\".",
                    t.id
                ),
            ));
        }
        let tit_len = t.titulo.chars().count();
        if t.titulo.trim().is_empty()
            || !(1..=80).contains(&tit_len)
            || tem_controle_ou_m73(&t.titulo)
        {
            return Err(erro_manifesto(
                &campo,
                "titulo da tarefa periódica deve ter entre 1 e 80 caracteres válidos.",
            ));
        }
        if !(TAREFA_TIMEOUT_MIN..=TAREFA_TIMEOUT_MAX_MIN).contains(&t.timeout_min) {
            return Err(ErroC4::entidade_improcesavel(
                ERRO_APP_LIMITE_TAREFAS,
                format!(
                    "timeout_min deve estar entre {TAREFA_TIMEOUT_MIN} e {TAREFA_TIMEOUT_MAX_MIN} minutos."
                ),
            )
            .com_regra("C4-18.2")
            .com_campo(campo));
        }
        match (&t.cron, t.intervalo_min) {
            (Some(c), None) => {
                if !cron_valido(c) {
                    return Err(erro_manifesto(
                        &campo,
                        format!("Expressão cron inválida em tarefa periódica: \"{c}\"."),
                    ));
                }
            }
            (None, Some(iv)) => {
                if !(TAREFA_INTERVALO_MIN..=TAREFA_INTERVALO_MAX).contains(&iv) {
                    return Err(erro_manifesto(
                        &campo,
                        format!(
                            "intervalo_min deve estar entre {TAREFA_INTERVALO_MIN} e {TAREFA_INTERVALO_MAX}."
                        ),
                    ));
                }
            }
            _ => {
                return Err(erro_manifesto(
                    &campo,
                    "Tarefa periódica deve informar exatamente um entre cron ou intervalo_min.",
                ));
            }
        }
        validar_argv(&t.comando, &format!("{campo}.comando"))?;
    }

    // mcp
    if let Some(mcp) = &m.mcp {
        if mcp.habilitado {
            match mcp.caminho.as_deref() {
                Some(c) if eh_caminho_saude_ou_mcp_valido(c, true) => {}
                _ => {
                    return Err(erro_manifesto(
                        "mcp.caminho",
                        "mcp.caminho obrigatório e válido (^/[a-zA-Z0-9/_.-]{1,120}$) quando mcp.habilitado == true.",
                    ));
                }
            }
        } else if let Some(c) = mcp.caminho.as_deref()
            && !eh_caminho_saude_ou_mcp_valido(c, true)
        {
            return Err(erro_manifesto("mcp.caminho", "mcp.caminho inválido."));
        }
        if let Some(instr) = mcp.instrucoes_rel.as_deref()
            && !eh_caminho_relativo_interno_valido(instr, 240)
        {
            return Err(erro_manifesto(
                "mcp.instrucoes_rel",
                "mcp.instrucoes_rel deve ser caminho relativo seguro dentro da pasta do app.",
            ));
        }
    }

    // roteador (opcional; etapa 1 de 3: manifesto -> liberação do admin -> consentimento por pessoa)
    if let Some(rot) = &m.roteador {
        validar_roteador_app(rot)?;
    }

    // privado (<= 20 pastas relativas limpas e únicas para isolamento por pessoa)
    if m.privado.len() > MAX_PASTAS_PRIVADAS_APP {
        return Err(erro_manifesto(
            "privado",
            format!("privado excede o limite de {MAX_PASTAS_PRIVADAS_APP} pastas."),
        ));
    }
    let mut privadas_vistas = HashSet::with_capacity(m.privado.len());
    for (idx, pasta) in m.privado.iter().enumerate() {
        if !eh_pasta_privada_app_valida(pasta) {
            return Err(erro_manifesto(
                &format!("privado[{idx}]"),
                format!(
                    "Pasta privada inválida em privado[{idx}]: \"{pasta}\" (exige caminho relativo limpo sem .., barra inicial ou caractere inválido)."
                ),
            ));
        }
        if !privadas_vistas.insert(pasta.as_str()) {
            return Err(erro_manifesto(
                &format!("privado[{idx}]"),
                format!("Pasta privada duplicada no manifesto: \"{pasta}\"."),
            ));
        }
    }

    Ok(())
}

// ── C4-12: Resolução determinística de `papel_app` e guarda `so_apps` ───────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoConta {
    Ativa,
    Inativa,
    Suspensa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelConta {
    Administrador,
    Usuario,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcesso {
    Completo,
    SoApps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelBaseApp {
    Administrador,
    Operador,
    Leitura,
    SemAcesso,
}

impl PapelBaseApp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Administrador => "administrador",
            Self::Operador => "operador",
            Self::Leitura => "leitura",
            Self::SemAcesso => "sem_acesso",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

/// Dados da conta avaliados na resolução determinística de acesso (`C4-12.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContaAcessoApp {
    pub estado: EstadoConta,
    pub papel: PapelConta,
    pub escopo_acesso: EscopoAcesso,
}

/// Política do app avaliada na resolução determinística de acesso (`C4-12.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaAppAcesso {
    pub papeis: Vec<String>,
    pub acesso_padrao: AcessoPadraoApp,
    pub pessoa_tem_acesso_ativo_area: bool,
}

/// Implementa exatamente os 5 passos determinísticos (fail-closed) de `C4-12.2`:
/// 1. `auth_contas.estado != 'ativa'` → `401`;
/// 2. `pessoas_apps_acesso`: `sem_acesso` → `403`; registro positivo usa `apps_papeis_pessoa` (se
///    constar em `papeis`) ou `papel_app` / projeção `administrador -> papeis[0]`,
///    `leitura -> papeis[last]`, `operador -> intermediário sem escalar`;
/// 3. `escopo_acesso == so_apps` sem registro positivo → `403 acesso.somente_apps` (default-deny);
/// 4. `auth_contas.papel == administrador` → `apps_papeis_pessoa` (se válido) ou `papeis[0]`;
/// 5. `membro` (`usuario` + `completo`) sem registro explícito → aplica `acesso_padrao`
///    (`lista_explicita`/`somente_admins` → `403`, `area` → `papeis[last]` só na área,
///    `todos_completos` → `papeis[last]`).
pub fn resolver_papel_app(
    conta: &ContaAcessoApp,
    politica: &PoliticaAppAcesso,
    acesso_base: Option<PapelBaseApp>,
    papel_custom: Option<&str>,
) -> Result<String, ErroC4> {
    // Passo 1: conta inativa/suspensa -> 401
    if conta.estado != EstadoConta::Ativa {
        return Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Conta inativa ou suspensa não pode acessar apps.",
        )
        .com_regra("C4-12.2.1"));
    }

    let (Some(maior_poder), Some(menor_poder)) = (politica.papeis.first(), politica.papeis.last())
    else {
        return Err(ErroC4::proibido(
            ERRO_APP_ACESSO_NEGADO,
            "App sem lista válida de papéis configurada.",
        )
        .com_regra("C4-12.1"));
    };

    let papel_custom_valido = papel_custom.filter(|pc| politica.papeis.iter().any(|p| p == pc));

    // Passo 2: consulta pessoas_apps_acesso
    if let Some(base) = acesso_base {
        if base == PapelBaseApp::SemAcesso {
            let codigo = if conta.escopo_acesso == EscopoAcesso::SoApps {
                ERRO_ACESSO_SOMENTE_APPS
            } else {
                ERRO_APP_ACESSO_NEGADO
            };
            return Err(
                ErroC4::proibido(codigo, "Acesso explicitamente bloqueado (sem_acesso).")
                    .com_regra("C4-12.2.2"),
            );
        }
        if let Some(pc) = papel_custom_valido {
            return Ok(pc.to_owned());
        }
        if politica.papeis.iter().any(|p| p == base.as_str()) {
            return Ok(base.as_str().to_owned());
        }
        let projetado = match base {
            PapelBaseApp::Administrador => maior_poder.clone(),
            PapelBaseApp::Leitura => menor_poder.clone(),
            PapelBaseApp::Operador => {
                // Intermediário sem escalar a maior_poder quando há 2+ papéis.
                let idx = politica.papeis.len() / 2;
                politica.papeis[idx].clone()
            }
            PapelBaseApp::SemAcesso => menor_poder.clone(),
        };
        return Ok(projetado);
    }

    // Passo 3: conta so_apps sem registro positivo -> default-deny absoluto (`403 acesso.somente_apps`)
    if conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_SOMENTE_APPS,
            "Conta somente_apps exige concessão explícita positiva em pessoas_apps_acesso.",
        )
        .com_regra("C4-12.2.3"));
    }

    // Passo 4: administrador completo -> maior poder (papeis[0]), salvo papel_custom válido
    if conta.papel == PapelConta::Administrador {
        if let Some(pc) = papel_custom_valido {
            return Ok(pc.to_owned());
        }
        return Ok(maior_poder.clone());
    }

    // Passo 5: membro (usuario + completo) sem entrada explícita -> aplica acesso_padrao
    match politica.acesso_padrao {
        AcessoPadraoApp::ListaExplicita | AcessoPadraoApp::SomenteAdmins => Err(ErroC4::proibido(
            ERRO_APP_ACESSO_NEGADO,
            "Acesso ao app exige concessão explícita ou papel de administrador.",
        )
        .com_regra("C4-12.2.5")),
        AcessoPadraoApp::Area => {
            if politica.pessoa_tem_acesso_ativo_area {
                Ok(menor_poder.clone())
            } else {
                Err(ErroC4::proibido(
                    ERRO_APP_ACESSO_NEGADO,
                    "Pessoa sem acesso ativo à área de origem do app.",
                )
                .com_regra("C4-12.2.5"))
            }
        }
        AcessoPadraoApp::TodosCompletos => Ok(menor_poder.clone()),
    }
}

/// Guarda de allowlist de rotas HTTP para contas `so_apps` (`C3-18.1` + extensão aditiva `C4-12.4`).
///
/// Para `EscopoAcesso::Completo`, libera para as regras normais de autorização da rota.
/// Para `EscopoAcesso::SoApps`, aceita exclusivamente:
/// - `GET /api/v1/apps`;
/// - `GET /api/v1/apps/{slug}` (somente se `{slug}` autorizado);
/// - `POST /api/v1/apps/{slug}/bilhete` (somente se `{slug}` autorizado);
/// - `GET /api/v1/apps/fixados`;
/// - `PUT /api/v1/apps/fixados` (aparelho `>= operacao` e todos os slugs no corpo autorizados).
///
/// Todas as demais rotas (publicados, prévias, atalhos, telas, rascunhos, admin) devolvem
/// `403 acesso.somente_apps`.
pub fn verificar_guarda_so_apps(
    escopo: EscopoAcesso,
    metodo: &str,
    caminho: &str,
    slugs_autorizados: &[String],
    slugs_fixados_solicitados: Option<&[String]>,
    escopo_aparelho: Option<EscopoAparelho>,
) -> Result<(), ErroC4> {
    if escopo == EscopoAcesso::Completo {
        return Ok(());
    }

    let m = metodo.trim().to_ascii_uppercase();
    let sem_query = caminho.split('?').next().unwrap_or("");
    let caminho_limpo = sem_query.trim_end_matches('/');

    // 1. GET /api/v1/apps
    if m == "GET" && caminho_limpo == "/api/v1/apps" {
        return Ok(());
    }

    // 2. GET / PUT /api/v1/apps/fixados
    if caminho_limpo == "/api/v1/apps/fixados" {
        if m == "GET" {
            return Ok(());
        }
        if m == "PUT" {
            if escopo_aparelho == Some(EscopoAparelho::Leitura) {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Aparelho somente leitura não pode alterar apps fixados.",
                )
                .com_regra("C4-12.4"));
            }
            if let Some(solicitados) = slugs_fixados_solicitados {
                for slug in solicitados {
                    if !slugs_autorizados.iter().any(|a| a == slug) {
                        return Err(ErroC4::proibido(
                            ERRO_ACESSO_SOMENTE_APPS,
                            format!("Slug não autorizado em /api/v1/apps/fixados: \"{slug}\"."),
                        )
                        .com_regra("C4-12.4"));
                    }
                }
            }
            return Ok(());
        }
    }

    // 3. GET /api/v1/apps/{slug} e POST /api/v1/apps/{slug}/bilhete
    if let Some(resto) = caminho_limpo.strip_prefix("/api/v1/apps/") {
        let segmentos: Vec<&str> = resto.split('/').collect();
        match (m.as_str(), segmentos.as_slice()) {
            ("GET", [slug])
                if !matches!(*slug, "manifestos" | "atalhos" | "telas" | "fixados")
                    && slugs_autorizados.iter().any(|a| a == slug) =>
            {
                return Ok(());
            }
            ("POST", [slug, "bilhete"]) if slugs_autorizados.iter().any(|a| a == slug) => {
                return Ok(());
            }
            _ => {}
        }
    }

    Err(ErroC4::proibido(
        ERRO_ACESSO_SOMENTE_APPS,
        format!("Rota não permitida para conta so_apps: {m} {sem_query}."),
    )
    .com_regra("C4-12.4"))
}

// ── C4-11: Identidade assinada `x-nucleo-identidade`, tema e filtro de entrada ──────────────

/// Valor fechado permitido no cabeçalho `x-nucleo-tema` (`C4-11.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemaNucleo {
    Claro,
    Escuro,
    Sistema,
}

impl TemaNucleo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claro => "claro",
            Self::Escuro => "escuro",
            Self::Sistema => "sistema",
        }
    }
}

/// Valida o valor do cabeçalho `x-nucleo-tema` contra a lista fechada (`claro`, `escuro`, `sistema`).
pub fn validar_tema_nucleo(valor: &str) -> Result<TemaNucleo, ErroC4> {
    match valor {
        "claro" => Ok(TemaNucleo::Claro),
        "escuro" => Ok(TemaNucleo::Escuro),
        "sistema" => Ok(TemaNucleo::Sistema),
        _ => Err(ErroC4::entrada_invalida(
            ERRO_APP_IDENTIDADE_INVALIDA,
            format!("Valor inválido para x-nucleo-tema: \"{valor}\"."),
        )
        .com_regra("C4-11.4")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelAreaIdentidade {
    Administrador,
    Operador,
    SomenteLeitura,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct AreaIdentidade {
    pub id: String,
    pub nome: String,
    pub papel_area: PapelAreaIdentidade,
}

/// Payload assinado do cabeçalho `x-nucleo-identidade` (`C4-11.2`, `C4-11.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PayloadIdentidadeApp {
    pub v: u8,
    pub app: String,
    pub pessoa: String,
    pub nome: String,
    pub papel: PapelConta,
    pub papel_app: String,
    pub tipo_ator: String,
    pub usuario_so: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub areas: Option<Vec<AreaIdentidade>>,
    pub sessao_ref: String,
    pub iat: i64,
    pub expira_em: i64,
    pub nonce: String,
}

/// Parâmetros para construção ergonômica de um [`PayloadIdentidadeApp`] com `nonce` CSPRNG de 96 bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DadosIdentidadeApp {
    pub app: String,
    pub pessoa: String,
    pub nome: String,
    pub papel: PapelConta,
    pub papel_app: String,
    pub usuario_so: Option<String>,
    pub areas: Option<Vec<AreaIdentidade>>,
    pub sessao_ref: String,
}

/// Constrói um [`PayloadIdentidadeApp`] com versão `1`, `tipo_ator = "pessoa"`, TTL `<= 60 s`
/// e `nonce` CSPRNG de `96 bits` em base64url sem padding (`C4-11.2`).
pub fn construir_payload_identidade(
    dados: DadosIdentidadeApp,
    agora_unix_s: i64,
    ttl_s: Option<i64>,
) -> Result<PayloadIdentidadeApp, ErroC4> {
    let ttl = ttl_s.unwrap_or(TTL_IDENTIDADE_MAX_S);
    if !(1..=TTL_IDENTIDADE_MAX_S).contains(&ttl) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_IDENTIDADE_INVALIDA,
            format!("TTL da identidade assinada deve estar entre 1 e {TTL_IDENTIDADE_MAX_S} s."),
        )
        .com_regra("C4-11.2"));
    }
    if !eh_hex_minusculo_exato(&dados.sessao_ref, 16) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "sessao_ref deve conter exatamente 16 caracteres hexadecimais minúsculos.",
        )
        .com_regra("C4-11.2"));
    }
    let mut nonce_bytes = [0u8; NONCE_IDENTIDADE_BYTES];
    getrandom::fill(&mut nonce_bytes).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha ao obter entropia CSPRNG para nonce de identidade.",
        )
        .com_regra("C4-11.2")
    })?;
    let nonce = codificar_base64url_sem_padding(&nonce_bytes);
    nonce_bytes.fill(0);
    let _ = black_box(&mut nonce_bytes);

    Ok(PayloadIdentidadeApp {
        v: 1,
        app: dados.app,
        pessoa: dados.pessoa,
        nome: dados.nome,
        papel: dados.papel,
        papel_app: dados.papel_app,
        tipo_ator: "pessoa".to_owned(),
        usuario_so: dados.usuario_so,
        areas: dados.areas,
        sessao_ref: dados.sessao_ref,
        iat: agora_unix_s,
        expira_em: agora_unix_s.saturating_add(ttl),
        nonce,
    })
}

/// Emite o cabeçalho assinado `x-nucleo-identidade: <payload_b64>.<sig_b64>` via HMAC-SHA256
/// puro (`C4-11.2`).
pub fn emitir_identidade_assinada(
    payload: &PayloadIdentidadeApp,
    segredo_hmac: &[u8],
) -> Result<String, ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_IDENTIDADE_INVALIDA,
            format!("Segredo HMAC deve ter ao menos {MIN_SEGREDO_HMAC_BYTES} bytes (256 bits)."),
        )
        .com_regra("C4-11.2"));
    }
    if payload.v != 1
        || payload.app.is_empty()
        || payload.tipo_ator != "pessoa"
        || payload.nonce.is_empty()
        || payload.expira_em <= payload.iat
        || payload.expira_em.saturating_sub(payload.iat) > TTL_IDENTIDADE_MAX_S
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Payload de identidade inválido ou fora do teto TTL de 60 s.",
        )
        .com_regra("C4-11.2"));
    }

    let json_bytes = serde_json::to_vec(payload).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Falha ao serializar payload de identidade.",
        )
        .com_regra("C4-11.2")
    })?;
    let payload_b64 = codificar_base64url_sem_padding(&json_bytes);
    let mac = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    let sig_b64 = codificar_base64url_sem_padding(&mac);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verifica assinatura HMAC-SHA256 em tempo constante (`[u8; 32]`), `app == slug_esperado`,
/// `iat <= agora + 5` e `agora <= expira_em` (TTL `<= 60 s`) de `x-nucleo-identidade` (`C4-11.2`).
pub fn verificar_identidade_assinada(
    cabecalho: &str,
    slug_esperado: &str,
    segredo_hmac: &[u8],
    agora_unix_s: i64,
) -> Result<PayloadIdentidadeApp, ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES || cabecalho.is_empty() {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Cabeçalho x-nucleo-identidade ausente ou segredo inválido.",
        )
        .com_regra("C4-11.2"));
    }
    let Some((payload_b64, sig_b64)) = cabecalho.split_once('.') else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Formato inválido de x-nucleo-identidade.",
        )
        .com_regra("C4-11.2"));
    };
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Estrutura de segmentos inválida em x-nucleo-identidade.",
        )
        .com_regra("C4-11.2"));
    }

    let Some(sig_bytes) = decodificar_base64url_sem_padding(sig_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Assinatura base64url inválida em x-nucleo-identidade.",
        )
        .com_regra("C4-11.2"));
    };
    let Ok(sig_arr): Result<[u8; 32], _> = sig_bytes.try_into() else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Assinatura HMAC deve ter exatamente 32 bytes.",
        )
        .com_regra("C4-11.2"));
    };

    let esperado = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    if !igual_tempo_constante_32(&esperado, &sig_arr) {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Assinatura HMAC de x-nucleo-identidade inválida.",
        )
        .com_regra("C4-11.2"));
    }

    let Some(payload_bytes) = decodificar_base64url_sem_padding(payload_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Payload base64url inválido em x-nucleo-identidade.",
        )
        .com_regra("C4-11.2"));
    };
    let payload: PayloadIdentidadeApp = serde_json::from_slice(&payload_bytes).map_err(|_| {
        ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "JSON de payload inválido em x-nucleo-identidade.",
        )
        .com_regra("C4-11.2")
    })?;

    if payload.v != 1
        || payload.app != slug_esperado
        || payload.tipo_ator != "pessoa"
        || payload.nonce.is_empty()
        || payload.expira_em <= payload.iat
        || payload.expira_em.saturating_sub(payload.iat) > TTL_IDENTIDADE_MAX_S
        || payload.iat > agora_unix_s.saturating_add(TOLERANCIA_RELOGIO_IAT_S)
        || agora_unix_s > payload.expira_em
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_IDENTIDADE_INVALIDA,
            "Identidade expirada, adiantada ou destinada a outro app.",
        )
        .com_regra("C4-11.2"));
    }

    Ok(payload)
}

/// Modo de rota aplicado no descarte de cabeçalhos na entrada do proxy (`C4-11.1`, `C4-13.2`,
/// `C4-13.3`, `TC4-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoEntradaProxyApp {
    /// Rota autenticada: remove `x-nucleo-*`, `Authorization`, `DPoP` e cookies reservados do
    /// núcleo (preservando `__Host-*` próprios do app e nomes em `cookies_proprios`).
    Autenticada,
    /// Rota `leitura_publica`: remove `100%` de `Cookie`, `x-nucleo-*`, `Authorization` e `DPoP`.
    LeituraPublica,
    /// Rota `webhook`: remove `100%` de `Cookie`, `x-nucleo-*`, `DPoP` e `Authorization: Bearer`,
    /// preservando credenciais externas não-núcleo como `Authorization: Basic ...`, `HMAC` ou
    /// `Signature` (`C4-13.3`).
    Webhook,
}

fn eh_authorization_bearer(valor: &str) -> bool {
    valor
        .split_whitespace()
        .next()
        .is_some_and(|esquema| esquema.eq_ignore_ascii_case("bearer"))
}

/// Descarte obrigatório na entrada do proxy (`C4-11.1`, `C4-05.5`, `C4-13.2`, `C4-13.3`):
/// - sempre remove `x-nucleo-*` e `DPoP` (case-insensitive);
/// - em `Autenticada` e `LeituraPublica`, remove `Authorization` integralmente;
/// - em `Webhook`, remove apenas `Authorization: Bearer ...` e preserva credenciais externas
///   como `Authorization: Basic ...` / `HMAC` / `Signature`;
/// - em `Autenticada`, filtra `Cookie` preservando `__Host-*` próprios do app e
///   `cookies_proprios`; em `LeituraPublica` e `Webhook`, descarta `100%` dos cookies.
pub fn filtrar_cabecalhos_entrada_app(
    cabecalhos: &[(String, String)],
    cookies_proprios: &[String],
    modo: ModoEntradaProxyApp,
) -> Vec<(String, String)> {
    let mut filtrados = Vec::with_capacity(cabecalhos.len());
    let mut cookies_brutos = Vec::new();

    for (nome, valor) in cabecalhos {
        let lower = nome.trim().to_ascii_lowercase();
        if lower.starts_with("x-nucleo-") || lower == "dpop" {
            continue;
        }
        if lower == "authorization" {
            match modo {
                ModoEntradaProxyApp::Autenticada | ModoEntradaProxyApp::LeituraPublica => continue,
                ModoEntradaProxyApp::Webhook if eh_authorization_bearer(valor) => continue,
                ModoEntradaProxyApp::Webhook => {}
            }
        }
        if lower == "cookie" {
            cookies_brutos.push(valor.as_str());
            continue;
        }
        filtrados.push((nome.clone(), valor.clone()));
    }

    if modo == ModoEntradaProxyApp::Autenticada && !cookies_brutos.is_empty() {
        let combinado = cookies_brutos.join("; ");
        if let Some(limpo) = filtrar_cookies_entrada(Some(&combinado), cookies_proprios, false) {
            filtrados.push(("cookie".to_owned(), limpo));
        }
    }

    filtrados
}

#[cfg(test)]
mod testes_roteador_app {
    use super::*;
    use crate::c4::ciclo_vida_e_ponte::{
        RequisicaoPonteNucleo, RotaPonteValidada, validar_requisicao_ponte,
    };
    use crate::c4::dominios_e_proxy::TipoHostIsolado;

    #[test]
    fn manifesto_aceita_roteador_e_alias_conversas_e_valida_limites() {
        let base = |bloco: &str| {
            format!(
                r#"{{
                    "versao_manifesto": 1,
                    "nome": "crm",
                    "titulo": "CRM",
                    "visibilidade_areas": "area_origem",
                    "acesso_padrao": "area",
                    "papeis": ["operador"],
                    "transporte": {{ "tipo": "tcp_loopback", "porta": 18400 }},
                    "comandos": {{ "iniciar": ["./srv"] }},
                    "saude": {{ "caminho": "/saude" }},
                    {bloco}
                }}"#
            )
        };

        let m1 = parsear_e_validar_manifesto_app(
            base(r#""roteador": { "motivo": "Triagem automática", "modo": "automatico", "visibilidade": "escolha", "rodando": 4 }"#)
                .as_bytes(),
        );
        assert!(m1.is_ok(), "{m1:?}");
        let r1 = m1.ok().and_then(|m| m.roteador);
        assert_eq!(r1.as_ref().map(|r| r.modo), Some(ModoRoteadorApp::Automatico));
        assert_eq!(r1.as_ref().map(|r| r.visibilidade), Some(VisibilidadeChatApp::Escolha));
        assert_eq!(r1.as_ref().map(|r| r.rodando), Some(4));

        // Alias legado `conversas`
        let m2 = parsear_e_validar_manifesto_app(
            base(r#""conversas": { "motivo": "Compatibilidade Ratoeira", "modo": "aceita_edicoes", "visibilidade": "oculto", "rodando": 2 }"#)
                .as_bytes(),
        );
        assert!(m2.is_ok(), "{m2:?}");
        let r2 = m2.ok().and_then(|m| m.roteador);
        assert_eq!(r2.as_ref().map(|r| r.visibilidade), Some(VisibilidadeChatApp::Oculto));

        // Motivo vazio ou rodando fora do teto são recusados
        assert!(
            parsear_e_validar_manifesto_app(
                base(r#""roteador": { "motivo": "   ", "rodando": 2 }"#).as_bytes()
            )
            .is_err()
        );
        assert!(
            parsear_e_validar_manifesto_app(
                base(r#""roteador": { "motivo": "ok", "rodando": 99 }"#).as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn ponte_valida_rotas_rotear_status_e_conversas() {
        let req = |metodo: &str, caminho: &str| RequisicaoPonteNucleo {
            tipo_host: TipoHostIsolado::App,
            metodo: metodo.to_owned(),
            caminho: caminho.to_owned(),
            origem_propria_host: "https://crm.apps.exemplo.invalid".to_owned(),
            origin: Some("https://crm.apps.exemplo.invalid".to_owned()),
            sec_fetch_site: Some("same-origin".to_owned()),
            sessao_app_valida: true,
        };
        assert_eq!(
            validar_requisicao_ponte(&req("POST", "/_nucleo/ponte/rotear")).ok(),
            Some(RotaPonteValidada::PonteRotear)
        );
        assert_eq!(
            validar_requisicao_ponte(&req("GET", "/_nucleo/ponte/rotear/42")).ok(),
            Some(RotaPonteValidada::PonteRotearStatus { item_id: 42 })
        );
        assert_eq!(
            validar_requisicao_ponte(&req("POST", "/_nucleo/ponte/conversas")).ok(),
            Some(RotaPonteValidada::PonteConversas)
        );
        // GET em /rotear ou caminho com subsegmento inválido falha
        assert!(validar_requisicao_ponte(&req("GET", "/_nucleo/ponte/rotear")).is_err());
        assert!(validar_requisicao_ponte(&req("GET", "/_nucleo/ponte/rotear/42/extra")).is_err());
    }
}
