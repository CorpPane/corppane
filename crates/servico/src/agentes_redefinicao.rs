#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]
//! Redefinição gratuita de limite (*banked limit reset* / "Reset for free") para contas de
//! agentes (Claude, Codex, Antigravity e provedores futuros).
//!
//! Política configurável por pessoa em `agentes_fila_config`:
//! - `desligado`: nunca alerta nem aciona automaticamente (ações manuais na tela continuam livres);
//! - `alerta` (padrão seguro): avisa no sino e na tela quando uma conta bate no limite sem outra
//!   conta livre do provedor, com atalho 1-clique para conferir/aplicar ou abrir a página oficial;
//! - `chrome_automatico`: quando não há outra conta livre do provedor na fila, verifica o Chrome
//!   conectado do titular, valida ausência de login/CAPTCHA e correspondência da conta (e-mail),
//!   aplica a redefinição gratuita na página oficial e libera a cota para continuar o trabalho;
//!   em qualquer impedimento, cai em alerta deduplicado e deixa o failover seguir normalmente.
//!
//! Segurança e conformidade:
//! - Allowlist estática de URLs e hosts HTTPS oficiais por provedor (nunca aceita URL do usuário);
//! - Jamais tenta resolver ou burlar CAPTCHA/Cloudflare/login: para imediatamente (`bloqueio_antirobo`
//!   ou `precisa_login`), fecha a aba em 2º plano e alerta a pessoa;
//! - Guarda anti-conta-errada: em titular com mais de uma conta ativa do mesmo provedor, exige
//!   confirmação do e-mail esperado antes de clicar automaticamente (`conta_divergente` aborta);
//! - Serialização por conta + cooldowns estritos contra loops e abas órfãs.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_navegadores::chrome::ServicoChrome;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::agentes_contas::{
    auditar_agentes, destinatarios_conta_pub, emitir_aviso_dedup, erro_campo_invalido,
    exigir_pessoa_completa, validar_campos_permitidos,
};
use crate::agentes_limites::{
    MAX_TIMESTAMP_UNIX_S, antecipar_esperas_do_grupo, verificar_e_avisar_sem_cota_total,
};
use crate::agentes_rotas::{
    checar_idempotencia, erro_429_retry, json_resp, ler_corpo_json, salvar_idempotencia,
};
use crate::api::ErroApi;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Modo padrão de redefinição de limite por pessoa: apenas alerta (nunca consome sem consentimento).
pub const REDEFINICAO_MODO_PADRAO: &str = "alerta";

/// Cooldown mínimo entre tentativas automáticas após aplicação bem-sucedida (`30 min`).
pub const COOLDOWN_AUTO_APLICADA_S: i64 = 1_800;
/// Cooldown mínimo entre tentativas automáticas quando o provedor não tinha reset disponível (`6 h`).
pub const COOLDOWN_AUTO_INDISPONIVEL_S: i64 = 21_600;
/// Cooldown mínimo entre tentativas automáticas após falha transitória, Chrome offline ou bloqueio (`30 min`).
pub const COOLDOWN_AUTO_FALHA_S: i64 = 1_800;
/// Janela de aviso de redefinição prestes a expirar (`24 h`).
pub const JANELA_AVISO_EXPIRACAO_S: i64 = 86_400;
/// Teto manual de ações de redefinição por conta (`6` em `10 min`).
const TAXA_MANUAL_MAX: usize = 6;
const TAXA_MANUAL_JANELA_S: u64 = 600;

/// Política escolhida pela pessoa em `/config/agentes` (salva em `agentes_fila_config.redefinicao_modo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModoRedefinicao {
    Desligado,
    Alerta,
    ChromeAutomatico,
}

impl ModoRedefinicao {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "desligado" => Some(Self::Desligado),
            "alerta" => Some(Self::Alerta),
            "chrome_automatico" => Some(Self::ChromeAutomatico),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desligado => "desligado",
            Self::Alerta => "alerta",
            Self::ChromeAutomatico => "chrome_automatico",
        }
    }

    pub fn padrao() -> Self {
        Self::Alerta
    }
}

/// Especificação estática e fechada de suporte a redefinição gratuita de limite por provedor.
#[derive(Debug, Clone, Copy)]
pub struct SpecRedefinicaoProvedor {
    pub provedor: &'static str,
    pub suportada: bool,
    pub suporta_chrome: bool,
    pub url_uso: &'static str,
    pub url_conta: Option<&'static str>,
    pub hosts_permitidos: &'static [&'static str],
    pub botoes_primarios: &'static [&'static str],
    pub botoes_confirmacao: &'static [&'static str],
    pub frases_disponivel: &'static [&'static str],
    pub frases_indisponivel: &'static [&'static str],
    pub frases_aplicada: &'static [&'static str],
    pub nota: &'static str,
}

const SPEC_CLAUDE: SpecRedefinicaoProvedor = SpecRedefinicaoProvedor {
    provedor: "claude",
    suportada: true,
    suporta_chrome: true,
    url_uso: "https://claude.ai/settings/usage",
    url_conta: Some("https://claude.ai/settings/account"),
    hosts_permitidos: &["claude.ai", "claude.com"],
    botoes_primarios: &[
        "Reset for free",
        "Redefinir gratuitamente",
        "Redefinir de graça",
        "Redefinir limite gratuitamente",
        "Use limit reset",
        "Usar redefinição",
        "Reset usage limit",
        "Reset limits",
    ],
    botoes_confirmacao: &[
        "Confirm reset",
        "Confirmar redefinição",
        "Reset for free",
        "Redefinir gratuitamente",
        "Confirm",
        "Confirmar",
    ],
    frases_disponivel: &[
        "reset for free",
        "redefinir gratuitamente",
        "redefinir de graça",
        "limit reset available",
        "banked reset",
        "reset available",
        "resets available",
        "redefinição disponível",
        "redefinição gratuita",
        "redefinições disponíveis",
        "usar redefinição",
        "use limit reset",
    ],
    frases_indisponivel: &[
        "no resets available",
        "0 resets available",
        "no limit resets available",
        "nenhuma redefinição disponível",
        "sem redefinições disponíveis",
        "already used your reset",
        "redefinição já utilizada",
    ],
    frases_aplicada: &[
        "limits have been reset",
        "usage has been reset",
        "limit reset applied",
        "reset complete",
        "successfully reset",
        "limites redefinidos",
        "uso redefinido",
        "redefinição aplicada",
        "0% used",
        "0% usado",
    ],
    nota: "Redefinição gratuita (Reset for free) em claude.ai/settings/usage; a CLI não expõe comando para acioná-la.",
};

const SPEC_CODEX: SpecRedefinicaoProvedor = SpecRedefinicaoProvedor {
    provedor: "codex",
    suportada: true,
    suporta_chrome: true,
    url_uso: "https://chatgpt.com/codex/settings/usage",
    url_conta: Some("https://chatgpt.com/#settings/Account"),
    hosts_permitidos: &["chatgpt.com", "openai.com"],
    botoes_primarios: &[
        "Use reset",
        "Redeem reset",
        "Reset for free",
        "Usar redefinição",
        "Resgatar redefinição",
        "Redefinir gratuitamente",
    ],
    botoes_confirmacao: &[
        "Confirm reset",
        "Confirmar redefinição",
        "Use reset",
        "Redeem reset",
        "Confirm",
        "Confirmar",
    ],
    frases_disponivel: &[
        "use reset",
        "redeem reset",
        "reset available",
        "resets available",
        "banked reset",
        "full reset",
        "redefinição disponível",
        "usar redefinição",
        "resgatar redefinição",
    ],
    frases_indisponivel: &[
        "no resets available",
        "0 resets available",
        "nenhuma redefinição disponível",
        "sem redefinições disponíveis",
    ],
    frases_aplicada: &[
        "reset applied",
        "limits reset",
        "usage reset",
        "successfully reset",
        "redefinição aplicada",
        "limites redefinidos",
    ],
    nota: "Redefinição de limite (banked reset) em chatgpt.com/codex/settings/usage ou /usage na CLI do Codex.",
};

const SPEC_ANTIGRAVITY: SpecRedefinicaoProvedor = SpecRedefinicaoProvedor {
    provedor: "antigravity",
    suportada: true,
    suporta_chrome: false,
    url_uso: "https://antigravity.google",
    url_conta: None,
    hosts_permitidos: &["antigravity.google", "one.google.com"],
    botoes_primarios: &[],
    botoes_confirmacao: &[],
    frases_disponivel: &[],
    frases_indisponivel: &[],
    frases_aplicada: &[],
    nota: "O Antigravity ainda não oferece botão manual de redefinição gratuita de limite; use 'Já redefini' após resets globais do provedor.",
};

const SPEC_NAO_SUPORTADO: SpecRedefinicaoProvedor = SpecRedefinicaoProvedor {
    provedor: "",
    suportada: false,
    suporta_chrome: false,
    url_uso: "",
    url_conta: None,
    hosts_permitidos: &[],
    botoes_primarios: &[],
    botoes_confirmacao: &[],
    frases_disponivel: &[],
    frases_indisponivel: &[],
    frases_aplicada: &[],
    nota: "Este provedor não possui fluxo de redefinição gratuita de limite cadastrado.",
};

/// Devolve a especificação fechada de redefinição de limite para `provedor`.
pub fn spec_redefinicao(provedor: &str) -> SpecRedefinicaoProvedor {
    match provedor.trim().to_ascii_lowercase().as_str() {
        "claude" => SPEC_CLAUDE,
        "codex" => SPEC_CODEX,
        "antigravity" => SPEC_ANTIGRAVITY,
        _ => SPEC_NAO_SUPORTADO,
    }
}

/// Estado persistido em `agentes_redefinicoes_limite` para uma conta.
#[derive(Debug, Clone, Default)]
pub struct EstadoRedefinicaoConta {
    pub disponivel: bool,
    pub quantidade: i64,
    pub expira_em: Option<i64>,
    pub origem: String,
    pub ultimo_estado: String,
    pub ultimo_detalhe: String,
    pub ultima_verificacao_em: Option<i64>,
    pub ultima_tentativa_em: Option<i64>,
    pub ultima_aplicacao_em: Option<i64>,
}

/// Serializa o objeto `redefinicao` exposto por conta em `GET /api/v1/agentes/limites`.
pub fn json_redefinicao_conta(
    provedor: &str,
    tipo_conta: &str,
    estado: Option<&EstadoRedefinicaoConta>,
    agora: i64,
) -> Value {
    let spec = spec_redefinicao(provedor);
    let elegivel_tipo = tipo_conta == "login_assinatura";
    let suportada = spec.suportada && elegivel_tipo;
    let suporta_chrome = spec.suporta_chrome && elegivel_tipo;
    let est = estado.cloned().unwrap_or_default();
    let expirada = est.expira_em.is_some_and(|e| e <= agora);
    let disponivel = suportada && est.disponivel && !expirada;
    let quantidade = if disponivel { est.quantidade.max(1) } else { 0 };
    let ultimo_estado = if est.ultimo_estado.is_empty() {
        "desconhecido".to_owned()
    } else if expirada && est.ultimo_estado == "disponivel" {
        "indisponivel".to_owned()
    } else {
        est.ultimo_estado
    };

    json!({
        "suportada": suportada,
        "suporta_chrome": suporta_chrome,
        "url_uso": if suportada { spec.url_uso } else { "" },
        "nota": if suportada { spec.nota } else { "" },
        "disponivel": disponivel,
        "quantidade": quantidade,
        "expira_em": est.expira_em,
        "origem": if est.origem.is_empty() { "desconhecido" } else { est.origem.as_str() },
        "ultimo_estado": ultimo_estado,
        "ultimo_detalhe": est.ultimo_detalhe,
        "ultima_verificacao_em": est.ultima_verificacao_em,
        "ultima_tentativa_em": est.ultima_tentativa_em,
        "ultima_aplicacao_em": est.ultima_aplicacao_em,
    })
}

/// Carrega o estado de redefinição de todas as contas de um conjunto ou de toda a tabela.
pub async fn carregar_mapa_redefinicoes(
    pool: &SqlitePool,
) -> HashMap<String, EstadoRedefinicaoConta> {
    let rows = sqlx::query(
        "SELECT conta_id, disponivel, quantidade, expira_em, origem, ultimo_estado, \
                ultimo_detalhe, ultima_verificacao_em, ultima_tentativa_em, ultima_aplicacao_em \
           FROM agentes_redefinicoes_limite",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut mapa = HashMap::with_capacity(rows.len());
    for r in rows {
        let Ok(cid) = r.try_get::<String, _>("conta_id") else {
            continue;
        };
        let disp: i64 = r.try_get("disponivel").unwrap_or(0);
        let qtd: i64 = r.try_get("quantidade").unwrap_or(0);
        mapa.insert(
            cid,
            EstadoRedefinicaoConta {
                disponivel: disp == 1,
                quantidade: qtd.max(0),
                expira_em: r.try_get("expira_em").ok().flatten(),
                origem: r.try_get("origem").unwrap_or_default(),
                ultimo_estado: r.try_get("ultimo_estado").unwrap_or_default(),
                ultimo_detalhe: r.try_get("ultimo_detalhe").unwrap_or_default(),
                ultima_verificacao_em: r.try_get("ultima_verificacao_em").ok().flatten(),
                ultima_tentativa_em: r.try_get("ultima_tentativa_em").ok().flatten(),
                ultima_aplicacao_em: r.try_get("ultima_aplicacao_em").ok().flatten(),
            },
        );
    }
    mapa
}

// =========================================================================
// Análise pura de páginas oficiais de uso / redefinição
// =========================================================================

/// Confere que `url_str` é HTTPS e pertence estritamente à allowlist de hosts do provedor.
pub fn host_permitido_para_spec(url_str: &str, spec: &SpecRedefinicaoProvedor) -> bool {
    let s = url_str.trim();
    if s.len() <= 8 || s.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return false;
    }
    let Some((esq, resto)) = s.split_at_checked(8) else {
        return false;
    };
    if !esq.eq_ignore_ascii_case("https://") {
        return false;
    }
    let autoridade = resto.split(['/', '?', '#']).next().unwrap_or("");
    if autoridade.is_empty() || autoridade.contains('@') || autoridade.contains('\\') {
        return false;
    }
    let host_cru = match autoridade.split_once(':') {
        Some((h, porta)) => {
            if porta.is_empty() || !porta.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => autoridade,
    };
    let host = host_cru.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return false;
    }
    spec.hosts_permitidos.iter().any(|h| {
        let hl = h.to_ascii_lowercase();
        host == hl || host.ends_with(&format!(".{hl}"))
    })
}

/// Extrai endereços de e-mail em minúsculas presentes no texto visível da página (teto 16).
pub fn extrair_emails_texto(texto: &str) -> Vec<String> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for tok in texto.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '<' | '>' | '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';'
            )
    }) {
        let limpo = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if limpo.len() < 5 || limpo.len() > 254 {
            continue;
        }
        let Some((local, dom)) = limpo.split_once('@') else {
            continue;
        };
        if local.is_empty()
            || dom.len() < 3
            || dom.contains('@')
            || !dom.contains('.')
            || dom.starts_with('.')
            || dom.ends_with('.')
        {
            continue;
        }
        let ok_local = local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'));
        let ok_dom = dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        if !ok_local || !ok_dom {
            continue;
        }
        let low = limpo.to_ascii_lowercase();
        if vistos.insert(low.clone()) {
            out.push(low);
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

/// Detecta desafios anti-robô / CAPTCHA / Cloudflare Turnstile — nunca tentar contornar.
pub fn detectar_bloqueio_antirobo(url: &str, titulo: &str, texto: &str) -> bool {
    let low_u = url.to_ascii_lowercase();
    let low_t = titulo.to_ascii_lowercase();
    let low_x = texto.to_ascii_lowercase();
    let marcadores = [
        "verify you are human",
        "verifique que você é humano",
        "checking your browser",
        "just a moment...",
        "um momento...",
        "attention required!",
        "cloudflare turnstile",
        "cf-chl-",
        "hcaptcha",
        "recaptcha",
        "security check",
        "verificação de segurança",
    ];
    if low_u.contains("/cdn-cgi/challenge") || low_u.contains("challenges.cloudflare.com") {
        return true;
    }
    marcadores
        .iter()
        .any(|m| low_t.contains(m) || low_x.contains(m))
}

/// Detecta redirecionamento para tela de login / autenticação sem sessão ativa.
pub fn detectar_precisa_login(
    url: &str,
    titulo: &str,
    texto: &str,
    spec: &SpecRedefinicaoProvedor,
) -> bool {
    let low_u = url.to_ascii_lowercase();
    if low_u.contains("/login")
        || low_u.contains("/signin")
        || low_u.contains("/sign-in")
        || low_u.contains("/auth/")
        || low_u.contains("auth.openai.com")
        || low_u.contains("accounts.google.com")
    {
        return true;
    }
    if !url.trim().is_empty() && !host_permitido_para_spec(url, spec) {
        return true;
    }
    let low_t = titulo.to_ascii_lowercase();
    let low_x = texto.to_ascii_lowercase();
    let parece_uso = [
        "usage",
        "uso",
        "plan usage",
        "current session",
        "weekly",
        "semanal",
        "limit reset",
        "redefinição",
        "5-hour",
        "5 horas",
    ]
    .iter()
    .any(|k| low_x.contains(k));
    if parece_uso {
        return false;
    }
    [
        "log in",
        "sign in",
        "continue with google",
        "continue with email",
        "entrar com",
        "faça login",
        "create an account",
    ]
    .iter()
    .any(|k| low_t.contains(k) || low_x.contains(k))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificacaoContaPagina {
    Confirmada,
    SemEmailVisivel,
    Divergente { encontrados: Vec<String> },
}

/// Compara os e-mails visíveis na página com o e-mail esperado da conta (anti-conta-errada).
pub fn verificar_conta_na_pagina(
    texto: &str,
    email_esperado: Option<&str>,
) -> VerificacaoContaPagina {
    let Some(esperado) = email_esperado
        .map(str::trim)
        .filter(|s| s.contains('@') && !s.contains('•'))
        .map(str::to_ascii_lowercase)
    else {
        return VerificacaoContaPagina::SemEmailVisivel;
    };
    let encontrados = extrair_emails_texto(texto);
    if encontrados.is_empty() {
        return VerificacaoContaPagina::SemEmailVisivel;
    }
    if encontrados.iter().any(|e| e == &esperado) {
        return VerificacaoContaPagina::Confirmada;
    }
    VerificacaoContaPagina::Divergente { encontrados }
}

/// Extrai quantidade inteira antes de `"reset available"` / `"resets available"` / `"redefinição disponível"`.
fn extrair_quantidade_disponivel(low: &str) -> i64 {
    for marcador in [
        " resets available",
        " reset available",
        " redefinições disponíveis",
        " redefinição disponível",
    ] {
        if let Some(pos) = low.find(marcador) {
            let antes = low[..pos].trim_end();
            if let Some(tok) = antes.split_whitespace().last()
                && let Ok(n) = tok.parse::<i64>()
                && (0..=20).contains(&n)
            {
                return n;
            }
        }
    }
    1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalisePaginaRedefinicao {
    BloqueioAntirobo,
    PrecisaLogin,
    Disponivel { botao: String, quantidade: i64 },
    Indisponivel,
    Aplicada,
    Inconclusivo,
}

/// Analisa o conteúdo lido da página oficial de uso para classificar disponibilidade/desfecho.
pub fn analisar_pagina_redefinicao(
    url: &str,
    titulo: &str,
    texto: &str,
    spec: &SpecRedefinicaoProvedor,
) -> AnalisePaginaRedefinicao {
    if detectar_bloqueio_antirobo(url, titulo, texto) {
        return AnalisePaginaRedefinicao::BloqueioAntirobo;
    }
    if detectar_precisa_login(url, titulo, texto, spec) {
        return AnalisePaginaRedefinicao::PrecisaLogin;
    }
    let low = texto.to_ascii_lowercase();

    // Primeiro verifica textos explícitos de indisponibilidade (evita falso positivo com "0 resets available").
    if spec.frases_indisponivel.iter().any(|f| low.contains(f)) {
        return AnalisePaginaRedefinicao::Indisponivel;
    }

    // Procura um botão primário clicável exato (case-insensitive) presente no texto da página.
    for &bt in spec.botoes_primarios {
        if low.contains(&bt.to_ascii_lowercase()) {
            let qtd = extrair_quantidade_disponivel(&low).max(1);
            return AnalisePaginaRedefinicao::Disponivel {
                botao: bt.to_owned(),
                quantidade: qtd,
            };
        }
    }

    if spec.frases_disponivel.iter().any(|f| low.contains(f)) {
        let qtd = extrair_quantidade_disponivel(&low);
        if qtd > 0 {
            let fallback_bt = spec
                .botoes_primarios
                .first()
                .copied()
                .unwrap_or("Reset for free");
            return AnalisePaginaRedefinicao::Disponivel {
                botao: fallback_bt.to_owned(),
                quantidade: qtd,
            };
        }
        return AnalisePaginaRedefinicao::Indisponivel;
    }

    if spec.frases_aplicada.iter().any(|f| low.contains(f)) {
        return AnalisePaginaRedefinicao::Aplicada;
    }

    // Se a página oficial de uso abriu normalmente sem nenhum botão de redefinição, considera indisponível.
    let pagina_uso_carregada = [
        "usage",
        "uso",
        "current session",
        "weekly",
        "semanal",
        "plan",
        "plano",
    ]
    .iter()
    .any(|k| low.contains(k));
    if pagina_uso_carregada {
        return AnalisePaginaRedefinicao::Indisponivel;
    }

    AnalisePaginaRedefinicao::Inconclusivo
}

/// Escolhe o texto do botão de confirmação caso um modal apareça após o primeiro clique.
pub fn escolher_botao_confirmacao(
    texto: &str,
    spec: &SpecRedefinicaoProvedor,
    botao_primario: &str,
) -> Option<String> {
    let low = texto.to_ascii_lowercase();
    let parece_modal = [
        "are you sure",
        "tem certeza",
        "confirm",
        "confirmar",
        "cannot be undone",
        "não pode ser desfeita",
        "use your free reset",
        "usar sua redefinição",
        "cancel",
        "cancelar",
    ]
    .iter()
    .any(|k| low.contains(k));
    if !parece_modal {
        return None;
    }
    for &bt in spec.botoes_confirmacao {
        if low.contains(&bt.to_ascii_lowercase()) {
            return Some(bt.to_owned());
        }
    }
    if low.contains(&botao_primario.to_ascii_lowercase()) {
        return Some(botao_primario.to_owned());
    }
    None
}

// =========================================================================
// Serialização por conta, taxa manual e cooldown automático
// =========================================================================

type MapaTravas = Mutex<HashMap<(PathBuf, String), Arc<tokio::sync::Mutex<()>>>>;
type MapaTaxas = Mutex<HashMap<(PathBuf, String), Vec<Instant>>>;

fn travas_redefinicao() -> &'static MapaTravas {
    static TRAVAS: OnceLock<MapaTravas> = OnceLock::new();
    TRAVAS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn taxas_manuais() -> &'static MapaTaxas {
    static TAXAS: OnceLock<MapaTaxas> = OnceLock::new();
    TAXAS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn trava_conta(srv: &Srv, conta_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let chave = (srv.cfg.pasta_dados.clone(), conta_id.to_owned());
    let mut g = crate::travar(travas_redefinicao());
    if g.len() > 2048 {
        g.retain(|_, v| Arc::strong_count(v) > 1);
    }
    g.entry(chave)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn contar_taxa_manual(srv: &Srv, conta_id: &str) -> Result<(), u64> {
    let chave = (srv.cfg.pasta_dados.clone(), conta_id.to_owned());
    let agora = Instant::now();
    let janela = Duration::from_secs(TAXA_MANUAL_JANELA_S);
    let mut g = crate::travar(taxas_manuais());
    let v = g.entry(chave).or_default();
    v.retain(|t| agora.saturating_duration_since(*t) < janela);
    if v.len() >= TAXA_MANUAL_MAX {
        let mais_antigo = v.first().copied().unwrap_or(agora);
        let falta = janela
            .saturating_sub(agora.saturating_duration_since(mais_antigo))
            .as_secs()
            .max(1);
        return Err(falta);
    }
    v.push(agora);
    Ok(())
}

/// Avalia se o cooldown impede uma nova tentativa automática para esta conta agora.
pub fn em_cooldown_automatico(est: &EstadoRedefinicaoConta, agora: i64) -> bool {
    let Some(ult) = est.ultima_tentativa_em else {
        return false;
    };
    let dur = match est.ultimo_estado.as_str() {
        "aplicada" => COOLDOWN_AUTO_APLICADA_S,
        "indisponivel" | "sem_automacao" => COOLDOWN_AUTO_INDISPONIVEL_S,
        _ => COOLDOWN_AUTO_FALHA_S,
    };
    agora.saturating_sub(ult) < dur
}

// =========================================================================
// Transporte Chrome abstraído (produção via `ServicoChrome`, testes via mock)
// =========================================================================

pub type FutChrome<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

pub trait ExecutorChromeRedefinicao: Send + Sync {
    fn online<'a>(&'a self, email: &'a str, sessao: Option<&'a str>) -> FutChrome<'a, bool>;
    fn chamar<'a>(
        &'a self,
        pessoa: &'a PessoaAgenda,
        acao: &'a str,
        params: Value,
        sessao: Option<&'a str>,
        contexto: &'a str,
    ) -> FutChrome<'a, Value>;
}

pub struct ChromeRealRedefinicao<'a> {
    chrome: &'a ServicoChrome,
}

impl<'a> ChromeRealRedefinicao<'a> {
    pub fn novo(chrome: &'a ServicoChrome) -> Self {
        Self { chrome }
    }
}

impl ExecutorChromeRedefinicao for ChromeRealRedefinicao<'_> {
    fn online<'a>(&'a self, email: &'a str, sessao: Option<&'a str>) -> FutChrome<'a, bool> {
        Box::pin(async move {
            self.chrome
                .disponibilidade(email, sessao, None, None)
                .await
                .map(|r| r.disponivel)
                .map_err(|e| e.mensagem)
        })
    }

    fn chamar<'a>(
        &'a self,
        pessoa: &'a PessoaAgenda,
        acao: &'a str,
        params: Value,
        sessao: Option<&'a str>,
        contexto: &'a str,
    ) -> FutChrome<'a, Value> {
        Box::pin(async move {
            let resp = self
                .chrome
                .chamar_acao(pessoa, acao, params, sessao, None, Some(contexto))
                .await
                .map_err(|e| e.mensagem)?;
            if !resp.ok {
                return Err(resp
                    .erro
                    .unwrap_or_else(|| format!("Ação Chrome '{acao}' falhou.")));
            }
            Ok(resp.dados)
        })
    }
}

/// Gancho injetável exclusivo de testes de integração para simular Chrome no failover automático.
type FabricaExecTeste = Arc<dyn Fn() -> Arc<dyn ExecutorChromeRedefinicao> + Send + Sync>;

fn gancho_teste_chrome() -> &'static Mutex<HashMap<PathBuf, FabricaExecTeste>> {
    static GANCHO: OnceLock<Mutex<HashMap<PathBuf, FabricaExecTeste>>> = OnceLock::new();
    GANCHO.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Registra executor Chrome falso escopado à `pasta_dados` do servidor de teste.
pub fn definir_executor_teste_chrome(
    pasta_dados: &std::path::Path,
    fabrica: Option<FabricaExecTeste>,
) {
    let mut g = crate::travar(gancho_teste_chrome());
    match fabrica {
        Some(f) => {
            g.insert(pasta_dados.to_path_buf(), f);
        }
        None => {
            g.remove(pasta_dados);
        }
    }
}

fn obter_executor_teste(srv: &Srv) -> Option<Arc<dyn ExecutorChromeRedefinicao>> {
    crate::travar(gancho_teste_chrome())
        .get(&srv.cfg.pasta_dados)
        .map(|f| f())
}

// =========================================================================
// Persistência de estado e limpeza de cota após redefinição
// =========================================================================

#[derive(Debug, Clone)]
pub struct ContaRedefinicaoMeta {
    pub conta_id: String,
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub tipo: String,
    pub apelido: String,
    pub estado_conta: String,
    pub identificacao: Option<String>,
}

async fn ler_meta_conta(pool: &SqlitePool, conta_id: &str) -> Option<ContaRedefinicaoMeta> {
    let r = sqlx::query(
        "SELECT conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, \
                estado_conta, identificacao \
           FROM agentes_contas \
          WHERE conta_id = ?1 AND ciclo = 'vigente'",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    Some(ContaRedefinicaoMeta {
        conta_id: r.try_get("conta_id").ok()?,
        escopo_conta: r.try_get("escopo_conta").ok()?,
        dono_pessoa: r.try_get("dono_pessoa").ok().flatten(),
        provedor: r.try_get("provedor").ok()?,
        tipo: r.try_get("tipo").ok()?,
        apelido: r.try_get("apelido").ok()?,
        estado_conta: r.try_get("estado_conta").ok()?,
        identificacao: r.try_get("identificacao").ok().flatten(),
    })
}

async fn contar_contas_ativas_mesmo_provedor(
    pool: &SqlitePool,
    pessoa: &str,
    provedor: &str,
) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) \
           FROM agentes_contas c \
          WHERE c.provedor = ?1 \
            AND c.ciclo = 'vigente' \
            AND c.estado_conta = 'ativa' \
            AND c.tipo = 'login_assinatura' \
            AND ( \
                (c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?2) \
             OR (c.escopo_conta = 'time' AND EXISTS ( \
                    SELECT 1 FROM agentes_contas_alcance v \
                     WHERE v.pessoa = ?2 AND v.conta_id = c.conta_id \
                )) \
            )",
    )
    .bind(provedor)
    .bind(pessoa)
    .fetch_one(pool)
    .await
    .unwrap_or(1)
}

async fn ler_estado_redefinicao_conta(
    pool: &SqlitePool,
    conta_id: &str,
) -> Option<EstadoRedefinicaoConta> {
    let r = sqlx::query(
        "SELECT disponivel, quantidade, expira_em, origem, ultimo_estado, ultimo_detalhe, \
                ultima_verificacao_em, ultima_tentativa_em, ultima_aplicacao_em \
           FROM agentes_redefinicoes_limite WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    Some(EstadoRedefinicaoConta {
        disponivel: r.try_get::<i64, _>("disponivel").unwrap_or(0) == 1,
        quantidade: r.try_get::<i64, _>("quantidade").unwrap_or(0).max(0),
        expira_em: r.try_get("expira_em").ok().flatten(),
        origem: r.try_get("origem").unwrap_or_default(),
        ultimo_estado: r.try_get("ultimo_estado").unwrap_or_default(),
        ultimo_detalhe: r.try_get("ultimo_detalhe").unwrap_or_default(),
        ultima_verificacao_em: r.try_get("ultima_verificacao_em").ok().flatten(),
        ultima_tentativa_em: r.try_get("ultima_tentativa_em").ok().flatten(),
        ultima_aplicacao_em: r.try_get("ultima_aplicacao_em").ok().flatten(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn gravar_estado_redefinicao(
    pool: &SqlitePool,
    conta_id: &str,
    provedor: &str,
    disponivel: bool,
    quantidade: i64,
    expira_em: Option<i64>,
    origem: &str,
    ultimo_estado: &str,
    ultimo_detalhe: &str,
    marcar_verificacao: bool,
    marcar_tentativa: bool,
    marcar_aplicacao: bool,
    agora: i64,
) {
    let detalhe_limpo: String = ultimo_detalhe.chars().take(480).collect();
    let qtd = if disponivel { quantidade.max(1) } else { 0 };
    let v_em = marcar_verificacao.then_some(agora);
    let t_em = marcar_tentativa.then_some(agora);
    let a_em = marcar_aplicacao.then_some(agora);
    let _ = sqlx::query(
        "INSERT INTO agentes_redefinicoes_limite \
            (conta_id, provedor, disponivel, quantidade, expira_em, origem, \
             ultimo_estado, ultimo_detalhe, ultima_verificacao_em, ultima_tentativa_em, \
             ultima_aplicacao_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
         ON CONFLICT(conta_id) DO UPDATE SET \
            provedor = excluded.provedor, \
            disponivel = excluded.disponivel, \
            quantidade = excluded.quantidade, \
            expira_em = CASE \
                WHEN excluded.disponivel = 0 THEN NULL \
                ELSE COALESCE(excluded.expira_em, agentes_redefinicoes_limite.expira_em) \
            END, \
            origem = excluded.origem, \
            ultimo_estado = excluded.ultimo_estado, \
            ultimo_detalhe = excluded.ultimo_detalhe, \
            ultima_verificacao_em = COALESCE(excluded.ultima_verificacao_em, agentes_redefinicoes_limite.ultima_verificacao_em), \
            ultima_tentativa_em = COALESCE(excluded.ultima_tentativa_em, agentes_redefinicoes_limite.ultima_tentativa_em), \
            ultima_aplicacao_em = COALESCE(excluded.ultima_aplicacao_em, agentes_redefinicoes_limite.ultima_aplicacao_em), \
            atualizado_em = excluded.atualizado_em",
    )
    .bind(conta_id)
    .bind(provedor)
    .bind(i64::from(disponivel))
    .bind(qtd)
    .bind(expira_em)
    .bind(origem)
    .bind(ultimo_estado)
    .bind(&detalhe_limpo)
    .bind(v_em)
    .bind(t_em)
    .bind(a_em)
    .bind(agora)
    .execute(pool)
    .await;
}

/// Limpa os bloqueios de cota (`limitado_5h`, `limitado_semanal`, `limitado_modelo`) da conta
/// após confirmação de redefinição gratuita, antecipa esperas e dispara leitura real `/usage`.
pub async fn limpar_cota_apos_redefinicao(
    srv: &Arc<Srv>,
    conta: &ContaRedefinicaoMeta,
    origem: &str,
    agora: i64,
) -> usize {
    let pool = srv.banco.pool_nucleo();
    let grupos_afetados: Vec<String> = sqlx::query_scalar(
        "SELECT grupo_cota FROM agentes_cotas_estado \
          WHERE provedor = ?1 AND conta_id = ?2 AND estado_grupo != 'credito_aparte'",
    )
    .bind(&conta.provedor)
    .bind(&conta.conta_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if let Ok(mut tx) = pool.begin_with("BEGIN IMMEDIATE").await {
        let _ = sqlx::query(
            "UPDATE agentes_cotas_estado \
                SET estado_grupo = 'livre', \
                    uso_5h_pct = 0.0, \
                    volta_5h_em = NULL, \
                    uso_semanal_pct = 0.0, \
                    volta_semanal_em = CASE \
                        WHEN volta_semanal_em IS NOT NULL AND volta_semanal_em > ?1 \
                        THEN volta_semanal_em ELSE NULL END, \
                    volta_efetiva_em = NULL, \
                    ultimo_erro_codigo = '', \
                    fonte_ultima_marca = 'leitura_uso', \
                    marca_erro_em = NULL, \
                    medido_em = ?1, \
                    medido_5h_em = ?1, \
                    medido_semanal_em = ?1, \
                    atualizado_em = ?1 \
              WHERE provedor = ?2 AND conta_id = ?3 AND estado_grupo != 'credito_aparte'",
        )
        .bind(agora)
        .bind(&conta.provedor)
        .bind(&conta.conta_id)
        .execute(&mut *tx)
        .await;

        let _ = sqlx::query(
            "DELETE FROM agentes_modelos_restricoes \
              WHERE conta_id = ?1 AND motivo = 'limitado_modelo'",
        )
        .bind(&conta.conta_id)
        .execute(&mut *tx)
        .await;

        let _ = tx.commit().await;
    }

    let mut grupos_unicos: HashSet<String> = grupos_afetados.into_iter().collect();
    if grupos_unicos.is_empty() {
        grupos_unicos.insert("padrao".to_owned());
    }
    for g in &grupos_unicos {
        let _ = antecipar_esperas_do_grupo(pool, &conta.provedor, &conta.conta_id, g, agora).await;
    }

    let dests = destinatarios_conta_pub(
        pool,
        &conta.conta_id,
        &conta.escopo_conta,
        conta.dono_pessoa.as_deref(),
    )
    .await;
    for g in &grupos_unicos {
        let ev = json!({
            "provedor": conta.provedor,
            "conta_id": conta.conta_id,
            "grupo_cota": g,
            "estado_grupo": "livre",
            "volta_efetiva_em": Value::Null,
            "origem": origem,
        });
        for p in &dests {
            srv.avisar_persistido("limite.atualizado", ev.clone(), p, "");
        }
    }
    let ev_red = json!({
        "provedor": conta.provedor,
        "conta_id": conta.conta_id,
        "estado": "aplicada",
        "origem": origem,
    });
    for p in &dests {
        srv.avisar_persistido("agente_conta.redefinicao", ev_red.clone(), p, "");
        verificar_e_avisar_sem_cota_total(srv, p, agora).await;
    }

    // Dispara re-medição real `/usage` em segundo plano no nó ativo da conta, se houver.
    let alvo_opt: Option<(String, String)> = sqlx::query_as(
        "SELECT no_id, perfil_nome FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND estado_local = 'pronto' \
          ORDER BY atualizado_em DESC LIMIT 1",
    )
    .bind(&conta.conta_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if let Some((no_id, perfil)) = alvo_opt
        && srv.conectado(&no_id)
    {
        let srv_bg = srv.clone();
        let alvo = crate::agentes_cotas_ativas::AlvoMedicao {
            conta_id: conta.conta_id.clone(),
            no_id,
            perfil,
            provedor: conta.provedor.clone(),
        };
        tokio::spawn(async move {
            let _ = crate::agentes_cotas_ativas::medir_perfil(&srv_bg, &alvo, 45).await;
        });
    }

    grupos_unicos.len()
}

// =========================================================================
// Execução via Chrome (verificar e aplicar com todas as travas de segurança)
// =========================================================================

#[derive(Debug, Clone)]
pub struct ResultadoRedefinicao {
    pub ok: bool,
    pub aplicada: bool,
    pub disponivel: bool,
    pub quantidade: i64,
    pub estado: String,
    pub detalhe: String,
    pub chrome_online: bool,
    pub url_uso: String,
}

fn montar_pessoa_agenda(srv: &Srv, pessoa: &str) -> PessoaAgenda {
    let (email, usuario) = srv
        .nucleo()
        .and_then(|n| n.areas_srv.resolver_identidade_sync(pessoa).ok())
        .map(|id| (id.email, id.usuario))
        .unwrap_or_else(|| (pessoa.to_owned(), pessoa.to_owned()));
    PessoaAgenda {
        email,
        nome: pessoa.to_owned(),
        via: "sistema".to_owned(),
        usuario,
        eh_ponte: false,
    }
}

async fn fechar_aba_silenciosa(
    exec: &dyn ExecutorChromeRedefinicao,
    quem: &PessoaAgenda,
    tab_id: i64,
    sessao: Option<&str>,
) {
    let _ = exec
        .chamar(
            quem,
            "fechar_aba",
            json!({ "tabId": tab_id }),
            sessao,
            "Fechar aba temporária de redefinição de limite",
        )
        .await;
}

/// Executa `verificar` ou `aplicar` via extensão Chrome conectada do titular.
#[allow(clippy::too_many_arguments)]
pub async fn executar_chrome_redefinicao(
    srv: &Arc<Srv>,
    exec: &dyn ExecutorChromeRedefinicao,
    pessoa: &str,
    conta: &ContaRedefinicaoMeta,
    aplicar: bool,
    sessao_chrome: Option<&str>,
    forcar_sem_email: bool,
    origem_auto: bool,
) -> ResultadoRedefinicao {
    let spec = spec_redefinicao(&conta.provedor);
    let agora = util::agora_unix();
    let pool = srv.banco.pool_nucleo();

    if !spec.suportada || conta.tipo != "login_assinatura" {
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "sem_automacao".to_owned(),
            detalhe: spec.nota.to_owned(),
            chrome_online: false,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    if !spec.suporta_chrome {
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            false,
            0,
            None,
            "chrome",
            "sem_automacao",
            spec.nota,
            false,
            true,
            false,
            agora,
        )
        .await;
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "sem_automacao".to_owned(),
            detalhe: spec.nota.to_owned(),
            chrome_online: false,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    let quem = montar_pessoa_agenda(srv, pessoa);
    let sessao_limpa = sessao_chrome.map(str::trim).filter(|s| !s.is_empty());

    let online = exec
        .online(&quem.email, sessao_limpa)
        .await
        .unwrap_or(false);
    if !online {
        let det =
            "Extensão Chrome desconectada ou sem sessão ativa para conferir/aplicar redefinição.";
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            false,
            0,
            None,
            "chrome",
            "chrome_offline",
            det,
            false,
            true,
            false,
            agora,
        )
        .await;
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "chrome_offline".to_owned(),
            detalhe: det.to_owned(),
            chrome_online: false,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    let ctx_abrir = format!("Redefinição de limite ({})", conta.provedor);
    let abrir_dados = match exec
        .chamar(
            &quem,
            "abrir",
            json!({ "url": spec.url_uso, "ativa": false, "aguardar": true }),
            sessao_limpa,
            &ctx_abrir,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            let det = format!("Falha ao abrir página de uso no Chrome: {e}");
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "erro",
                &det,
                false,
                true,
                false,
                agora,
            )
            .await;
            return ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "erro".to_owned(),
                detalhe: det,
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            };
        }
    };

    let tab_id = abrir_dados["tab_id"]
        .as_i64()
        .or_else(|| abrir_dados["tabId"].as_i64())
        .unwrap_or(0);
    if tab_id <= 0 {
        let det = "Chrome abriu a página mas não devolveu tab_id.";
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            false,
            0,
            None,
            "chrome",
            "erro",
            det,
            false,
            true,
            false,
            agora,
        )
        .await;
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "erro".to_owned(),
            detalhe: det.to_owned(),
            chrome_online: true,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    // Aguarda renderização inicial da SPA antes de ler o conteúdo.
    let _ = exec
        .chamar(
            &quem,
            "esperar",
            json!({ "tabId": tab_id, "ms": 2000 }),
            sessao_limpa,
            "Aguardar página de uso carregar",
        )
        .await;

    let lido = match exec
        .chamar(
            &quem,
            "ler",
            json!({ "tabId": tab_id, "max_chars": 16000 }),
            sessao_limpa,
            "Ler página de uso e redefinição de limite",
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = format!("Falha ao ler página de uso no Chrome: {e}");
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "erro",
                &det,
                false,
                true,
                false,
                agora,
            )
            .await;
            return ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "erro".to_owned(),
                detalhe: det,
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            };
        }
    };

    let url_lida = lido["url"].as_str().unwrap_or(spec.url_uso);
    let tit_lido = lido["titulo"].as_str().unwrap_or("");
    let txt_lido = lido["texto"].as_str().unwrap_or("");

    // Guarda 1: CAPTCHA / Cloudflare / anti-robô -> parar imediatamente, nunca tentar contornar.
    if detectar_bloqueio_antirobo(url_lida, tit_lido, txt_lido) {
        fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
        let det =
            "Desafio anti-robô/CAPTCHA detectado na página de uso; abra manualmente no navegador.";
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            false,
            0,
            None,
            "chrome",
            "bloqueio_antirobo",
            det,
            false,
            true,
            false,
            agora,
        )
        .await;
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "bloqueio_antirobo".to_owned(),
            detalhe: det.to_owned(),
            chrome_online: true,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    // Guarda 2: login pendente no Chrome.
    if detectar_precisa_login(url_lida, tit_lido, txt_lido, &spec) {
        fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
        let det = "Chrome não está logado nesta conta do provedor; entre na página oficial e tente novamente.";
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            false,
            0,
            None,
            "chrome",
            "precisa_login",
            det,
            false,
            true,
            false,
            agora,
        )
        .await;
        return ResultadoRedefinicao {
            ok: false,
            aplicada: false,
            disponivel: false,
            quantidade: 0,
            estado: "precisa_login".to_owned(),
            detalhe: det.to_owned(),
            chrome_online: true,
            url_uso: spec.url_uso.to_owned(),
        };
    }

    // Guarda 3: verificação de conta (e-mail) para evitar gastar a redefinição da conta errada.
    let mut ver_conta = verificar_conta_na_pagina(txt_lido, conta.identificacao.as_deref());
    let qtd_contas_prov = contar_contas_ativas_mesmo_provedor(pool, pessoa, &conta.provedor).await;
    if ver_conta == VerificacaoContaPagina::SemEmailVisivel
        && qtd_contas_prov > 1
        && conta
            .identificacao
            .as_deref()
            .is_some_and(|e| e.contains('@') && !e.contains('•'))
        && let Some(url_conta) = spec.url_conta
        && exec
            .chamar(
                &quem,
                "navegar",
                json!({ "tabId": tab_id, "url": url_conta, "aguardar": true }),
                sessao_limpa,
                "Conferir e-mail da conta logada no Chrome",
            )
            .await
            .is_ok()
    {
        let _ = exec
            .chamar(
                &quem,
                "esperar",
                json!({ "tabId": tab_id, "ms": 1200 }),
                sessao_limpa,
                "Aguardar dados da conta",
            )
            .await;
        if let Ok(lido_c) = exec
            .chamar(
                &quem,
                "ler",
                json!({ "tabId": tab_id, "max_chars": 8000 }),
                sessao_limpa,
                "Ler e-mail da conta no Chrome",
            )
            .await
        {
            ver_conta = verificar_conta_na_pagina(
                lido_c["texto"].as_str().unwrap_or(""),
                conta.identificacao.as_deref(),
            );
        }
        // Volta para a página oficial de uso se a conta bateu.
        if ver_conta == VerificacaoContaPagina::Confirmada {
            let _ = exec
                .chamar(
                    &quem,
                    "navegar",
                    json!({ "tabId": tab_id, "url": spec.url_uso, "aguardar": true }),
                    sessao_limpa,
                    "Voltar para página de uso",
                )
                .await;
            let _ = exec
                .chamar(
                    &quem,
                    "esperar",
                    json!({ "tabId": tab_id, "ms": 1500 }),
                    sessao_limpa,
                    "Aguardar página de uso",
                )
                .await;
        }
    }

    match ver_conta {
        VerificacaoContaPagina::Divergente { encontrados } => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = format!(
                "Chrome está logado em outra conta ({} encontrada(s)); redefinição abortada para não consumir a conta errada.",
                encontrados.len()
            );
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "conta_divergente",
                &det,
                false,
                true,
                false,
                agora,
            )
            .await;
            return ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "conta_divergente".to_owned(),
                detalhe: det,
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            };
        }
        VerificacaoContaPagina::SemEmailVisivel
            if aplicar && qtd_contas_prov > 1 && (origem_auto || !forcar_sem_email) =>
        {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = "Há mais de uma conta deste provedor e o e-mail logado no Chrome não pôde ser confirmado; confira a conta ativa antes de aplicar.";
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "conta_divergente",
                det,
                false,
                true,
                false,
                agora,
            )
            .await;
            return ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "conta_divergente".to_owned(),
                detalhe: det.to_owned(),
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            };
        }
        VerificacaoContaPagina::Confirmada | VerificacaoContaPagina::SemEmailVisivel => {}
    }

    // Analisa o estado de disponibilidade da redefinição na página de uso.
    let analise = analisar_pagina_redefinicao(url_lida, tit_lido, txt_lido, &spec);
    match analise {
        AnalisePaginaRedefinicao::BloqueioAntirobo => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = "Desafio anti-robô detectado na página de uso.";
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "bloqueio_antirobo",
                det,
                false,
                true,
                false,
                agora,
            )
            .await;
            ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "bloqueio_antirobo".to_owned(),
                detalhe: det.to_owned(),
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            }
        }
        AnalisePaginaRedefinicao::PrecisaLogin => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = "Sessão não autenticada no Chrome para esta página de uso.";
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "precisa_login",
                det,
                false,
                true,
                false,
                agora,
            )
            .await;
            ResultadoRedefinicao {
                ok: false,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "precisa_login".to_owned(),
                detalhe: det.to_owned(),
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            }
        }
        AnalisePaginaRedefinicao::Indisponivel | AnalisePaginaRedefinicao::Inconclusivo => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = if analise == AnalisePaginaRedefinicao::Indisponivel {
                "Nenhuma redefinição gratuita de limite disponível nesta conta agora."
            } else {
                "A página de uso abriu, mas não foi possível localizar botão de redefinição gratuita."
            };
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "indisponivel",
                det,
                true,
                true,
                false,
                agora,
            )
            .await;
            ResultadoRedefinicao {
                ok: !aplicar,
                aplicada: false,
                disponivel: false,
                quantidade: 0,
                estado: "indisponivel".to_owned(),
                detalhe: det.to_owned(),
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            }
        }
        AnalisePaginaRedefinicao::Aplicada => {
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
            let det = "A página de uso já indica limites zerados/redefinidos.";
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "chrome",
                "aplicada",
                det,
                true,
                true,
                aplicar,
                agora,
            )
            .await;
            if aplicar {
                let _ = limpar_cota_apos_redefinicao(srv, conta, "chrome", agora).await;
            }
            ResultadoRedefinicao {
                ok: true,
                aplicada: aplicar,
                disponivel: false,
                quantidade: 0,
                estado: "aplicada".to_owned(),
                detalhe: det.to_owned(),
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            }
        }
        AnalisePaginaRedefinicao::Disponivel { botao, quantidade } => {
            if !aplicar {
                fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
                let det = format!("Redefinição gratuita disponível ({botao}).");
                gravar_estado_redefinicao(
                    pool,
                    &conta.conta_id,
                    &conta.provedor,
                    true,
                    quantidade,
                    None,
                    "chrome",
                    "disponivel",
                    &det,
                    true,
                    false,
                    false,
                    agora,
                )
                .await;
                return ResultadoRedefinicao {
                    ok: true,
                    aplicada: false,
                    disponivel: true,
                    quantidade,
                    estado: "disponivel".to_owned(),
                    detalhe: det,
                    chrome_online: true,
                    url_uso: spec.url_uso.to_owned(),
                };
            }

            // Ação 1: clicar no botão primário de redefinição gratuita.
            if let Err(e) = exec
                .chamar(
                    &quem,
                    "clicar",
                    json!({ "tabId": tab_id, "texto": botao }),
                    sessao_limpa,
                    &format!(
                        "Acionar redefinição gratuita de limite ({})",
                        conta.provedor
                    ),
                )
                .await
            {
                fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;
                let det = format!("Não foi possível clicar em '{botao}': {e}");
                gravar_estado_redefinicao(
                    pool,
                    &conta.conta_id,
                    &conta.provedor,
                    true,
                    quantidade,
                    None,
                    "chrome",
                    "erro",
                    &det,
                    true,
                    true,
                    false,
                    agora,
                )
                .await;
                return ResultadoRedefinicao {
                    ok: false,
                    aplicada: false,
                    disponivel: true,
                    quantidade,
                    estado: "erro".to_owned(),
                    detalhe: det,
                    chrome_online: true,
                    url_uso: spec.url_uso.to_owned(),
                };
            }

            let _ = exec
                .chamar(
                    &quem,
                    "esperar",
                    json!({ "tabId": tab_id, "ms": 1200 }),
                    sessao_limpa,
                    "Verificar diálogo de confirmação",
                )
                .await;

            // Ação 2: ler novamente para confirmar eventual modal de confirmação.
            let mut lido_pos = exec
                .chamar(
                    &quem,
                    "ler",
                    json!({ "tabId": tab_id, "max_chars": 16000 }),
                    sessao_limpa,
                    "Ler confirmação da redefinição",
                )
                .await
                .unwrap_or_else(|_| json!({}));

            let txt_pos1 = lido_pos["texto"].as_str().unwrap_or("");
            if let Some(bt_conf) = escolher_botao_confirmacao(txt_pos1, &spec, &botao) {
                let _ = exec
                    .chamar(
                        &quem,
                        "clicar",
                        json!({ "tabId": tab_id, "texto": bt_conf }),
                        sessao_limpa,
                        "Confirmar redefinição gratuita de limite",
                    )
                    .await;
                let _ = exec
                    .chamar(
                        &quem,
                        "esperar",
                        json!({ "tabId": tab_id, "ms": 1800 }),
                        sessao_limpa,
                        "Aguardar efetivação da redefinição",
                    )
                    .await;
                if let Ok(lido_pos2) = exec
                    .chamar(
                        &quem,
                        "ler",
                        json!({ "tabId": tab_id, "max_chars": 16000 }),
                        sessao_limpa,
                        "Conferir estado pós-redefinição",
                    )
                    .await
                {
                    lido_pos = lido_pos2;
                }
            }

            let url_pos = lido_pos["url"].as_str().unwrap_or(url_lida);
            let tit_pos = lido_pos["titulo"].as_str().unwrap_or(tit_lido);
            let txt_pos = lido_pos["texto"].as_str().unwrap_or("");
            fechar_aba_silenciosa(exec, &quem, tab_id, sessao_limpa).await;

            let analise_pos = analisar_pagina_redefinicao(url_pos, tit_pos, txt_pos, &spec);
            let confirmou = matches!(
                analise_pos,
                AnalisePaginaRedefinicao::Aplicada | AnalisePaginaRedefinicao::Indisponivel
            ) || matches!(
                analise_pos,
                AnalisePaginaRedefinicao::Disponivel {
                    quantidade: q_pos,
                    ..
                } if q_pos < quantidade
            );

            if !confirmou {
                let det = "O clique foi enviado, mas a página ainda mostra o botão sem confirmar a redefinição; confira no navegador.";
                gravar_estado_redefinicao(
                    pool,
                    &conta.conta_id,
                    &conta.provedor,
                    true,
                    quantidade,
                    None,
                    "chrome",
                    "erro",
                    det,
                    true,
                    true,
                    false,
                    agora,
                )
                .await;
                return ResultadoRedefinicao {
                    ok: false,
                    aplicada: false,
                    disponivel: true,
                    quantidade,
                    estado: "erro".to_owned(),
                    detalhe: det.to_owned(),
                    chrome_online: true,
                    url_uso: spec.url_uso.to_owned(),
                };
            }

            let restante = match analise_pos {
                AnalisePaginaRedefinicao::Disponivel {
                    quantidade: q_pos, ..
                } => q_pos,
                _ => quantidade.saturating_sub(1),
            };
            let det = format!("Redefinição gratuita aplicada via Chrome ({botao}).");
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                restante > 0,
                restante,
                None,
                "chrome",
                "aplicada",
                &det,
                true,
                true,
                true,
                agora,
            )
            .await;
            let _ = limpar_cota_apos_redefinicao(srv, conta, "chrome", agora).await;

            let nome = if conta.apelido.is_empty() {
                conta.conta_id.as_str()
            } else {
                conta.apelido.as_str()
            };
            let _ = emitir_aviso_dedup(
                srv,
                pessoa,
                "sistema",
                "redefinicao_limite",
                &format!("redefinicao_aplicada:{}:{agora}", conta.conta_id),
                "info",
                &format!(
                    "Redefinição de limite aplicada em {nome} ({})",
                    conta.provedor
                ),
                &det,
                "/config/agentes",
                300,
            )
            .await;

            ResultadoRedefinicao {
                ok: true,
                aplicada: true,
                disponivel: restante > 0,
                quantidade: restante,
                estado: "aplicada".to_owned(),
                detalhe: det,
                chrome_online: true,
                url_uso: spec.url_uso.to_owned(),
            }
        }
    }
}

// =========================================================================
// Gancho no failover ("conforme necessidade") e avisos de expiração
// =========================================================================

async fn emitir_alerta_redefinicao(
    srv: &Srv,
    pessoa: &str,
    conta: &ContaRedefinicaoMeta,
    motivo_extra: Option<&str>,
    agora: i64,
) {
    let spec = spec_redefinicao(&conta.provedor);
    if !spec.suportada || conta.tipo != "login_assinatura" {
        return;
    }
    let nome = if conta.apelido.is_empty() {
        conta.conta_id.as_str()
    } else {
        conta.apelido.as_str()
    };
    let titulo = format!(
        "{nome} ({}) atingiu o limite — redefinição disponível?",
        conta.provedor
    );
    let mut detalhe = if spec.suporta_chrome {
        format!(
            "Sem outra conta livre de {} agora. Você pode conferir ou acionar a redefinição gratuita (Reset for free) em Configurações › Agentes ou abrir {}.",
            conta.provedor, spec.url_uso
        )
    } else {
        format!(
            "Sem outra conta livre de {} agora. {}",
            conta.provedor, spec.nota
        )
    };
    if let Some(m) = motivo_extra.filter(|s| !s.trim().is_empty()) {
        detalhe.push_str(&format!(" ({m})"));
    }
    emitir_aviso_dedup(
        srv,
        pessoa,
        "sistema",
        "redefinicao_limite",
        &format!("redefinicao_sugerida:{pessoa}:{}", conta.conta_id),
        "atencao",
        &titulo,
        &detalhe,
        "/config/agentes",
        COOLDOWN_AUTO_FALHA_S,
    )
    .await;

    let pool = srv.banco.pool_nucleo();
    let prev = ler_estado_redefinicao_conta(pool, &conta.conta_id)
        .await
        .unwrap_or_default();
    if prev.ultimo_estado == "desconhecido" || prev.ultimo_estado == "disponivel" {
        gravar_estado_redefinicao(
            pool,
            &conta.conta_id,
            &conta.provedor,
            prev.disponivel,
            prev.quantidade,
            prev.expira_em,
            if prev.origem.is_empty() {
                "desconhecido"
            } else {
                &prev.origem
            },
            "alerta_enviado",
            &detalhe,
            false,
            true,
            false,
            agora,
        )
        .await;
    }
}

/// Acionado pelo failover (`agentes_limites::aplicar_failover_ou_espera`) apenas quando não há
/// nenhuma outra conta livre do mesmo provedor na fila.
///
/// Retorna `true` somente quando a redefinição gratuita foi efetivamente aplicada via Chrome e a
/// cota da conta atual foi liberada (permitindo retomar a sessão na mesma conta).
pub fn tentar_redefinicao_no_limite<'a>(
    srv: &'a Arc<Srv>,
    pessoa: &'a str,
    conta_id: &'a str,
    provedor: &'a str,
    modo: ModoRedefinicao,
    sessao_chrome_pref: &'a str,
) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
    Box::pin(tentar_redefinicao_no_limite_impl(
        srv,
        pessoa,
        conta_id,
        provedor,
        modo,
        sessao_chrome_pref,
    ))
}

async fn tentar_redefinicao_no_limite_impl(
    srv: &Arc<Srv>,
    pessoa: &str,
    conta_id: &str,
    provedor: &str,
    modo: ModoRedefinicao,
    sessao_chrome_pref: &str,
) -> bool {
    if modo == ModoRedefinicao::Desligado {
        return false;
    }
    let spec = spec_redefinicao(provedor);
    if !spec.suportada {
        return false;
    }
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = ler_meta_conta(pool, conta_id).await else {
        return false;
    };
    if conta.tipo != "login_assinatura" {
        return false;
    }

    let trava = trava_conta(srv, conta_id);
    let _guarda = trava.lock().await;
    let agora = util::agora_unix();

    if let Some(est) = ler_estado_redefinicao_conta(pool, conta_id).await
        && em_cooldown_automatico(&est, agora)
    {
        return false;
    }

    match modo {
        ModoRedefinicao::Desligado => false,
        ModoRedefinicao::Alerta => {
            emitir_alerta_redefinicao(srv, pessoa, &conta, None, agora).await;
            auditar_agentes(
                srv,
                pessoa,
                "sistema",
                "conta_estado",
                &conta.conta_id,
                &conta.provedor,
                "",
                "",
                "ok",
                "",
                "redefinicao_limite_alerta: alerta enviado ao atingir limite sem reserva do provedor",
            )
            .await;
            false
        }
        ModoRedefinicao::ChromeAutomatico => {
            if !spec.suporta_chrome {
                emitir_alerta_redefinicao(srv, pessoa, &conta, None, agora).await;
                return false;
            }
            let sess_opt =
                (!sessao_chrome_pref.trim().is_empty()).then_some(sessao_chrome_pref.trim());

            let res = if let Some(exec_teste) = obter_executor_teste(srv) {
                executar_chrome_redefinicao(
                    srv,
                    exec_teste.as_ref(),
                    pessoa,
                    &conta,
                    true,
                    sess_opt,
                    false,
                    true,
                )
                .await
            } else if let Some(n) = srv.nucleo() {
                let exec = ChromeRealRedefinicao::novo(&n.chrome);
                executar_chrome_redefinicao(srv, &exec, pessoa, &conta, true, sess_opt, false, true)
                    .await
            } else {
                ResultadoRedefinicao {
                    ok: false,
                    aplicada: false,
                    disponivel: false,
                    quantidade: 0,
                    estado: "chrome_offline".to_owned(),
                    detalhe: "Serviço Chrome indisponível no servidor.".to_owned(),
                    chrome_online: false,
                    url_uso: spec.url_uso.to_owned(),
                }
            };

            auditar_agentes(
                srv,
                pessoa,
                "sistema",
                "conta_estado",
                &conta.conta_id,
                &conta.provedor,
                "",
                "",
                if res.aplicada { "ok" } else { "falhou" },
                if res.aplicada { "" } else { &res.estado },
                &format!("redefinicao_limite_auto: {}", res.detalhe),
            )
            .await;

            if res.aplicada {
                return true;
            }

            // Fallback seguro para alerta quando Chrome não conseguiu aplicar.
            if matches!(
                res.estado.as_str(),
                "chrome_offline"
                    | "conta_divergente"
                    | "precisa_login"
                    | "bloqueio_antirobo"
                    | "erro"
            ) {
                emitir_alerta_redefinicao(srv, pessoa, &conta, Some(&res.detalhe), agora).await;
            }
            false
        }
    }
}

/// Emite aviso no sino quando uma conta tem redefinição disponível com vencimento em <= 24 h.
pub async fn verificar_avisos_redefinicao_expirando(srv: &Srv) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let teto = agora + JANELA_AVISO_EXPIRACAO_S;
    type RowExp = (String, String, i64, i64, String, Option<String>, String);
    let linhas: Vec<RowExp> = sqlx::query_as(
        "SELECT r.conta_id, r.provedor, r.quantidade, r.expira_em, \
                c.escopo_conta, c.dono_pessoa, c.apelido \
           FROM agentes_redefinicoes_limite r \
           JOIN agentes_contas c ON c.conta_id = r.conta_id \
          WHERE c.ciclo = 'vigente' \
            AND c.estado_conta = 'ativa' \
            AND r.disponivel = 1 \
            AND r.expira_em IS NOT NULL \
            AND r.expira_em > ?1 \
            AND r.expira_em <= ?2",
    )
    .bind(agora)
    .bind(teto)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for (conta_id, provedor, qtd, expira_em, escopo_conta, dono_pessoa, apelido) in linhas {
        let horas = ((expira_em - agora) as f64 / 3600.0).ceil().max(1.0) as i64;
        let nome = if apelido.is_empty() {
            conta_id.as_str()
        } else {
            apelido.as_str()
        };
        let titulo = format!("Redefinição de limite de {nome} ({provedor}) vence em ~{horas} h");
        let detalhe = format!(
            "{qtd} redefinição(ões) gratuita(s) registrada(s) para {nome} ({provedor}) prestes a vencer. Aproveite ou confira em Configurações › Agentes."
        );
        let chave = format!("redefinicao_expira:{conta_id}:{expira_em}");
        let dests =
            destinatarios_conta_pub(pool, &conta_id, &escopo_conta, dono_pessoa.as_deref()).await;
        for p in dests {
            emitir_aviso_dedup(
                srv,
                &p,
                "sistema",
                "redefinicao_limite",
                &chave,
                "atencao",
                &titulo,
                &detalhe,
                "/config/agentes",
                JANELA_AVISO_EXPIRACAO_S,
            )
            .await;
        }
    }
}

// =========================================================================
// Rota HTTP: POST /api/v1/config/agentes/contas/{conta_id}/redefinicao-limite
// =========================================================================

pub async fn acionar_redefinicao_limite(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Path(conta_id): Path<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    if !util::id_valido(&conta_id) {
        return Err(erro_campo_invalido("/conta_id"));
    }
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(
        &d,
        &[
            "acao",
            "sessao_chrome",
            "quantidade",
            "expira_em",
            "forcar_conta_sem_email",
        ],
    )?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let acao = d["acao"]
        .as_str()
        .map(str::trim)
        .filter(|s| {
            matches!(
                *s,
                "verificar" | "aplicar" | "confirmar_manual" | "registrar_disponivel"
            )
        })
        .ok_or_else(|| erro_campo_invalido("/acao"))?;

    let sessao_chrome = match d.get("sessao_chrome") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .map(str::trim)
                .ok_or_else(|| erro_campo_invalido("/sessao_chrome"))?;
            if s.len() > 64 || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return Err(erro_campo_invalido("/sessao_chrome"));
            }
            (!s.is_empty()).then_some(s.to_owned())
        }
    };
    let forcar_sem_email = match d.get("forcar_conta_sem_email") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| erro_campo_invalido("/forcar_conta_sem_email"))?,
    };
    let quantidade_req: Option<i64> = match d.get("quantidade") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_i64()
                .filter(|n| (0..=20).contains(n))
                .ok_or_else(|| erro_campo_invalido("/quantidade"))?;
            Some(n)
        }
    };
    let expira_em_req: Option<i64> = match d.get("expira_em") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let ts = v
                .as_i64()
                .filter(|n| *n > 0 && *n <= MAX_TIMESTAMP_UNIX_S)
                .ok_or_else(|| erro_campo_invalido("/expira_em"))?;
            Some(ts)
        }
    };

    let pool = srv.banco.pool_nucleo();
    let conta = ler_meta_conta(pool, &conta_id).await.ok_or_else(|| {
        ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        )
    })?;

    if conta.escopo_conta == "pessoal" {
        if conta.dono_pessoa.as_deref() != Some(ctx.pessoa.as_str()) {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta de agente não encontrada.",
                false,
            ));
        }
    } else {
        if !ctx.admin {
            return Err(ErroApi::novo(
                403,
                "conta.requer_administrador",
                "Somente administrador opera redefinição de limite em conta do time.",
                false,
            ));
        }
        if ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
            return Err(ErroApi::proibido(
                "Operação administrativa exige aparelho admin.",
            ));
        }
    }

    if conta.tipo != "login_assinatura" {
        return Err(ErroApi::novo(
            422,
            "redefinicao.tipo_conta_incompativel",
            "Redefinição gratuita de limite vale apenas para contas por assinatura.",
            false,
        ));
    }

    let spec = spec_redefinicao(&conta.provedor);
    if !spec.suportada {
        return Err(ErroApi::novo(
            422,
            "redefinicao.nao_suportada",
            spec.nota,
            false,
        ));
    }

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/redefinicao-limite");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    if let Err(retry_s) = contar_taxa_manual(&srv, &conta_id) {
        return Ok(erro_429_retry(
            "redefinicao.frequente",
            "Limite de 6 ações de redefinição a cada 10 minutos atingido.",
            retry_s,
        ));
    }

    let trava = trava_conta(&srv, &conta_id);
    let _guarda = trava.lock().await;
    let agora = util::agora_unix();

    let resp = match acao {
        "confirmar_manual" => {
            let det = "Redefinição de limite confirmada manualmente pela pessoa; cota liberada.";
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                false,
                0,
                None,
                "manual",
                "aplicada",
                det,
                true,
                true,
                true,
                agora,
            )
            .await;
            let grupos_limpos = limpar_cota_apos_redefinicao(&srv, &conta, "manual", agora).await;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "conta_estado",
                &conta.conta_id,
                &conta.provedor,
                "",
                "",
                "ok",
                "",
                "redefinicao_limite: confirmar_manual",
            )
            .await;
            let est = ler_estado_redefinicao_conta(pool, &conta.conta_id).await;
            json!({
                "ok": true,
                "acao": acao,
                "conta_id": conta.conta_id,
                "provedor": conta.provedor,
                "aplicada": true,
                "grupos_liberados": grupos_limpos,
                "estado": "aplicada",
                "detalhe": det,
                "url_uso": spec.url_uso,
                "redefinicao": json_redefinicao_conta(&conta.provedor, &conta.tipo, est.as_ref(), agora),
            })
        }
        "registrar_disponivel" => {
            let qtd = quantidade_req.unwrap_or(1);
            let disp = qtd > 0;
            let estado_str = if disp { "disponivel" } else { "indisponivel" };
            let det = if disp {
                format!("{qtd} redefinição(ões) gratuita(s) registrada(s) manualmente.")
            } else {
                "Redefinição marcada como indisponível manualmente.".to_owned()
            };
            gravar_estado_redefinicao(
                pool,
                &conta.conta_id,
                &conta.provedor,
                disp,
                qtd,
                expira_em_req,
                "manual",
                estado_str,
                &det,
                true,
                false,
                false,
                agora,
            )
            .await;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "conta_estado",
                &conta.conta_id,
                &conta.provedor,
                "",
                "",
                "ok",
                "",
                &format!("redefinicao_limite: registrar_disponivel qtd={qtd}"),
            )
            .await;
            let est = ler_estado_redefinicao_conta(pool, &conta.conta_id).await;
            json!({
                "ok": true,
                "acao": acao,
                "conta_id": conta.conta_id,
                "provedor": conta.provedor,
                "aplicada": false,
                "disponivel": disp,
                "quantidade": qtd,
                "estado": estado_str,
                "detalhe": det,
                "url_uso": spec.url_uso,
                "redefinicao": json_redefinicao_conta(&conta.provedor, &conta.tipo, est.as_ref(), agora),
            })
        }
        "verificar" | "aplicar" => {
            let aplicar = acao == "aplicar";
            let sessao_ef: Option<String> = match sessao_chrome {
                Some(s) => Some(s),
                None => sqlx::query_scalar::<_, String>(
                    "SELECT redefinicao_chrome_sessao FROM agentes_fila_config WHERE pessoa = ?1",
                )
                .bind(&ctx.pessoa)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            };
            let res = if let Some(exec_teste) = obter_executor_teste(&srv) {
                executar_chrome_redefinicao(
                    &srv,
                    exec_teste.as_ref(),
                    &ctx.pessoa,
                    &conta,
                    aplicar,
                    sessao_ef.as_deref(),
                    forcar_sem_email,
                    false,
                )
                .await
            } else if let Some(n) = srv.nucleo() {
                let exec = ChromeRealRedefinicao::novo(&n.chrome);
                executar_chrome_redefinicao(
                    &srv,
                    &exec,
                    &ctx.pessoa,
                    &conta,
                    aplicar,
                    sessao_ef.as_deref(),
                    forcar_sem_email,
                    false,
                )
                .await
            } else {
                ResultadoRedefinicao {
                    ok: false,
                    aplicada: false,
                    disponivel: false,
                    quantidade: 0,
                    estado: "chrome_offline".to_owned(),
                    detalhe: "Serviço Chrome indisponível nesta instância.".to_owned(),
                    chrome_online: false,
                    url_uso: spec.url_uso.to_owned(),
                }
            };
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "conta_estado",
                &conta.conta_id,
                &conta.provedor,
                "",
                "",
                if res.ok { "ok" } else { "falhou" },
                if res.ok { "" } else { &res.estado },
                &format!("redefinicao_limite {acao}: {}", res.detalhe),
            )
            .await;
            let est = ler_estado_redefinicao_conta(pool, &conta.conta_id).await;
            json!({
                "ok": res.ok,
                "acao": acao,
                "conta_id": conta.conta_id,
                "provedor": conta.provedor,
                "aplicada": res.aplicada,
                "disponivel": res.disponivel,
                "quantidade": res.quantidade,
                "chrome_online": res.chrome_online,
                "estado": res.estado,
                "detalhe": res.detalhe,
                "url_uso": res.url_uso,
                "redefinicao": json_redefinicao_conta(&conta.provedor, &conta.tipo, est.as_ref(), agora),
            })
        }
        _ => return Err(erro_campo_invalido("/acao")),
    };

    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn modo_redefinicao_parse_e_padrao() {
        assert_eq!(ModoRedefinicao::padrao(), ModoRedefinicao::Alerta);
        assert_eq!(
            ModoRedefinicao::parse("desligado"),
            Some(ModoRedefinicao::Desligado)
        );
        assert_eq!(
            ModoRedefinicao::parse("alerta"),
            Some(ModoRedefinicao::Alerta)
        );
        assert_eq!(
            ModoRedefinicao::parse("chrome_automatico"),
            Some(ModoRedefinicao::ChromeAutomatico)
        );
        assert_eq!(ModoRedefinicao::parse("invalido"), None);
    }

    #[test]
    fn allowlist_hosts_rejeita_esquema_ou_dominio_alheio() {
        let cl = spec_redefinicao("claude");
        assert!(host_permitido_para_spec(
            "https://claude.ai/settings/usage",
            &cl
        ));
        assert!(host_permitido_para_spec(
            "https://www.claude.com/settings",
            &cl
        ));
        assert!(!host_permitido_para_spec(
            "http://claude.ai/settings/usage",
            &cl
        ));
        assert!(!host_permitido_para_spec(
            "https://evilclaude.ai/settings/usage",
            &cl
        ));
        assert!(!host_permitido_para_spec(
            "https://user:pass@claude.ai/settings",
            &cl
        ));
    }

    #[test]
    fn detecta_reset_claude_en_e_ptbr_e_bloqueios() {
        let cl = spec_redefinicao("claude");
        assert_eq!(
            analisar_pagina_redefinicao(
                "https://claude.ai/settings/usage",
                "Usage - Claude",
                "Plan usage limits\nCurrent session: 100% used\nLimit resets\n1 reset available\nReset for free",
                &cl,
            ),
            AnalisePaginaRedefinicao::Disponivel {
                botao: "Reset for free".to_owned(),
                quantidade: 1,
            }
        );

        assert_eq!(
            analisar_pagina_redefinicao(
                "https://claude.ai/settings/usage",
                "Uso - Claude",
                "Limites de uso\nSessão atual 100%\n1 redefinição disponível\nRedefinir gratuitamente",
                &cl,
            ),
            AnalisePaginaRedefinicao::Disponivel {
                botao: "Redefinir gratuitamente".to_owned(),
                quantidade: 1,
            }
        );

        assert_eq!(
            analisar_pagina_redefinicao(
                "https://claude.ai/settings/usage",
                "Just a moment...",
                "Verify you are human by completing the action below.",
                &cl,
            ),
            AnalisePaginaRedefinicao::BloqueioAntirobo
        );

        assert_eq!(
            analisar_pagina_redefinicao(
                "https://claude.ai/login?returnTo=%2Fsettings%2Fusage",
                "Claude",
                "Continue with Google\nContinue with email",
                &cl,
            ),
            AnalisePaginaRedefinicao::PrecisaLogin
        );

        assert_eq!(
            analisar_pagina_redefinicao(
                "https://claude.ai/settings/usage",
                "Usage - Claude",
                "Plan usage limits\nCurrent session: 100% used\nNo resets available",
                &cl,
            ),
            AnalisePaginaRedefinicao::Indisponivel
        );
    }

    #[test]
    fn detecta_reset_codex_e_modal_confirmacao() {
        let cx = spec_redefinicao("codex");
        assert_eq!(
            analisar_pagina_redefinicao(
                "https://chatgpt.com/codex/settings/usage",
                "Usage & billing",
                "Codex usage\n1 reset available\nUse reset",
                &cx,
            ),
            AnalisePaginaRedefinicao::Disponivel {
                botao: "Use reset".to_owned(),
                quantidade: 1,
            }
        );
        assert_eq!(
            escolher_botao_confirmacao(
                "Are you sure you want to use your free reset? Cancel Confirm reset",
                &cx,
                "Use reset",
            ),
            Some("Confirm reset".to_owned())
        );
    }

    #[test]
    fn verificacao_conta_separa_confirmada_sem_email_e_divergente() {
        assert_eq!(
            verificar_conta_na_pagina(
                "Account: dev@empresa.exemplo\nUsage 100%",
                Some("dev@empresa.exemplo"),
            ),
            VerificacaoContaPagina::Confirmada
        );
        assert_eq!(
            verificar_conta_na_pagina(
                "Account: outra@empresa.exemplo\nUsage 100%",
                Some("dev@empresa.exemplo"),
            ),
            VerificacaoContaPagina::Divergente {
                encontrados: vec!["outra@empresa.exemplo".to_owned()],
            }
        );
        assert_eq!(
            verificar_conta_na_pagina("Usage 100%\nReset for free", Some("dev@empresa.exemplo")),
            VerificacaoContaPagina::SemEmailVisivel
        );
    }

    #[test]
    fn cooldown_automatico_respeita_estados() {
        let base = 1_800_000_000i64;
        let est_indisp = EstadoRedefinicaoConta {
            ultimo_estado: "indisponivel".to_owned(),
            ultima_tentativa_em: Some(base),
            ..Default::default()
        };
        assert!(em_cooldown_automatico(&est_indisp, base + 3_600));
        assert!(!em_cooldown_automatico(
            &est_indisp,
            base + COOLDOWN_AUTO_INDISPONIVEL_S
        ));

        let est_fail = EstadoRedefinicaoConta {
            ultimo_estado: "chrome_offline".to_owned(),
            ultima_tentativa_em: Some(base),
            ..Default::default()
        };
        assert!(em_cooldown_automatico(&est_fail, base + 600));
        assert!(!em_cooldown_automatico(
            &est_fail,
            base + COOLDOWN_AUTO_FALHA_S
        ));
    }
}
