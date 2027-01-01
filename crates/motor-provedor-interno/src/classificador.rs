#![forbid(unsafe_code)]
//! Classificador reativo de bloqueios de turno (`C12-13`, `C12-15`, `C12-16`, `C12-17`).
//!
//! Separa estritamente:
//! - esgotamento de grupo (`limitado_5h`, `limitado_semanal`, `limitado`);
//! - limite de modelo único (`limitado_modelo`);
//! - exigência de crédito à parte (`credito_aparte`);
//! - conta barrada até verificação (`verificacao_pendente` com extração de URL candidata);
//! - falta de login (`-32000 Authentication required`);
//! - conta sem licença do produto (`403 PERMISSION_DENIED` com `SUBSCRIPTION_REQUIRED`,
//!   "You do not have a valid license of this product " do Antigravity): a conta
//!   inteira fica fora até a licença voltar, e não é login vencido nem cota.
//!
//! Proteções contra falso positivo (`C12-13.5`, `TC12-08`):
//! - nunca classifica durante replay de histórico (`M-37`);
//! - texto conversacional normal do modelo citando frases de erro nunca dispara bloqueio;
//! - sem erro estruturado JSON-RPC, somente mensagem canônica isolada de sistema da CLI
//!   sem ferramentas concluídas no turno aciona classificação, corroborada apenas pela
//!   fatia do turno atual do log privado (`offset_log_inicio_turno`).

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Entrada imutável para classificação do desfecho de um turno.
#[derive(Debug, Clone, Copy)]
pub struct EntradaClassificacao<'a> {
    pub em_replay: bool,
    pub erro_rpc_codigo: Option<i64>,
    pub erro_rpc_mensagem: Option<&'a str>,
    pub erro_rpc_dados: Option<&'a Value>,
    pub texto_turno: &'a str,
    pub fatia_log_turno: &'a str,
    pub ferramentas_concluidas_turno: u32,
}

/// Resultado fechado da classificação de bloqueio do turno.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassificacaoTurno {
    Nenhuma,
    LimiteGrupo {
        tipo: &'static str,
        janela: Option<&'static str>,
        volta_em: Option<String>,
        modelo_do_erro: Option<String>,
        grupo_nativo: Option<String>,
    },
    LimiteModelo {
        modelo: Option<String>,
        volta_em: Option<String>,
        grupo_nativo: Option<String>,
    },
    CreditoAparte {
        modelo: Option<String>,
        grupo_nativo: Option<String>,
    },
    VerificacaoPendente {
        url_candidata: Option<String>,
    },
    FaltaLogin,
    /// A conta não tem licença do produto (Antigravity, `SUBSCRIPTION_REQUIRED`).
    /// Medido em 13/12/2026 (Orquestrador): toda chamada da conta volta `403` e o turno
    /// morre em menos de 1 s sem resposta do modelo; sem esta classe a conversa ficava presa
    /// na conta, retomada após retomada.
    SemLicenca,
}

/// Classifica o desfecho do turno seguindo a hierarquia e guardas de `C12-13`..`C12-17`.
pub fn classificar(entrada: &EntradaClassificacao<'_>) -> ClassificacaoTurno {
    classificar_em(entrada, OffsetDateTime::now_utc())
}

/// Variante determinística de [`classificar`] com relógio UTC explícito para conversão de
/// janelas de reset relativas (ex.: `"Resets in 4h43m20s."`).
pub fn classificar_em(
    entrada: &EntradaClassificacao<'_>,
    agora_utc: OffsetDateTime,
) -> ClassificacaoTurno {
    if entrada.em_replay {
        return ClassificacaoTurno::Nenhuma;
    }

    let tem_erro_rpc = entrada.erro_rpc_codigo.is_some()
        || entrada
            .erro_rpc_mensagem
            .is_some_and(|m| !m.trim().is_empty());

    if tem_erro_rpc {
        return classificar_com_erro_rpc(entrada, agora_utc);
    }

    // Sem erro estruturado JSON-RPC: sem ferramentas, aceita mensagem canônica isolada da CLI;
    // após ferramentas concluídas, exige aviso com marcador `⚠` e qualificador concreto do
    // provedor (ex.: `Resets in ...`, `Please upgrade your subscription` ou erro no log do turno),
    // mantendo zero falso positivo em prosa (`C12-13.5`, `TC12-08`).
    let canonica = if entrada.ferramentas_concluidas_turno > 0 {
        let Some(c) = mensagem_canonica_apos_ferramentas(
            entrada.texto_turno,
            entrada.fatia_log_turno,
            agora_utc,
        ) else {
            return ClassificacaoTurno::Nenhuma;
        };
        c
    } else {
        let Some(c) = mensagem_canonica_isolada(entrada.texto_turno) else {
            return ClassificacaoTurno::Nenhuma;
        };
        c
    };
    let low = canonica.to_ascii_lowercase();
    let log_low = entrada.fatia_log_turno.to_ascii_lowercase();
    let grupo_txt = extrair_grupo_de_texto(&low);

    if contem_verificacao(&low) || contem_verificacao(&log_low) && low.contains("verify") {
        let url_candidata = extrair_url_candidata(None, Some(canonica), entrada.fatia_log_turno);
        return ClassificacaoTurno::VerificacaoPendente { url_candidata };
    }

    if contem_sem_licenca(&low) {
        return ClassificacaoTurno::SemLicenca;
    }

    if contem_credito_aparte(&low) {
        return ClassificacaoTurno::CreditoAparte {
            modelo: extrair_modelo_de_texto(entrada.fatia_log_turno),
            grupo_nativo: grupo_txt,
        };
    }

    if contem_limite_modelo(&low) {
        let volta_em = extrair_volta_em(None, Some(canonica), entrada.fatia_log_turno, agora_utc);
        return ClassificacaoTurno::LimiteModelo {
            modelo: extrair_modelo_de_texto(entrada.fatia_log_turno),
            volta_em,
            grupo_nativo: grupo_txt,
        };
    }

    if contem_limite_grupo(&low) {
        let combinado = format!("{low}\n{log_low}");
        let volta_em = extrair_volta_em(None, Some(canonica), entrada.fatia_log_turno, agora_utc);
        let (tipo_bruto, janela_bruta) = detectar_janela_limite(&combinado, None);
        let (tipo, janela) =
            inferir_janela_com_volta(tipo_bruto, janela_bruta, volta_em.as_deref(), agora_utc);
        return ClassificacaoTurno::LimiteGrupo {
            tipo,
            janela,
            volta_em,
            modelo_do_erro: extrair_modelo_de_texto(entrada.fatia_log_turno),
            grupo_nativo: grupo_txt,
        };
    }

    ClassificacaoTurno::Nenhuma
}

/// Desfecho do ping periódico de conta (T3 da virada), lido só do log do CLI.
///
/// O ping não manda pedido ao modelo: sobe o agente, faz `initialize` + `session/new`
/// (que carrega o login e pergunta ao fornecedor código, cota e modelos) e fecha. O
/// bloqueio da conta não volta como erro RPC nessa hora, só no log do processo, por isso
/// a classificação aqui olha o log inteiro daquela partida, sem a guarda de texto
/// canônico do turno.
///
/// - `VerificacaoPendente`: `VALIDATION_REQUIRED` / "Verify your account"; a URL candidata
///   sai só de campo nomeado (`validation_url` e afins), nunca do primeiro endereço do log,
///   que costuma ser o da API do fornecedor;
/// - `SemLicenca`: `SUBSCRIPTION_REQUIRED` / "valid license";
/// - `FaltaLogin`: `invalid_grant`, `UNAUTHENTICATED`, "invalid authentication credentials",
///   "couldn't log in" (o "You are not logged into Antigravity" da partida não conta: ele
///   aparece em toda subida, até em conta boa);
/// - `Nenhuma`: nada disso; quem chama decide se a conta respondeu.
pub fn classificar_log_ping(fatia_log: &str) -> ClassificacaoTurno {
    let low = fatia_log.to_ascii_lowercase();
    if contem_verificacao(&low) {
        let url_candidata = extrair_url_nomeada(fatia_log);
        return ClassificacaoTurno::VerificacaoPendente { url_candidata };
    }
    if contem_sem_licenca(&low) {
        return ClassificacaoTurno::SemLicenca;
    }
    if low.contains("invalid_grant")
        || low.contains("unauthenticated")
        || low.contains("invalid authentication credentials")
        || low.contains("couldn't log in")
    {
        return ClassificacaoTurno::FaltaLogin;
    }
    ClassificacaoTurno::Nenhuma
}

/// A URL de verificação de um campo nomeado do log (a última ocorrência: cada chamada do
/// fornecedor devolve um endereço novo e o que vale é o desta partida).
fn extrair_url_nomeada(texto: &str) -> Option<String> {
    let mut achada: Option<String> = None;
    for chave in [
        "\"validation_url\"",
        "\"validationUrl\"",
        "\"verification_url\"",
        "\"verificationUrl\"",
        "validation_url=",
        "validationUrl=",
    ] {
        let mut resto = texto;
        while let Some(pos) = resto.find(chave) {
            if let Some(val) = extrair_valor_chave(&resto[pos..], chave)
                && !val.is_empty()
            {
                achada = Some(val);
            }
            resto = &resto[pos + chave.len()..];
        }
        if achada.is_some() {
            break;
        }
    }
    achada
}

fn classificar_com_erro_rpc(
    entrada: &EntradaClassificacao<'_>,
    agora_utc: OffsetDateTime,
) -> ClassificacaoTurno {
    let msg = entrada.erro_rpc_mensagem.unwrap_or_default();
    let dados_txt = entrada
        .erro_rpc_dados
        .map(Value::to_string)
        .unwrap_or_default();
    let combinado_rpc = format!("{msg}\n{dados_txt}").to_ascii_lowercase();
    let log_low = entrada.fatia_log_turno.to_ascii_lowercase();

    // 1. Verificação pendente (`VALIDATION_REQUIRED` no erro RPC ou corroborado pela
    // fatia do turno atual no log privado, `C12-17`).
    if contem_verificacao(&combinado_rpc)
        || (eh_erro_permissao_ou_verificacao(entrada.erro_rpc_codigo, &combinado_rpc)
            && contem_verificacao(&log_low))
    {
        let url_candidata = extrair_url_candidata(
            entrada.erro_rpc_dados,
            entrada.erro_rpc_mensagem,
            entrada.fatia_log_turno,
        );
        return ClassificacaoTurno::VerificacaoPendente { url_candidata };
    }

    // 1b. Conta sem licença do produto (Antigravity, `SUBSCRIPTION_REQUIRED`): o texto
    // está no erro RPC ou, com erro de permissão, na fatia do turno atual do log privado.
    if contem_sem_licenca(&combinado_rpc)
        || (eh_erro_permissao_ou_verificacao(entrada.erro_rpc_codigo, &combinado_rpc)
            && contem_sem_licenca(&log_low))
    {
        return ClassificacaoTurno::SemLicenca;
    }

    // 2. Falta de login (`-32000 Authentication required`, distinto de `VALIDATION_REQUIRED`, `C12-15.1`).
    if entrada.erro_rpc_codigo == Some(-32000)
        && (combinado_rpc.trim().is_empty()
            || combinado_rpc.contains("authentication required")
            || combinado_rpc.contains("auth_required")
            || combinado_rpc.contains("not authenticated")
            || combinado_rpc.contains("unauthenticated")
            || combinado_rpc.contains("login required"))
    {
        return ClassificacaoTurno::FaltaLogin;
    }

    let modelo_err = extrair_modelo_de_dados(entrada.erro_rpc_dados)
        .or_else(|| extrair_modelo_de_texto(entrada.fatia_log_turno));
    let grupo_err = extrair_grupo_de_dados(entrada.erro_rpc_dados)
        .or_else(|| extrair_grupo_de_texto(&combinado_rpc));

    // 3. Crédito à parte (`PLT-AGT-18`, `C12-16.2`).
    if contem_credito_aparte(&combinado_rpc)
        || (entrada
            .erro_rpc_dados
            .and_then(|d| d.get("kind").and_then(Value::as_str))
            == Some("credito_aparte"))
    {
        return ClassificacaoTurno::CreditoAparte {
            modelo: modelo_err,
            grupo_nativo: grupo_err,
        };
    }

    // 4. Limite restrito a um único modelo (`PLT-AGT-18`, `C12-16.3`).
    let escopo_modelo = entrada
        .erro_rpc_dados
        .and_then(|d| {
            d.get("scope")
                .or_else(|| d.get("escopo"))
                .and_then(Value::as_str)
        })
        .is_some_and(|s| s.eq_ignore_ascii_case("model") || s.eq_ignore_ascii_case("modelo"));
    let tipo_modelo = entrada
        .erro_rpc_dados
        .and_then(|d| {
            d.get("kind")
                .or_else(|| d.get("tipo"))
                .and_then(Value::as_str)
        })
        .is_some_and(|s| {
            s.eq_ignore_ascii_case("limitado_modelo") || s.eq_ignore_ascii_case("model_limit")
        });
    if escopo_modelo || tipo_modelo || contem_limite_modelo(&combinado_rpc) {
        let volta_em = extrair_volta_em(
            entrada.erro_rpc_dados,
            entrada.erro_rpc_mensagem,
            entrada.fatia_log_turno,
            agora_utc,
        );
        return ClassificacaoTurno::LimiteModelo {
            modelo: modelo_err,
            volta_em,
            grupo_nativo: grupo_err,
        };
    }

    // 5. Esgotamento de cota do grupo (`C12-13`).
    if contem_limite_grupo(&combinado_rpc)
        || (entrada.erro_rpc_codigo == Some(429))
        || (combinado_rpc.contains("resource_exhausted"))
    {
        let tudo_low = format!("{combinado_rpc}\n{log_low}");
        let volta_em = extrair_volta_em(
            entrada.erro_rpc_dados,
            entrada.erro_rpc_mensagem,
            entrada.fatia_log_turno,
            agora_utc,
        );
        let (tipo_bruto, janela_bruta) = detectar_janela_limite(&tudo_low, entrada.erro_rpc_dados);
        let (tipo, janela) =
            inferir_janela_com_volta(tipo_bruto, janela_bruta, volta_em.as_deref(), agora_utc);
        return ClassificacaoTurno::LimiteGrupo {
            tipo,
            janela,
            volta_em,
            modelo_do_erro: modelo_err,
            grupo_nativo: grupo_err,
        };
    }

    ClassificacaoTurno::Nenhuma
}

/// Versão restrita de [`mensagem_canonica_isolada`] para turnos que já concluíram ferramentas:
/// a CLI do Antigravity pode bater na cota no meio de um turno (após 1+ chamadas de ferramenta)
/// e encerrar sem erro JSON-RPC emitindo um único pedaço `⚠ Individual quota reached. Please
/// upgrade your subscription to increase your limits. Resets in 134h59m19s.`.
/// Para evitar qualquer falso positivo em prosa ou eco curto de teste (`TC12-08`), exige:
/// 1. mensagem curta isolada iniciada por `⚠`; e
/// 2. prova concreta do provedor (tempo de reset explícito, instrução canônica do provedor ou
///    corroboração na fatia do turno no log privado).
fn mensagem_canonica_apos_ferramentas<'a>(
    texto: &'a str,
    fatia_log: &str,
    agora_utc: OffsetDateTime,
) -> Option<&'a str> {
    let limpo = mensagem_canonica_isolada(texto)?;
    if !limpo.starts_with('⚠') {
        return None;
    }
    let low = limpo.to_ascii_lowercase();
    let tem_reset = procurar_reset_relativo_em_texto(limpo, agora_utc).is_some()
        || procurar_rfc3339_em_texto(limpo).is_some()
        || procurar_reset_claude_em_texto(limpo, agora_utc).is_some();
    let tem_instrucao_provedor = low.contains("please upgrade your subscription")
        || low.contains("switch to gemini models")
        || low.contains("switch to another model")
        || low.contains("verify your account to continue")
        || contem_sem_licenca(&low);
    let tem_corroboracao_log = !fatia_log.trim().is_empty() && {
        let log_low = fatia_log.to_ascii_lowercase();
        log_low.contains("resource_exhausted")
            || log_low.contains("validation_required")
            || log_low.contains("subscription_required")
            || log_low.contains("quota_exceeded")
    };
    if tem_reset || tem_instrucao_provedor || tem_corroboracao_log {
        Some(limpo)
    } else {
        None
    }
}

/// Quando o texto do erro não nomeia a janela (`"5-hour"` vs `"weekly"`), mas traz um `volta_em`
/// além de 6 horas no futuro (ex.: `Resets in 134h59m19s.`), a trava é semanal — jamais 5h.
fn inferir_janela_com_volta(
    tipo: &'static str,
    janela: Option<&'static str>,
    volta_em: Option<&str>,
    agora_utc: OffsetDateTime,
) -> (&'static str, Option<&'static str>) {
    if janela.is_some() || tipo != "limitado" {
        return (tipo, janela);
    }
    let Some(v) = volta_em else {
        return (tipo, janela);
    };
    let Ok(dt) = OffsetDateTime::parse(v, &Rfc3339) else {
        return (tipo, janela);
    };
    if dt.unix_timestamp() - agora_utc.unix_timestamp() > 6 * 3_600 {
        ("limitado_semanal", Some("semanal"))
    } else {
        (tipo, janela)
    }
}

/// Reconhece apenas mensagens canônicas isoladas de sistema da CLI (não prosa conversacional).
fn mensagem_canonica_isolada(texto: &str) -> Option<&str> {
    let limpo = texto.trim();
    // A mensagem de conta sem licença do Antigravity tem ~270 caracteres: só ela,
    // e só começando pelo `⚠` da CLI, ganha um teto maior.
    let teto = if limpo.starts_with('⚠') && contem_sem_licenca(&limpo.to_ascii_lowercase()) {
        480
    } else {
        240
    };
    if limpo.is_empty() || limpo.len() > teto || limpo.contains("\n\n") {
        return None;
    }
    if limpo.starts_with('⚠') {
        return Some(limpo);
    }
    let low = limpo.to_ascii_lowercase();
    let sem_pont = low.trim_end_matches(['.', '!', ' ']);
    let exatas = [
        "verification required",
        "verify your account to continue",
        "individual quota reached",
        "requires usage credits",
        "this model requires usage credits",
        "model requires usage credits",
    ];
    if exatas.contains(&sem_pont) {
        return Some(limpo);
    }
    let prefixos_limite = [
        "5-hour third-party usage limit reached",
        "5-hour usage limit reached",
        "5-hour third-party limit reached",
        "5-hour limit reached",
        "weekly third-party usage limit reached",
        "weekly usage limit reached",
        "weekly third-party limit reached",
        "weekly limit reached",
        "daily third-party usage limit reached",
        "daily usage limit reached",
        "7-day third-party usage limit reached",
        "7-day usage limit reached",
        "third-party usage limit reached",
        "third-party quota reached",
        "third-party quota exceeded",
        "individual quota reached",
        "individual quota exceeded",
        "usage limit reached",
    ];
    if prefixos_limite.iter().any(|p| {
        low.strip_prefix(p).is_some_and(|resto| {
            resto.is_empty()
                || resto.starts_with('.')
                || resto.starts_with('!')
                || resto.starts_with(' ')
                || resto.starts_with('(')
                || resto.starts_with(':')
        })
    }) {
        return Some(limpo);
    }
    None
}

fn eh_erro_permissao_ou_verificacao(codigo: Option<i64>, low: &str) -> bool {
    codigo == Some(403)
        || low.contains("permission_denied")
        || low.contains("403")
        || low.contains("verification")
        || low.contains("validation")
}

fn contem_verificacao(low: &str) -> bool {
    low.contains("validation_required")
        || low.contains("verification required")
        || low.contains("verify your account")
}

fn contem_sem_licenca(low: &str) -> bool {
    low.contains("do not have a valid license")
        || low.contains("does not have a valid license")
        || low.contains("subscription_required")
}

fn contem_credito_aparte(low: &str) -> bool {
    low.contains("requires usage credits")
        || low.contains("usage credits required")
        || low.contains("credits_required")
        || low.contains("credito_aparte")
        || low.contains("ai credit overages")
}

fn contem_limite_modelo(low: &str) -> bool {
    low.contains("limitado_modelo")
        || low.contains("model_quota_exceeded")
        || low.contains("model quota exceeded")
        || low.contains("quota exceeded for model")
        || low.contains("model limit reached")
        || low.contains("single model limit")
        || low.contains("switch to another model")
        || ((low.contains("you've hit your")
            || (low.contains("hit your ") && low.contains(" limit")))
            && (low.contains("fable")
                || low.contains("opus")
                || low.contains("sonnet")
                || low.contains("haiku")
                || low.contains("gemini")
                || low.contains("gpt")
                || low.contains("model")))
}

fn contem_limite_grupo(low: &str) -> bool {
    low.contains("individual quota reached")
        || low.contains("quota reached")
        || low.contains("quota exceeded")
        || low.contains("rate limit")
        || low.contains("rate_limit")
        || low.contains("resource_exhausted")
        || low.contains("limitado_5h")
        || low.contains("limitado_semanal")
        || low.contains("usage limit reached")
        || low.contains("usage limit exceeded")
        || low.contains("third-party usage limit")
        || low.contains("third-party limit reached")
        || low.contains("5-hour limit reached")
        || low.contains("weekly limit reached")
        || low.contains("daily limit reached")
        || low.contains("7-day limit reached")
}

fn detectar_janela_limite(
    low: &str,
    dados: Option<&Value>,
) -> (&'static str, Option<&'static str>) {
    if let Some(w) = dados
        .and_then(|d| {
            d.get("window")
                .or_else(|| d.get("janela"))
                .and_then(Value::as_str)
        })
        .map(str::to_ascii_lowercase)
    {
        if w == "5h" || w == "5-hour" || w == "5_hour" {
            return ("limitado_5h", Some("5h"));
        }
        if w == "weekly" || w == "semanal" || w == "7d" {
            return ("limitado_semanal", Some("semanal"));
        }
    }
    if low.contains("limitado_5h")
        || low.contains("5h")
        || low.contains("5-hour")
        || low.contains("5 hour")
        || low.contains("5_hour")
    {
        return ("limitado_5h", Some("5h"));
    }
    if low.contains("limitado_semanal")
        || low.contains("weekly")
        || low.contains("semanal")
        || low.contains("7-day")
        || low.contains("7 day")
    {
        return ("limitado_semanal", Some("semanal"));
    }
    ("limitado", None)
}

fn extrair_modelo_de_dados(dados: Option<&Value>) -> Option<String> {
    let d = dados?;
    for chave in ["model", "modelo", "modelId", "model_id"] {
        if let Some(s) = d.get(chave).and_then(Value::as_str) {
            let limpo = s.trim();
            if !limpo.is_empty() && limpo.len() <= 128 {
                return Some(limpo.to_owned());
            }
        }
    }
    None
}

fn extrair_grupo_de_dados(dados: Option<&Value>) -> Option<String> {
    let d = dados?;
    for chave in ["quotaGroup", "quota_group", "grupo_cota", "group"] {
        if let Some(s) = d.get(chave).and_then(Value::as_str) {
            let limpo = s.trim();
            if !limpo.is_empty() && limpo.len() <= 128 {
                return Some(limpo.to_owned());
            }
        }
    }
    None
}

fn extrair_modelo_de_texto(texto: &str) -> Option<String> {
    for chave in ["\"model\"", "\"modelo\"", "model="] {
        if let Some(val) = extrair_valor_chave(texto, chave)
            && !val.is_empty()
            && val.len() <= 128
            && !val.contains(' ')
        {
            return Some(val);
        }
    }
    None
}

/// Identifica apelido nativo de grupo de cota mencionado no texto do aviso do provedor
/// (ex.: `"third-party usage limit"`, `"third-party quota"` ou `"switch to gemini models"`).
/// O mapeamento para `grupo_cota` segue declarativo na tabela de agentes (`ConfigGruposCota`).
fn extrair_grupo_de_texto(low: &str) -> Option<String> {
    if low.contains("third-party quota")
        || low.contains("third-party usage limit")
        || low.contains("third-party limit")
        || low.contains("third party quota")
        || low.contains("third party usage limit")
        || low.contains("switch to gemini models")
    {
        return Some("third-party".to_owned());
    }
    None
}

/// Teto de segurança para durações relativas de reset (`30 dias`), evitando overflow ou
/// timestamps incompatíveis com as travas de persistência (`H6`).
const MAX_RESET_RELATIVO_S: i64 = 30 * 86_400;

fn extrair_volta_em(
    dados: Option<&Value>,
    msg: Option<&str>,
    fatia_log: &str,
    agora_utc: OffsetDateTime,
) -> Option<String> {
    if let Some(d) = dados {
        for chave in ["resetsAt", "reset_time", "resetTime", "volta_em"] {
            if let Some(s) = d.get(chave).and_then(Value::as_str)
                && let Some(norm) = normalizar_rfc3339(s)
            {
                return Some(norm);
            }
        }
    }
    if let Some(m) = msg
        && let Some(norm) = procurar_rfc3339_em_texto(m)
    {
        return Some(norm);
    }
    if let Some(norm) = procurar_rfc3339_em_texto(fatia_log) {
        return Some(norm);
    }
    if let Some(m) = msg
        && let Some(norm) = procurar_reset_relativo_em_texto(m, agora_utc)
    {
        return Some(norm);
    }
    if let Some(norm) = procurar_reset_relativo_em_texto(fatia_log, agora_utc) {
        return Some(norm);
    }
    if let Some(m) = msg
        && let Some(norm) = procurar_reset_claude_em_texto(m, agora_utc)
    {
        return Some(norm);
    }
    procurar_reset_claude_em_texto(fatia_log, agora_utc)
}

fn procurar_reset_claude_em_texto(texto: &str, agora_utc: OffsetDateTime) -> Option<String> {
    let low = texto.to_ascii_lowercase();
    let marcador = "resets ";
    let mut inicio = 0usize;
    while let Some(rel) = low.get(inicio..)?.find(marcador) {
        let pos = inicio + rel + marcador.len();
        if let Some(resto_low) = low.get(pos..)
            && !resto_low.starts_with("in ")
            && !resto_low.starts_with("at ")
            && let Some(trecho) = texto.get(pos..)
        {
            let mut fim = trecho
                .find(['\n', '\r', '.', '·', ';'])
                .unwrap_or(trecho.len())
                .min(64);
            while fim > 0 && !trecho.is_char_boundary(fim) {
                fim -= 1;
            }
            if let Some(cand) = trecho.get(..fim)
                && let Some(norm) = crate::uso::parsear_reset_claude(cand, agora_utc)
            {
                return Some(norm);
            }
        }
        inicio = pos;
    }
    None
}

fn procurar_reset_relativo_em_texto(texto: &str, agora_utc: OffsetDateTime) -> Option<String> {
    let low = texto.to_ascii_lowercase();
    for marcador in ["resets in ", "try again in "] {
        let mut inicio = 0usize;
        while let Some(rel) = low.get(inicio..)?.find(marcador) {
            let pos = inicio + rel + marcador.len();
            if let Some(trecho) = low.get(pos..) {
                let mut fim = trecho
                    .find(['\n', '\r', '.', '·', ';', ')'])
                    .unwrap_or(trecho.len())
                    .min(64);
                while fim > 0 && !trecho.is_char_boundary(fim) {
                    fim -= 1;
                }
                if let Some(dur_s) = parsear_duracao_relativa_s(trecho.get(..fim)?) {
                    let ts = agora_utc.unix_timestamp().checked_add(dur_s)?;
                    let dt = OffsetDateTime::from_unix_timestamp(ts).ok()?;
                    return dt.format(&Rfc3339).ok();
                }
            }
            inicio = pos;
        }
    }
    None
}

fn parsear_duracao_relativa_s(trecho: &str) -> Option<i64> {
    let bytes = trecho.as_bytes();
    let mut i = 0usize;
    let mut total_s: i64 = 0;
    let mut achou = false;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if trecho
            .get(i..)
            .is_some_and(|r| r.starts_with("and ") || r.starts_with("and\t"))
        {
            i += 3;
            continue;
        }
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            break;
        }
        let num_ini = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let num: i64 = trecho.get(num_ini..i)?.parse().ok()?;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let uni_ini = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unidade = trecho.get(uni_ini..i)?;
        let fator: i64 = match unidade {
            "d" | "day" | "days" => 86_400,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            _ => break,
        };
        let parcela = num.checked_mul(fator)?;
        total_s = total_s.checked_add(parcela)?;
        if total_s > MAX_RESET_RELATIVO_S {
            return None;
        }
        achou = true;
    }

    if achou && total_s > 0 {
        Some(total_s)
    } else {
        None
    }
}

fn normalizar_rfc3339(s: &str) -> Option<String> {
    let limpo = s
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'));
    let dt = OffsetDateTime::parse(limpo, &Rfc3339).ok()?;
    let utc = dt.to_offset(time::UtcOffset::UTC);
    utc.format(&Rfc3339).ok()
}

fn procurar_rfc3339_em_texto(texto: &str) -> Option<String> {
    // Busca padrões iniciando em "20" seguidos de AAAA-MM-DDTHH:MM:SS...
    let bytes = texto.as_bytes();
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if bytes[i] == b'2'
            && bytes[i + 1] == b'0'
            && bytes[i + 4] == b'-'
            && bytes[i + 7] == b'-'
            && (bytes[i + 10] == b'T' || bytes[i + 10] == b't')
            && bytes[i + 13] == b':'
            && bytes[i + 16] == b':'
        {
            let mut fim = i + 19;
            while fim < bytes.len()
                && (bytes[fim].is_ascii_alphanumeric()
                    || matches!(bytes[fim], b'.' | b':' | b'+' | b'-'))
            {
                fim += 1;
            }
            if let Some(trecho) = texto.get(i..fim)
                && let Some(norm) = normalizar_rfc3339(trecho)
            {
                return Some(norm);
            }
            i = fim;
        } else {
            i += 1;
        }
    }
    None
}

/// Extrai uma URL candidata de verificação dos dados RPC, mensagem ou fatia do turno do log.
/// Inclui também esquemas hostis (`http://`, `javascript:`, `//host`) quando rotulados como
/// `validation_url` para que o validador `C10-14` os recuse explicitamente com aviso (`TC12-07`).
fn extrair_url_candidata(
    dados: Option<&Value>,
    msg: Option<&str>,
    fatia_log: &str,
) -> Option<String> {
    if let Some(d) = dados {
        for chave in [
            "validation_url",
            "validationUrl",
            "verification_url",
            "verificationUrl",
            "url",
        ] {
            if let Some(s) = d.get(chave).and_then(Value::as_str) {
                let limpo = s.trim();
                if !limpo.is_empty() {
                    return Some(limpo.to_owned());
                }
            }
        }
    }
    for fonte in [fatia_log, msg.unwrap_or_default()] {
        for chave in [
            "\"validation_url\"",
            "\"validationUrl\"",
            "\"verification_url\"",
            "\"verificationUrl\"",
            "validation_url=",
            "validationUrl=",
            "verification_url=",
            "verificationUrl=",
        ] {
            if let Some(val) = extrair_valor_chave(fonte, chave)
                && !val.is_empty()
            {
                return Some(val);
            }
        }
        if let Some(u) = extrair_primeira_url_http(fonte) {
            return Some(u);
        }
    }
    None
}

fn extrair_valor_chave(texto: &str, chave: &str) -> Option<String> {
    let pos = texto.find(chave)?;
    let mut resto = texto.get(pos + chave.len()..)?.trim_start();
    if let Some(r) = resto.strip_prefix(':') {
        resto = r.trim_start();
    }
    if let Some(apos_aspas) = resto.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = apos_aspas.chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(out);
            }
            if c == '\\' {
                match chars.next() {
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                        }
                    }
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(outro) => out.push(outro),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return None;
    }
    let fim = resto
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ')'))
        .unwrap_or(resto.len());
    let val = resto.get(..fim)?.trim();
    (!val.is_empty()).then(|| val.to_owned())
}

fn extrair_primeira_url_http(texto: &str) -> Option<String> {
    let idx = match (texto.find("https://"), texto.find("http://")) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    let resto = texto.get(idx..)?;
    let fim = resto
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '}' | ']' | ')'))
        .unwrap_or(resto.len());
    let cand = resto.get(..fim)?.trim_end_matches(['.', ',', ';']);
    (!cand.is_empty()).then(|| cand.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use serde_json::json;

    #[test]
    fn ping_le_so_o_log_e_separa_verificacao_licenca_login_e_boa() {
        // Conta barrada: a URL vem do campo nomeado (a última, a desta partida), não da API.
        let log = "I1213 10:00:01 You are not logged into Antigravity\n\
                   I1213 10:00:05 POST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist\n\
                   E1213 10:00:06 403 VALIDATION_REQUIRED {\"validation_url\": \"https://accounts.google.com/a?plt=VELHO\"}\n\
                   E1213 10:00:07 403 VALIDATION_REQUIRED {\"validation_url\": \"https://accounts.google.com/a?plt=NOVO\"}\n";
        let ClassificacaoTurno::VerificacaoPendente { url_candidata } = classificar_log_ping(log)
        else {
            panic!("conta barrada tem que sair como verificação");
        };
        let url = url_candidata.unwrap_or_default();
        assert!(url.ends_with("plt=NOVO"), "fica o link desta partida");
        assert!(url.starts_with("https://accounts.google.com/"));

        // Barrada sem campo nomeado: sem URL (nunca o endereço da API).
        let so_msg = "POST https://daily-cloudcode-pa.googleapis.com/v1internal:x\nVerify your account to continue";
        assert_eq!(
            classificar_log_ping(so_msg),
            ClassificacaoTurno::VerificacaoPendente {
                url_candidata: None
            }
        );

        assert_eq!(
            classificar_log_ping("403 PERMISSION_DENIED SUBSCRIPTION_REQUIRED (#3501)"),
            ClassificacaoTurno::SemLicenca
        );
        assert_eq!(
            classificar_log_ping("oauth2: invalid_grant \"Token has been expired or revoked.\""),
            ClassificacaoTurno::FaltaLogin
        );
        // O "não logado" da partida aparece até em conta boa.
        assert_eq!(
            classificar_log_ping(
                "You are not logged into Antigravity\nPOST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist 200"
            ),
            ClassificacaoTurno::Nenhuma
        );
    }

    #[test]
    fn tc12_08_zero_falso_positivo_em_replay_e_prosa_e_com_ferramentas() {
        // 1. Replay nunca classifica.
        let r = classificar(&EntradaClassificacao {
            em_replay: true,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: "⚠ Verification Required",
            fatia_log_turno: "403 VALIDATION_REQUIRED https://accounts.google.com/v",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r, ClassificacaoTurno::Nenhuma);

        // 2. Prosa conversacional citando todas as frases de erro nunca classifica.
        let prosa = "No log da CLI aparecem \"⚠ Individual quota reached\", \"⚠ Verification Required\" e \"requires usage credits\" quando há bloqueio.";
        let r2 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: prosa,
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r2, ClassificacaoTurno::Nenhuma);

        // 3. Mesmo frase curta após ferramenta concluída sem erro RPC não classifica.
        let r3 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: "⚠ Individual quota reached",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 1,
        });
        assert_eq!(r3, ClassificacaoTurno::Nenhuma);
    }

    #[test]
    fn classifica_limites_credito_verificacao_e_falta_login() {
        // 1. Verificação via mensagem canônica + fatia do log.
        let v = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: "\n⚠ Verification Required\n",
            fatia_log_turno: r#"403 PERMISSION_DENIED VALIDATION_REQUIRED {"validation_url": "https://accounts.google.com/verify?continue=https%3A%2F%2Fantigravity.google%2Fok"}"#,
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(
            v,
            ClassificacaoTurno::VerificacaoPendente {
                url_candidata: Some(
                    "https://accounts.google.com/verify?continue=https%3A%2F%2Fantigravity.google%2Fok"
                        .into()
                )
            }
        );

        // 2. -32000 Authentication required -> FaltaLogin (distinto de VerificacaoPendente).
        let fl = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(-32000),
            erro_rpc_mensagem: Some("Authentication required"),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(fl, ClassificacaoTurno::FaltaLogin);

        // 3. Crédito à parte.
        let ca = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(-32002),
            erro_rpc_mensagem: Some("This model requires usage credits"),
            erro_rpc_dados: Some(&json!({"model": "claude-opus-4-6"})),
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(
            ca,
            ClassificacaoTurno::CreditoAparte {
                modelo: Some("claude-opus-4-6".into()),
                grupo_nativo: None,
            }
        );

        // 4. Limite de modelo único.
        let lm = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(429),
            erro_rpc_mensagem: Some("Quota exceeded for model claude-sonnet-4-6"),
            erro_rpc_dados: Some(
                &json!({"scope": "model", "model": "claude-sonnet-4-6", "resetsAt": "2026-12-08T21:29:58Z"}),
            ),
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(
            lm,
            ClassificacaoTurno::LimiteModelo {
                modelo: Some("claude-sonnet-4-6".into()),
                volta_em: Some("2026-12-08T21:29:58Z".into()),
                grupo_nativo: None,
            }
        );

        // 5. Limite de grupo 5h com resetsAt.
        let lg = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(429),
            erro_rpc_mensagem: Some(
                "Individual quota reached (5h window) resets at 2026-12-02T07:00:00Z",
            ),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(
            lg,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_5h",
                janela: Some("5h"),
                volta_em: Some("2026-12-02T07:00:00Z".into()),
                modelo_do_erro: None,
                grupo_nativo: None,
            }
        );
    }

    #[test]
    fn classifica_limite_5h_third_party_com_reset_relativo_e_variantes() {
        let agora = OffsetDateTime::parse("2026-12-09T17:51:00Z", &Rfc3339).unwrap();

        // 1. Mensagem real com ⚠, janela 5-hour, third-party e Resets in relativo (4h43m20s = 17000s).
        for texto in [
            "⚠ 5-hour third-party usage limit reached. Switch to Gemini models or wait for your limit to reset. Resets in 4h43m20s.",
            "⚠️ 5-hour third-party usage limit reached. Switch to Gemini models or wait for your limit to reset. Resets in 4h43m20s.",
            "5-hour third-party usage limit reached. Switch to Gemini models or wait for your limit to reset. Resets in 4h43m20s.",
        ] {
            let r = classificar_em(
                &EntradaClassificacao {
                    em_replay: false,
                    erro_rpc_codigo: None,
                    erro_rpc_mensagem: None,
                    erro_rpc_dados: None,
                    texto_turno: texto,
                    fatia_log_turno: "",
                    ferramentas_concluidas_turno: 0,
                },
                agora,
            );
            assert_eq!(
                r,
                ClassificacaoTurno::LimiteGrupo {
                    tipo: "limitado_5h",
                    janela: Some("5h"),
                    volta_em: Some("2026-12-09T22:34:20Z".into()),
                    modelo_do_erro: None,
                    grupo_nativo: Some("third-party".into()),
                },
                "falhou para: {texto}"
            );
        }

        // 2. Variante 5-hour genérica (sem third-party): grupo_nativo fica None (resolve pelo modelo).
        let r_gen = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "⚠ 5-hour usage limit reached. Resets in 4h43m20s.",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 0,
            },
            agora,
        );
        assert_eq!(
            r_gen,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_5h",
                janela: Some("5h"),
                volta_em: Some("2026-12-09T22:34:20Z".into()),
                modelo_do_erro: None,
                grupo_nativo: None,
            }
        );

        // 3. Variante weekly third-party com dias + horas.
        let r_sem = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "⚠ Weekly third-party usage limit reached. Switch to Gemini models or wait for your limit to reset. Resets in 2d3h.",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 0,
            },
            agora,
        );
        assert_eq!(
            r_sem,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_semanal",
                janela: Some("semanal"),
                volta_em: Some("2026-12-11T20:51:00Z".into()),
                modelo_do_erro: None,
                grupo_nativo: Some("third-party".into()),
            }
        );

        // 4. Erro RPC com "try again in 15 minutes" e dica third-party.
        let r_rpc = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: Some(429),
                erro_rpc_mensagem: Some(
                    "5-hour third-party usage limit reached. Try again in 15 minutes.",
                ),
                erro_rpc_dados: None,
                texto_turno: "",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 0,
            },
            agora,
        );
        assert_eq!(
            r_rpc,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_5h",
                janela: Some("5h"),
                volta_em: Some("2026-12-09T18:06:00Z".into()),
                modelo_do_erro: None,
                grupo_nativo: Some("third-party".into()),
            }
        );

        // 5. Duração relativa acima do teto de segurança (30d) retorna volta_em = None sem panic.
        let r_teto = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "⚠ 5-hour usage limit reached. Resets in 999d.",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 0,
            },
            agora,
        );
        assert_eq!(
            r_teto,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_5h",
                janela: Some("5h"),
                volta_em: None,
                modelo_do_erro: None,
                grupo_nativo: None,
            }
        );

        // 6. Prosa mencionando o erro ou texto genérico de "Limit reached" não dispara falso positivo.
        for falso in [
            "O aviso ⚠ 5-hour third-party usage limit reached apareceu no log.",
            "Limit reached: dropping trace event",
        ] {
            let r_neg = classificar_em(
                &EntradaClassificacao {
                    em_replay: false,
                    erro_rpc_codigo: None,
                    erro_rpc_mensagem: None,
                    erro_rpc_dados: None,
                    texto_turno: falso,
                    fatia_log_turno: "",
                    ferramentas_concluidas_turno: 0,
                },
                agora,
            );
            assert_eq!(
                r_neg,
                ClassificacaoTurno::Nenhuma,
                "falso positivo: {falso}"
            );
        }
    }

    /// Orquestrador (13/12/2026): conta do Antigravity sem licença.
    #[test]
    fn classifica_conta_sem_licenca_do_antigravity() {
        const MSG: &str = "You do not have a valid license of this product. Please contact your administrator to request a license. If you are not an enterprise user and believe you are receiving this message as an error, please try using the latest version and logging in again. (#3501)";
        const LOG: &str = r#"E1213 05:40:46.028372 errorreport.go:282] PERMISSION_DENIED (code 403): You do not have a valid license of this product. {"reason": "SUBSCRIPTION_REQUIRED", "domain": "cloudaicompanion.googleapis.com"}"#;

        // 1. Erro RPC com a mensagem do fornecedor.
        let r = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(403),
            erro_rpc_mensagem: Some(MSG),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r, ClassificacaoTurno::SemLicenca);

        // 2. Erro RPC genérico de permissão, com o motivo só na fatia do turno no log.
        let r2 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(-32603),
            erro_rpc_mensagem: Some("PERMISSION_DENIED"),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: LOG,
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r2, ClassificacaoTurno::SemLicenca);

        // 3. Aviso canônico da CLI no texto do turno (~270 caracteres, começa com ⚠).
        let aviso = format!("⚠ {MSG}");
        assert!(aviso.len() > 240, "o aviso real passa do teto comum de 240");
        let r3 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: &aviso,
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r3, ClassificacaoTurno::SemLicenca);

        // 4. Prosa do modelo citando o erro não classifica (sem ⚠ e sem erro RPC).
        let prosa = format!("Vi no log: \"{MSG}\". Vou conferir a conta.");
        let r4 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: None,
            erro_rpc_mensagem: None,
            erro_rpc_dados: None,
            texto_turno: &prosa,
            fatia_log_turno: LOG,
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r4, ClassificacaoTurno::Nenhuma);

        // 5. Replay nunca classifica.
        let r5 = classificar(&EntradaClassificacao {
            em_replay: true,
            erro_rpc_codigo: Some(403),
            erro_rpc_mensagem: Some(MSG),
            erro_rpc_dados: None,
            texto_turno: &aviso,
            fatia_log_turno: LOG,
            ferramentas_concluidas_turno: 0,
        });
        assert_eq!(r5, ClassificacaoTurno::Nenhuma);

        // 6. Verificação pendente continua na frente (403 VALIDATION_REQUIRED não é licença).
        let r6 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(403),
            erro_rpc_mensagem: Some("PERMISSION_DENIED VALIDATION_REQUIRED"),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert!(matches!(r6, ClassificacaoTurno::VerificacaoPendente { .. }));

        // 7. Erro de permissão sem o motivo de licença em lugar nenhum não vira licença.
        let r7 = classificar(&EntradaClassificacao {
            em_replay: false,
            erro_rpc_codigo: Some(403),
            erro_rpc_mensagem: Some("PERMISSION_DENIED"),
            erro_rpc_dados: None,
            texto_turno: "",
            fatia_log_turno: "",
            ferramentas_concluidas_turno: 0,
        });
        assert_ne!(r7, ClassificacaoTurno::SemLicenca);
    }

    #[test]
    fn extrai_volta_em_fable_resets_data_e_hora_utc() {
        let agora = time::Date::from_calendar_date(2026, time::Month::December, 18)
            .unwrap()
            .with_hms(13, 16, 0)
            .unwrap()
            .assume_utc();
        let msg = "Internal error: You've hit your Fable limit · resets Dec 19, 11pm (UTC). Switch to another model, or manage usage credits at https://claude.ai/settings/usage?from=cc_cli_limit_message, to continue.";
        let res = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: Some(-32603),
                erro_rpc_mensagem: Some(msg),
                erro_rpc_dados: None,
                texto_turno: "",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 0,
            },
            agora,
        );
        match res {
            ClassificacaoTurno::LimiteModelo { volta_em, .. } => {
                assert_eq!(volta_em.as_deref(), Some("2026-12-19T23:00:00Z"));
            }
            outro => panic!("esperado LimiteModelo, veio {outro:?}"),
        }
    }

    #[test]
    fn classifica_individual_quota_reached_apos_ferramentas_com_reset_semanal() {
        let agora = OffsetDateTime::parse("2026-12-31T15:27:00Z", &Rfc3339).unwrap();

        // Caso real de produção (#105739, 31/12/2026): após 2 ferramentas concluídas no mesmo turno,
        // Antigravity emitiu aviso de cota semanal sem erro JSON-RPC e encerrou o turno.
        let r = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "\n⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 134h59m19s.\n",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 2,
            },
            agora,
        );
        assert_eq!(
            r,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado_semanal",
                janela: Some("semanal"),
                volta_em: Some("2027-01-06T06:26:19Z".into()),
                modelo_do_erro: None,
                grupo_nativo: None,
            }
        );

        // Reset curto (<= 6h) após ferramentas continua com janela desconhecida ("limitado"),
        // sem promover falsamente para semanal.
        let r_curto = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "⚠ Individual quota reached. Resets in 2h30m.",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 1,
            },
            agora,
        );
        assert_eq!(
            r_curto,
            ClassificacaoTurno::LimiteGrupo {
                tipo: "limitado",
                janela: None,
                volta_em: Some("2026-12-31T17:57:00Z".into()),
                modelo_do_erro: None,
                grupo_nativo: None,
            }
        );

        // Prosa do modelo citando o texto inteiro após ferramentas NÃO pode disparar falso positivo.
        let r_prosa = classificar_em(
            &EntradaClassificacao {
                em_replay: false,
                erro_rpc_codigo: None,
                erro_rpc_mensagem: None,
                erro_rpc_dados: None,
                texto_turno: "Encontrei a mensagem \"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 134h59m19s.\" nos logs.",
                fatia_log_turno: "",
                ferramentas_concluidas_turno: 2,
            },
            agora,
        );
        assert_eq!(r_prosa, ClassificacaoTurno::Nenhuma);
    }
}
