//! Passagem de bastão da conversa mãe (Fatia R — resiliência da delegação).
//!
//! Regra do produto: quando uma conversa que orquestrou e delegou dá erro, o trabalho dos
//! delegados **nunca** para. Este módulo junta o que a `regras` (reabrir/suceder), a `equipe`
//! (volta dos retornos, fila de trocas) e a retomada usam em comum:
//!
//! 1. classificação de erro definitivo da conversa (`erro_permanente_de_chat`,
//!    `erro_de_conta_chat`, `limite_eh_definitivo`, `motivo_inviavel`);
//! 2. rastreio da sucessão em `conversas.ultimo_checkpoint` (`recuperadaDeId` /
//!    `substituidaPorId`, JSON, sem migração) e `seguir_sucessora_ativa`;
//! 3. mapa vivo das delegações da mãe antiga, para a sucessora não re-delegar o que já roda;
//! 4. migração transacional dos vínculos (`trocas`, `conversas.mae_id`, `duvidas`, `entregas`,
//!    `agendados`, `retomadas`, `itens`, `sessoes_antes`), que nunca toca estado nem execução
//!    dos filhos;
//! 5. teto anti-laço da auto-retomada de delegado (contador + janela + teto total) guardado em
//!    `trocas.fila_dados.retomada`, sem migração.
//!
//! Texto vindo de conversas e trocas é dado, nunca ordem: o mapa e os retornos entram na
//! sucessora dentro de um bloco marcado como dado.

use std::collections::HashSet;

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Row, SqliteConnection, SqlitePool};

/// Tipos de troca que formam a delegação viva de uma conversa.
pub const TIPOS_DELEGACAO_VIVA: &[&str] =
    &["subchat", "repasse", "consulta", "mensagem", "revisao"];
/// Tipos de troca cuja resposta final volta para quem chamou.
pub const TIPOS_COM_VOLTA: &[&str] = &["subchat", "consulta", "repasse", "mensagem"];
/// Estados de troca em andamento (o delegado ainda trabalha ou espera vaga).
pub const ESTADOS_TROCA_EM_ANDAMENTO: &[&str] = &["aberta", "enfileirada", "entregue", "abrindo"];
/// Saltos máximos ao seguir a cadeia `substituidaPorId` (proteção contra ciclo).
pub const MAX_SALTOS_SUCESSORA: usize = 8;
/// Teto de passagens de bastão automáticas numa cadeia dentro de [`JANELA_BASTAO_MS`].
pub const MAX_BASTOES_JANELA: usize = 3;
pub const JANELA_BASTAO_MS: i64 = 24 * 3_600_000;
/// Teto anti-laço da auto-retomada de delegado: tentativas por janela, janela, teto total e
/// espera mínima entre tentativas.
pub const TETO_RETOMADA_DELEGADO: i64 = 3;
pub const JANELA_TETO_DELEGADO_MS: i64 = 6 * 3_600_000;
pub const TETO_TOTAL_RETOMADA_DELEGADO: i64 = 6;
pub const COOLDOWN_RETOMADA_DELEGADO_MS: i64 = 10 * 60_000;
/// Retornos guardados ficam recuperáveis por 7 dias (não somem depois de 1 h).
pub const JANELA_RETORNOS_MS: i64 = 7 * 86_400_000;
/// Espera entre tentativas de entregar um retorno guardado quando a mãe segue inviável.
pub const BACKOFF_RETORNO_MS: i64 = 5 * 60_000;
/// Teto de tentativas de entregar um retorno guardado (com a espera, ~1 h): esgotado, vira
/// `precisa_acao` em vez de tentar até o fim da janela de 7 dias.
pub const MAX_TENTATIVAS_RETORNO: i64 = 12;
pub const MAX_RETORNOS_EMBUTIDOS: usize = 20;
pub const TETO_TEXTO_RETORNO: usize = 6_000;
pub const TETO_CONTEXTO_SUCESSORA: usize = 24_000;

// ── Classificação de erro ──────────────────────────────────────────────────────────────────
//
// Padrões ancorados: substring genérica ("not found", "402") casava erro transitório de
// ferramenta ("getaddrinfo ENOTFOUND", "porta 4021"). Na dúvida é transitório: o teto
// anti-laço da retomada já limita.

/// Frases que, sozinhas, dizem que a mesma sessão não continua.
const PADROES_PERMANENTE: &[&str] = &[
    "402 payment required",
    "payment required",
    "past due",
    "billing_error",
    "billing error",
    "credit balance is too low",
    "credit balance too low",
    "out of credits",
    "out of usage credits",
    "insufficient_quota",
    "sessao-nao-encontrada",
    "no conversation found with session id",
    "prompt is too long",
    "context_length_exceeded",
    "context length exceeded",
    "exceeds the context window",
    "maximum context length",
    "input is too long",
    "conversa na lixeira",
];

/// "não encontrada" só é definitivo quando fala da sessão/conversa do agente ou do modelo dela
/// (legado achado 5: "model … not found" a mesma sessão não supera).
const SUJEITOS_SUMIDOS: &[&str] = &[
    "session",
    "sessão",
    "sessao",
    "conversation",
    "conversa",
    "model ",
    "modelo ",
];
const SUMIDO: &[&str] = &[
    "not found",
    "não encontrada",
    "nao encontrada",
    "não encontrado",
    "nao encontrado",
    "não existe mais",
    "nao existe mais",
];

const PADROES_CONTA: &[&str] = &[
    "unauthorized",
    "unauthenticated",
    "invalid api key",
    "invalid_api_key",
    "authentication_error",
    "authentication failed",
    "verification required",
    "verification_required",
    "validation_required",
    "not logged in",
    "oauth token has expired",
    "please run /login",
    "falta conectar a conta",
];

/// Código HTTP isolado (sem dígito colado antes nem depois): "401" sim, "4013"/"14010" não.
fn tem_codigo_http(l: &str, codigo: &str) -> bool {
    l.match_indices(codigo).any(|(i, _)| {
        let antes = l[..i].chars().next_back();
        let depois = l[i + codigo.len()..].chars().next();
        antes.is_none_or(|c| !c.is_ascii_digit()) && depois.is_none_or(|c| !c.is_ascii_digit())
    })
}

/// Erro que a mesma sessão não supera: contexto estourado, sessão sumida, crédito/cobrança.
pub fn erro_permanente_de_chat(texto: &str) -> bool {
    let l = texto.to_lowercase();
    if l.trim().is_empty() {
        return false;
    }
    PADROES_PERMANENTE.iter().any(|p| l.contains(p))
        || (SUJEITOS_SUMIDOS.iter().any(|s| l.contains(s)) && SUMIDO.iter().any(|p| l.contains(p)))
        || (tem_codigo_http(&l, "402") && (l.contains("credit") || l.contains("balance")))
}

/// Começo da recusa de passagem de bastão automática bloqueada (sucessora caiu de novo pelo
/// mesmo erro, ou retomada do pedido esgotada): quem chama marca esgotada e avisa, e os
/// retornos ficam `respondida` para o clique da pessoa.
pub const PREFIXO_BASTAO_BLOQUEADO: &str = "Passagem de bastão automática bloqueada:";

/// A recusa é o bloqueio de [`PREFIXO_BASTAO_BLOQUEADO`]?
pub fn bastao_bloqueado(mensagem: &str) -> bool {
    mensagem.starts_with(PREFIXO_BASTAO_BLOQUEADO)
}

///  (legado): o tipo do erro que derrubou a mãe, para ver se a sucessora caiu de
/// novo pelo mesmo (crédito, contexto, modelo sumido, sessão sumida, conta). Fora desses, o
/// texto normalizado (até 80 caracteres).
pub fn tipo_do_motivo_bastao(texto: &str) -> String {
    let l = texto.to_lowercase();
    let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
    if l.is_empty() {
        return String::new();
    }
    let tem = |ps: &[&str]| ps.iter().any(|p| l.contains(p));
    if tem(&["claude subscription", "payment is past due", "past due"]) {
        return "assinatura".to_owned();
    }
    if tem(&[
        "credit balance",
        "out of credits",
        "out of usage credits",
        "payment required",
        "billing",
        "insufficient_quota",
    ]) || (tem_codigo_http(&l, "402") && tem(&["credit", "balance"]))
    {
        return "credito".to_owned();
    }
    if tem(&[
        "prompt is too long",
        "context_length_exceeded",
        "context length exceeded",
        "exceeds the context window",
        "maximum context length",
        "input is too long",
    ]) {
        return "contexto".to_owned();
    }
    if tem(&["model ", "modelo "]) && tem(SUMIDO) {
        return "modelo_sumido".to_owned();
    }
    if erro_permanente_de_chat(&l) {
        return "sessao_sumida".to_owned();
    }
    if erro_de_conta_chat(&l) {
        return "conta".to_owned();
    }
    cortar_chars(&l, 80, false)
}

/// Os dois motivos são o mesmo erro (mesmo tipo, os dois não vazios)?
pub fn mesmo_motivo_bastao(a: &str, b: &str) -> bool {
    let (x, y) = (tipo_do_motivo_bastao(a), tipo_do_motivo_bastao(b));
    !x.is_empty() && x == y
}

/// Erro da conta (login vencido, chave inválida): repetir na mesma conta não resolve.
pub fn erro_de_conta_chat(texto: &str) -> bool {
    let l = texto.to_lowercase();
    if l.trim().is_empty() {
        return false;
    }
    // 403/"forbidden" sozinho é de proxy, WAF ou ferramenta (passageiro): só é da conta com
    // contexto de credencial junto, e nunca quando o texto aponta proxy/WAF/limite.
    let proibido = tem_codigo_http(&l, "403") || l.contains("forbidden");
    let de_conta = CONTEXTO_CONTA.iter().any(|p| l.contains(p));
    let de_rede = CONTEXTO_REDE.iter().any(|p| l.contains(p));
    PADROES_CONTA.iter().any(|p| l.contains(p))
        || tem_codigo_http(&l, "401")
        || (proibido && de_conta && !de_rede)
        || (l.contains("o login da conta") && l.contains("venceu"))
}

/// Contexto que faz um 403 ser da conta (credencial, permissão da organização/chave).
const CONTEXTO_CONTA: &[&str] = &[
    "api key",
    "api_key",
    "apikey",
    "oauth",
    "token",
    "credential",
    "account",
    "organization",
    "permission_error",
    "conta",
    "login",
];
/// Contexto que faz um 403 ser da rede/intermediário (passageiro).
const CONTEXTO_REDE: &[&str] = &[
    "proxy",
    "waf",
    "cloudflare",
    "gateway",
    "firewall",
    "rate",
    "captcha",
];

/// `conversas.limite` lido: JSON `{tipo, texto}` (forma do legado e da tela) ou texto cru
/// (a retomada gravava o erro de conta cru até a R-res-1), que conta como `tipo = "conta"` sem
/// `definitivo`. `definitivo` vem da classificação feita no texto inteiro, antes do corte (ver
/// [`limite_de_erro`] e [`limite_de_conta`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimiteLido {
    pub tipo: String,
    pub texto: String,
    pub definitivo: Option<bool>,
}

pub fn ler_limite_bruto(limite: &str) -> Option<LimiteLido> {
    let l = limite.trim();
    if l.is_empty() {
        return None;
    }
    if l.starts_with('{') {
        if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(l) {
            let tipo = m
                .get("tipo")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let texto = m
                .get("texto")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !tipo.is_empty() {
                return Some(LimiteLido {
                    tipo,
                    texto,
                    definitivo: m.get("definitivo").and_then(Value::as_bool),
                });
            }
        }
        return None;
    }
    Some(LimiteLido {
        tipo: "conta".to_owned(),
        texto: l.to_owned(),
        definitivo: None,
    })
}

/// Começo fixo do `conversas.limite` de erro explícito gravado pelo núcleo (ordem de chaves
/// fixa, para o SQL reconhecer com `LIKE`).
pub const PREFIXO_LIMITE_ERRO: &str = "{\"tipo\":\"erro\",";

/// `{"tipo":"erro","texto":"...","volta":null,"janela":null,"definitivo":bool}`: a forma do
/// legado (webhook `erro`) com a classificação feita no texto **inteiro**, antes de cortar
/// em 300 caracteres (o padrão pode estar depois do corte).
pub fn limite_de_erro(texto: &str) -> String {
    let definitivo = erro_permanente_de_chat(texto) || erro_de_conta_chat(texto);
    format!(
        "{PREFIXO_LIMITE_ERRO}\"texto\":{},\"volta\":null,\"janela\":null,\"definitivo\":{definitivo}}}",
        Value::from(cortar_chars(texto, 300, true))
    )
}

/// Começo fixo do `conversas.limite` de erro de conta gravado pelo núcleo (R-res-1).
pub const PREFIXO_LIMITE_CONTA: &str = "{\"tipo\":\"conta\",";

/// Erro de conta que esperar não resolve: cobrança, assinatura, crédito, chave, login (nada
/// de `volta`). Limite de uso (429, "usage limit", "overloaded") não é: volta sozinho.
pub fn conta_sem_volta(texto: &str) -> bool {
    erro_permanente_de_chat(texto) || erro_de_conta_chat(texto)
}

/// R-res-1: `{"tipo":"conta","texto":"...","volta":null,"janela":null,"definitivo":bool}`,
/// a forma do legado (`{tipo:'conta'}`, que a tela já lê) para o erro de conta que a retomada
/// grava na queda. `definitivo` ([`conta_sem_volta`]) é classificado no texto inteiro, antes do
/// corte em 300 caracteres. O texto cru de antes continua lido como `tipo = "conta"` sem
/// `definitivo` ([`ler_limite_bruto`]).
pub fn limite_de_conta(texto: &str) -> String {
    let definitivo = conta_sem_volta(texto);
    format!(
        "{PREFIXO_LIMITE_CONTA}\"texto\":{},\"volta\":null,\"janela\":null,\"definitivo\":{definitivo}}}",
        Value::from(cortar_chars(texto, 300, true))
    )
}

/// A pessoa falou depois da parada: o limite antigo foi superado.
pub fn limite_superado(parou_em: Option<i64>, pessoa_em: Option<i64>) -> bool {
    matches!((parou_em, pessoa_em), (Some(p), Some(q)) if q > p)
}

/// Limite que impede a conversa de continuar (crédito acabado, erro permanente ou de conta,
/// erro de conta sem volta).
pub fn limite_eh_definitivo(limite: &str, parou_em: Option<i64>, pessoa_em: Option<i64>) -> bool {
    if limite_superado(parou_em, pessoa_em) {
        return false;
    }
    match ler_limite_bruto(limite) {
        Some(l) if l.tipo == "credito" => true,
        // R-res-2: erro de conta sem volta gravado pelo núcleo (R-res-1). O texto cru antigo
        // (`definitivo` ausente) e o limite de uso seguem esperando, como antes.
        Some(l) if l.tipo == "conta" => l.definitivo == Some(true),
        Some(l) if l.tipo == "erro" => l
            .definitivo
            .unwrap_or_else(|| erro_permanente_de_chat(&l.texto) || erro_de_conta_chat(&l.texto)),
        _ => false,
    }
}

/// Limite de erro explícito (qualquer `tipo = "erro"`, `"credito"` ou `"interrompido"`) ainda
/// não superado: a conversa **não** está esperando em paz pelos colegas.
pub fn limite_eh_erro_explicito(
    limite: &str,
    parou_em: Option<i64>,
    pessoa_em: Option<i64>,
) -> Option<LimiteLido> {
    if limite_superado(parou_em, pessoa_em) {
        return None;
    }
    ler_limite_bruto(limite)
        .filter(|l| matches!(l.tipo.as_str(), "erro" | "credito" | "interrompido"))
}

// ── Vida da conversa e sucessão ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VidaConversa {
    pub id: i64,
    pub email: String,
    pub estado: String,
    pub situacao: String,
    pub sessao: Option<String>,
    pub limite: String,
    pub parou_em: Option<i64>,
    pub pessoa_em: Option<i64>,
    pub ultimo_checkpoint: String,
    pub mae_id: Option<i64>,
}

impl VidaConversa {
    pub fn tem_sessao(&self) -> bool {
        self.sessao.as_deref().is_some_and(|s| !s.trim().is_empty())
    }
}

const SQL_VIDA: &str = "SELECT id, email, estado, situacao, sessao, limite, parou_em, pessoa_em, \
                        ultimo_checkpoint, mae_id FROM conversas WHERE id = ? AND email = ?";

fn linha_vida(r: &sqlx::sqlite::SqliteRow) -> Result<VidaConversa, Recusa> {
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    Ok(VidaConversa {
        id: r.try_get("id").map_err(e)?,
        email: r.try_get("email").map_err(e)?,
        estado: r.try_get("estado").map_err(e)?,
        situacao: r.try_get("situacao").map_err(e)?,
        sessao: r.try_get("sessao").map_err(e)?,
        limite: r.try_get("limite").map_err(e)?,
        parou_em: r.try_get("parou_em").map_err(e)?,
        pessoa_em: r.try_get("pessoa_em").map_err(e)?,
        ultimo_checkpoint: r.try_get("ultimo_checkpoint").map_err(e)?,
        mae_id: r.try_get("mae_id").map_err(e)?,
    })
}

/// Lê a conversa **do dono** (`email`): id de outra pessoa é tratado como inexistente.
pub async fn ler_vida(
    pool: &SqlitePool,
    email: &str,
    id: i64,
) -> Result<Option<VidaConversa>, Recusa> {
    sqlx::query(SQL_VIDA)
        .bind(id)
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .map(|r| linha_vida(&r))
        .transpose()
}

/// Por que a conversa não pode receber retorno agora (`None` = pode).
pub fn motivo_inviavel(v: &VidaConversa) -> Option<String> {
    if v.estado == "arquivada" {
        return Some("conversa mãe arquivada".to_owned());
    }
    if v.estado != "nascendo" && !v.tem_sessao() {
        return Some("conversa mãe sem sessão".to_owned());
    }
    if limite_eh_definitivo(&v.limite, v.parou_em, v.pessoa_em) {
        let txt = ler_limite_bruto(&v.limite)
            .map(|l| l.texto)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "erro permanente na conversa mãe".to_owned());
        return Some(cortar_chars(&txt, 220, true));
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointBastao {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recuperada_de_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub substituida_por_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

fn objeto_json(texto: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(texto.trim()) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn id_positivo(v: Option<&Value>) -> Option<i64> {
    v.and_then(Value::as_i64).filter(|n| *n > 0)
}

/// Lê o checkpoint de sucessão (ignora id não positivo e JSON torto).
pub fn ler_checkpoint_bastao(json: &str) -> Option<CheckpointBastao> {
    if json.trim().is_empty() {
        return None;
    }
    let m = objeto_json(json);
    let cp = CheckpointBastao {
        recuperada_de_id: id_positivo(m.get("recuperadaDeId")),
        substituida_por_id: id_positivo(m.get("substituidaPorId")),
        em: m.get("em").and_then(Value::as_i64),
        motivo: m
            .get("motivo")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    };
    (cp != CheckpointBastao::default()).then_some(cp)
}

/// Junta o patch ao checkpoint atual, preservando chaves que não são do bastão.
pub fn gravar_checkpoint_bastao(atual: &str, patch: &CheckpointBastao) -> String {
    let mut base = objeto_json(atual);
    if let Some(v) = patch.recuperada_de_id {
        base.insert("recuperadaDeId".to_owned(), Value::from(v));
    }
    if let Some(v) = patch.substituida_por_id {
        base.insert("substituidaPorId".to_owned(), Value::from(v));
    }
    if let Some(v) = patch.em {
        base.insert("em".to_owned(), Value::from(v));
    }
    if let Some(ref v) = patch.motivo {
        base.insert("motivo".to_owned(), Value::from(cortar_chars(v, 180, true)));
    }
    Value::Object(base).to_string()
}

/// Segue `substituidaPorId` a partir de `conversa_id` até a primeira conversa não arquivada
/// (ou a última da cadeia). Ciclo e cadeia longa param em [`MAX_SALTOS_SUCESSORA`].
pub async fn seguir_sucessora_ativa(
    pool: &SqlitePool,
    email: &str,
    conversa_id: i64,
) -> Result<Option<VidaConversa>, Recusa> {
    let mut vistas: HashSet<i64> = HashSet::new();
    let mut atual = conversa_id;
    let mut ultima: Option<VidaConversa> = None;
    for _ in 0..=MAX_SALTOS_SUCESSORA {
        if !vistas.insert(atual) {
            break;
        }
        let Some(v) = ler_vida(pool, email, atual).await? else {
            break;
        };
        let prox = if v.estado == "arquivada" {
            match ler_checkpoint_bastao(&v.ultimo_checkpoint).and_then(|c| c.substituida_por_id) {
                Some(p) => Some(p),
                None => continua_por_sessao(pool, &v).await?,
            }
        } else {
            None
        };
        ultima = Some(v);
        match prox {
            Some(p) if !vistas.contains(&p) => atual = p,
            _ => break,
        }
    }
    Ok(ultima)
}

///  (legado, defesa em profundidade): arquivada sem `substituidaPorId` (ex.: troca
/// de agente gravada antes do ponteiro) segue para a conversa ativa do mesmo dono que guarda a
/// sessão dela em `sessoes_antes` (a mais recente).
async fn continua_por_sessao(pool: &SqlitePool, v: &VidaConversa) -> Result<Option<i64>, Recusa> {
    let Some(sessao) = v.sessao.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    sqlx::query_scalar(
        "SELECT id FROM conversas WHERE email = ? AND estado <> 'arquivada' AND id <> ? \
         AND CASE WHEN json_valid(sessoes_antes) \
           THEN EXISTS (SELECT 1 FROM json_each(sessoes_antes) WHERE value = ?) ELSE 0 END \
         ORDER BY atualizado_em DESC, id DESC LIMIT 1",
    )
    .bind(&v.email)
    .bind(v.id)
    .bind(sessao)
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao seguir a sessão da arquivada: {e}")))
}

/// Quantas passagens de bastão a cadeia que termina em `conversa_id` teve dentro de
/// [`JANELA_BASTAO_MS`] (segue `recuperadaDeId` para trás). Teto anti-laço do bastão.
pub async fn bastoes_recentes(
    pool: &SqlitePool,
    email: &str,
    conversa_id: i64,
    agora: i64,
) -> Result<usize, Recusa> {
    let mut n = 0usize;
    let mut vistas: HashSet<i64> = HashSet::new();
    let mut atual = conversa_id;
    while n <= MAX_SALTOS_SUCESSORA && vistas.insert(atual) {
        let Some(v) = ler_vida(pool, email, atual).await? else {
            break;
        };
        let Some(cp) = ler_checkpoint_bastao(&v.ultimo_checkpoint) else {
            break;
        };
        let (Some(ant), Some(em)) = (cp.recuperada_de_id, cp.em) else {
            break;
        };
        if agora.saturating_sub(em) >= JANELA_BASTAO_MS {
            break;
        }
        n += 1;
        atual = ant;
    }
    Ok(n)
}

// ── Reserva atômica da passagem de bastão (posse no banco, não em memória) ─────────────────

/// Quanto vale uma reserva de bastão sem conclusão (processo caiu entre reservar e gravar).
pub const VALIDADE_RESERVA_BASTAO_MS: i64 = 10 * 60_000;
const CHAVE_RESERVA: &str = "bastaoReserva";

fn token_reserva(agora: i64) -> String {
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let sal = std::collections::hash_map::RandomState::new().hash_one((agora, n));
    format!("{agora}-{n}-{sal:016x}")
}

/// Reserva lida do checkpoint: `(token, em)`.
pub fn ler_reserva_bastao(checkpoint: &str) -> Option<(String, i64)> {
    let m = objeto_json(checkpoint);
    let r = m.get(CHAVE_RESERVA)?;
    Some((r.get("token")?.as_str()?.to_owned(), r.get("em")?.as_i64()?))
}

fn sem_chaves(checkpoint: &str, chaves: &[&str]) -> String {
    let mut m = objeto_json(checkpoint);
    for c in chaves {
        m.remove(*c);
    }
    if m.is_empty() {
        String::new()
    } else {
        Value::Object(m).to_string()
    }
}

/// Tira só a reserva (a abertura pendente fica para a próxima tentativa reusar).
fn sem_reserva(checkpoint: &str) -> String {
    sem_chaves(checkpoint, &[CHAVE_RESERVA])
}

/// Tira a reserva e a abertura pendente (a passagem foi gravada).
fn sem_marcas_de_passagem(checkpoint: &str) -> String {
    sem_chaves(checkpoint, &[CHAVE_RESERVA, CHAVE_ABERTURA])
}

const CHAVE_ABERTURA: &str = "bastaoAberta";
/// Quanto tempo uma sucessora já aberta (e não gravada) pode ser reusada.
pub const VALIDADE_ABERTURA_PENDENTE_MS: i64 = 24 * 3_600_000;

/// Sucessora já aberta no motor cuja gravação (transação da migração) falhou: a próxima
/// tentativa reusa esta sessão em vez de abrir outra (`ultimo_checkpoint.bastaoAberta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AberturaPendente {
    pub sessao: String,
    pub agente: String,
    pub modelo: String,
    pub titulo: String,
    pub cwd: String,
    /// Retornos embutidos no texto com que esta sucessora foi aberta.
    pub retornos: Vec<i64>,
    pub em: i64,
}

/// Abertura pendente ainda válida em `agora`.
pub fn ler_abertura_pendente(checkpoint: &str, agora: i64) -> Option<AberturaPendente> {
    let v = objeto_json(checkpoint).remove(CHAVE_ABERTURA)?;
    let a: AberturaPendente = serde_json::from_value(v).ok()?;
    (!a.sessao.trim().is_empty() && agora.saturating_sub(a.em) < VALIDADE_ABERTURA_PENDENTE_MS)
        .then_some(a)
}

/// Guarda a sucessora aberta **antes** da transação da migração, só se a reserva ainda for
/// nossa (CAS sobre o checkpoint lido). `false` = a reserva não é mais nossa.
pub async fn gravar_abertura_pendente(
    pool: &SqlitePool,
    email: &str,
    antiga_id: i64,
    token: &str,
    abertura: &AberturaPendente,
) -> Result<bool, Recusa> {
    let Some(v) = ler_vida(pool, email, antiga_id).await? else {
        return Ok(false);
    };
    if ler_reserva_bastao(&v.ultimo_checkpoint).is_none_or(|(t, _)| t != token) {
        return Ok(false);
    }
    let mut base = objeto_json(&v.ultimo_checkpoint);
    base.insert(
        CHAVE_ABERTURA.to_owned(),
        serde_json::to_value(abertura)
            .map_err(|e| Recusa::erro_interno(format!("abertura pendente: {e}")))?,
    );
    let n = sqlx::query(
        "UPDATE conversas SET ultimo_checkpoint = ? \
         WHERE id = ? AND email = ? AND ultimo_checkpoint = ?",
    )
    .bind(Value::Object(base).to_string())
    .bind(antiga_id)
    .bind(email)
    .bind(&v.ultimo_checkpoint)
    .execute(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao guardar a sucessora aberta: {e}")))?
    .rows_affected();
    Ok(n == 1)
}

/// Resultado de [`reservar_bastao`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservaBastao {
    /// Esta chamada é dona da passagem: só ela abre sucessora.
    Minha(String),
    /// A mãe já foi substituída (arquivada com `substituidaPorId`).
    JaSubstituida(i64),
    /// Outra passagem (deste ou de outro processo) está em andamento.
    EmAndamento,
}

/// Toma a posse da passagem de bastão de `antiga_id` com um UPDATE condicional sobre o
/// `ultimo_checkpoint` lido (compare-and-swap; `rows_affected` conferido). Feito **antes** de
/// abrir a sucessora: duas passagens concorrentes para a mesma mãe nunca abrem duas.
pub async fn reservar_bastao(
    pool: &SqlitePool,
    email: &str,
    antiga_id: i64,
    agora: i64,
) -> Result<ReservaBastao, Recusa> {
    let Some(v) = ler_vida(pool, email, antiga_id).await? else {
        return Err(Recusa::nao_encontrado("Conversa mãe não encontrada."));
    };
    if let Some(suc) =
        ler_checkpoint_bastao(&v.ultimo_checkpoint).and_then(|c| c.substituida_por_id)
    {
        return Ok(ReservaBastao::JaSubstituida(suc));
    }
    if let Some((_, em)) = ler_reserva_bastao(&v.ultimo_checkpoint)
        && agora.saturating_sub(em) < VALIDADE_RESERVA_BASTAO_MS
    {
        return Ok(ReservaBastao::EmAndamento);
    }
    let token = token_reserva(agora);
    let mut base = objeto_json(&v.ultimo_checkpoint);
    base.insert(
        CHAVE_RESERVA.to_owned(),
        serde_json::json!({ "token": token, "em": agora }),
    );
    let feito = sqlx::query(
        "UPDATE conversas SET ultimo_checkpoint = ? \
         WHERE id = ? AND email = ? AND ultimo_checkpoint = ?",
    )
    .bind(Value::Object(base).to_string())
    .bind(antiga_id)
    .bind(email)
    .bind(&v.ultimo_checkpoint)
    .execute(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao reservar a passagem de bastão: {e}")))?
    .rows_affected();
    Ok(if feito == 1 {
        ReservaBastao::Minha(token)
    } else {
        ReservaBastao::EmAndamento
    })
}

/// Solta a reserva (abertura ou gravação da sucessora falhou). Só remove se o token ainda for
/// o nosso, e mantém a abertura pendente (`bastaoAberta`) para a próxima tentativa reusar. Só
/// roda com reserva [`ReservaBastao::Minha`]: nunca no caminho `JaSubstituida` nem
/// `EmAndamento` (não há reserva nossa a soltar).
pub async fn liberar_reserva_bastao(
    pool: &SqlitePool,
    email: &str,
    antiga_id: i64,
    token: &str,
) -> Result<(), Recusa> {
    let Some(v) = ler_vida(pool, email, antiga_id).await? else {
        return Ok(());
    };
    if ler_reserva_bastao(&v.ultimo_checkpoint).is_none_or(|(t, _)| t != token) {
        return Ok(());
    }
    sqlx::query(
        "UPDATE conversas SET ultimo_checkpoint = ? \
         WHERE id = ? AND email = ? AND ultimo_checkpoint = ?",
    )
    .bind(sem_reserva(&v.ultimo_checkpoint))
    .bind(antiga_id)
    .bind(email)
    .bind(&v.ultimo_checkpoint)
    .execute(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao soltar a reserva do bastão: {e}")))?;
    Ok(())
}

// ── Teto anti-laço da auto-retomada de delegado (trocas.fila_dados.retomada) ───────────────

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetomadaTrocaMeta {
    #[serde(default)]
    pub tentativas: i64,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub primeira_em: i64,
    #[serde(default)]
    pub ultima_em: i64,
    /// `"retomada"` ou `"esgotada"` (terminal para o automático; só a pessoa retoma).
    #[serde(default)]
    pub estado: String,
    #[serde(default)]
    pub ultimo_erro: String,
}

pub fn ler_retomada_troca(fila_dados: &str) -> Option<RetomadaTrocaMeta> {
    if !fila_dados.contains("\"retomada\"") {
        return None;
    }
    let m = objeto_json(fila_dados);
    serde_json::from_value::<RetomadaTrocaMeta>(m.get("retomada")?.clone()).ok()
}

pub fn gravar_retomada_troca(fila_dados: &str, meta: &RetomadaTrocaMeta) -> String {
    let mut base = objeto_json(fila_dados);
    let mut m = meta.clone();
    m.ultimo_erro = cortar_chars(&m.ultimo_erro, 220, true);
    base.insert(
        "retomada".to_owned(),
        serde_json::to_value(&m).unwrap_or(Value::Null),
    );
    Value::Object(base).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoTetoDelegado {
    /// Retoma agora; grava `meta` antes de mandar.
    Retomar {
        tentativa: i64,
        meta: RetomadaTrocaMeta,
    },
    /// Ainda no intervalo entre tentativas (ou já esgotada): não faz nada.
    Esperar,
    /// Bateu o teto: grava `meta` (estado `esgotada`), avisa a mãe e não retoma mais sozinho.
    Esgotar { meta: RetomadaTrocaMeta },
}

/// Decide a auto-retomada de um delegado que parou por erro transitório. Teto por janela
/// ([`TETO_RETOMADA_DELEGADO`] em [`JANELA_TETO_DELEGADO_MS`]), teto total
/// ([`TETO_TOTAL_RETOMADA_DELEGADO`]) e espera mínima ([`COOLDOWN_RETOMADA_DELEGADO_MS`]).
pub fn decidir_retomada_delegado(
    atual: Option<&RetomadaTrocaMeta>,
    agora: i64,
    erro: &str,
) -> DecisaoTetoDelegado {
    if atual.is_some_and(|m| m.estado == "esgotada") {
        return DecisaoTetoDelegado::Esperar;
    }
    if let Some(m) = atual
        && m.total > 0
        && agora.saturating_sub(m.ultima_em) < COOLDOWN_RETOMADA_DELEGADO_MS
    {
        return DecisaoTetoDelegado::Esperar;
    }
    let total = atual.map_or(0, |m| m.total);
    let (tentativas, primeira_em) = match atual {
        Some(m) if agora.saturating_sub(m.primeira_em) < JANELA_TETO_DELEGADO_MS => {
            (m.tentativas, m.primeira_em)
        }
        _ => (0, agora),
    };
    if tentativas >= TETO_RETOMADA_DELEGADO || total >= TETO_TOTAL_RETOMADA_DELEGADO {
        return DecisaoTetoDelegado::Esgotar {
            meta: RetomadaTrocaMeta {
                tentativas,
                total,
                primeira_em,
                ultima_em: agora,
                estado: "esgotada".to_owned(),
                ultimo_erro: erro.to_owned(),
            },
        };
    }
    DecisaoTetoDelegado::Retomar {
        tentativa: tentativas + 1,
        meta: RetomadaTrocaMeta {
            tentativas: tentativas + 1,
            total: total + 1,
            primeira_em,
            ultima_em: agora,
            estado: "retomada".to_owned(),
            ultimo_erro: erro.to_owned(),
        },
    }
}

/// Texto mandado ao delegado retomado (marca própria, sem refazer o que já está feito).
pub fn texto_da_retomada_delegado(
    troca_id: i64,
    tipo: &str,
    assunto: &str,
    tentativa: i64,
    detalhe: &str,
) -> String {
    let rot = if tipo == "subchat" { "sub chat" } else { tipo };
    let assunto_txt = if assunto.trim().is_empty() {
        String::new()
    } else {
        format!(" · \"{}\"", cortar_chars(assunto.trim(), 80, true))
    };
    format!(
        "[RETOMADA AUTOMÁTICA DE DELEGADO {tentativa}/{TETO_RETOMADA_DELEGADO} · {rot} #{troca_id}]\n\
         Esta conversa delegada{assunto_txt} parou antes de devolver a resposta (erro transitório: {}). \
         Releia os arquivos e o estado atual, continue de onde parou sem refazer o que já foi concluído \
         e devolva o resultado a quem te chamou. Esta retomada é do app, não uma nova aprovação humana \
         para deploy, gasto ou envio externo.",
        cortar_chars(
            detalhe
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .as_str(),
            140,
            true
        )
    )
}

// ── Mapa vivo das delegações ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinhaTrocaMapa {
    pub id: i64,
    pub tipo: String,
    pub estado: String,
    pub assunto: String,
    pub mensagem: String,
    pub resposta: String,
    pub destino_conversa_id: Option<i64>,
    pub quem: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetornoPendente {
    pub troca_id: i64,
    /// : a conversa de onde o retorno veio (cabeçalho e `de_conversa`).
    pub conversa_id: Option<i64>,
    pub tipo: String,
    pub quem: String,
    pub assunto: String,
    pub resposta: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapaDelegacoes {
    pub texto: String,
    pub ativas: usize,
    pub na_fila: usize,
    pub respondidas: usize,
    pub devolvidas: usize,
    pub com_erro: usize,
    pub retornos: Vec<RetornoPendente>,
}

fn sem_marcas(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut resto = s;
    while let Some(ini) = resto.find('[') {
        let (antes, depois) = resto.split_at(ini);
        out.push_str(antes);
        let fecha = depois.find(']');
        let eh_marca = depois
            .get(1..)
            .is_some_and(|d| d.to_lowercase().starts_with("orquestrador"));
        match (eh_marca, fecha) {
            (true, Some(f)) => resto = depois.get(f + 1..).unwrap_or(""),
            _ => {
                out.push('[');
                resto = depois.get(1..).unwrap_or("");
            }
        }
    }
    out.push_str(resto);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rotulo_tipo(tipo: &str) -> &str {
    if tipo == "subchat" { "sub chat" } else { tipo }
}

/// Monta o mapa vivo (puro, testável) a partir das trocas originadas na conversa antiga.
pub fn texto_do_mapa(conversa_id: i64, linhas: &[LinhaTrocaMapa]) -> MapaDelegacoes {
    let mut mapa = MapaDelegacoes::default();
    if linhas.is_empty() {
        return mapa;
    }
    let mut andamento = Vec::new();
    let mut fila = Vec::new();
    let mut prontas = Vec::new();
    let mut devolvidas = Vec::new();
    let mut erros = Vec::new();
    for tr in linhas {
        let base = if tr.assunto.trim().is_empty() {
            &tr.mensagem
        } else {
            &tr.assunto
        };
        let assunto = cortar_chars(&sem_marcas(base), 90, true);
        let refc = tr
            .destino_conversa_id
            .map_or_else(|| "sem conversa".to_owned(), |c| format!("conversa #{c}"));
        let cab = format!(
            "- Troca #{} ({}) · {} ({refc}) · \"{assunto}\"",
            tr.id,
            rotulo_tipo(&tr.tipo),
            tr.quem
        );
        match tr.estado.as_str() {
            "enfileirada" => fila.push(format!("{cab} · aguardando vaga")),
            "aberta" | "entregue" | "abrindo" => andamento.push(format!("{cab} · trabalhando")),
            "respondida" => {
                if mapa.retornos.len() < MAX_RETORNOS_EMBUTIDOS {
                    mapa.retornos.push(RetornoPendente {
                        troca_id: tr.id,
                        conversa_id: tr.destino_conversa_id,
                        tipo: tr.tipo.clone(),
                        quem: tr.quem.clone(),
                        assunto: tr.assunto.clone(),
                        resposta: tr.resposta.clone(),
                    });
                }
                prontas.push(format!("{cab} · retorno pronto, entregue abaixo"));
            }
            "devolvida" => devolvidas.push(format!(
                "{cab} · {}",
                cortar_chars(&sem_marcas(&tr.resposta), 200, true)
            )),
            "erro" | "bloqueada" => erros.push(format!(
                "{cab} · {}: {}",
                tr.estado,
                cortar_chars(&sem_marcas(&tr.resposta), 160, true)
            )),
            _ => {}
        }
    }
    mapa.ativas = andamento.len();
    mapa.na_fila = fila.len();
    mapa.respondidas = prontas.len();
    mapa.devolvidas = devolvidas.len();
    mapa.com_erro = erros.len();
    let mut blocos = vec![format!(
        "[Mapa vivo das delegações vindas da conversa #{conversa_id}]"
    )];
    for (titulo, lista) in [
        ("Em andamento (seguem trabalhando)", &andamento),
        ("Na fila (aguardando vaga)", &fila),
        ("Retornos prontos aguardando consolidação", &prontas),
        ("Já devolvidas antes da passagem", &devolvidas),
        ("Com erro ou bloqueadas", &erros),
    ] {
        if !lista.is_empty() {
            blocos.push(format!("{titulo} ({}):\n{}", lista.len(), lista.join("\n")));
        }
    }
    if mapa.ativas > 0 || mapa.na_fila > 0 {
        blocos.push(
            "Não re-delegue nem reabra o que está em andamento ou na fila: esses colegas seguem \
             rodando e o retorno deles chega sozinho nesta conversa."
                .to_owned(),
        );
    }
    mapa.texto = blocos.join("\n\n");
    mapa
}

/// O slug de um rótulo `@slug` (o nome de uma conversa de funcionário); `None` para os outros.
pub fn slug_do_rotulo(rotulo: &str) -> Option<String> {
    rotulo
        .strip_prefix('@')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// : os `retornos[]` do `de_conversa` do bastão, um por retorno do bloco de
/// [`texto_dos_retornos`], na mesma ordem (a das trocas, já cortada em
/// [`MAX_RETORNOS_EMBUTIDOS`] pelo [`texto_do_mapa`]).
pub fn retornos_de_conversa(retornos: &[RetornoPendente]) -> Vec<crate::trocas::RetornoDeConversa> {
    retornos
        .iter()
        .map(|r| crate::trocas::RetornoDeConversa {
            conversa_id: r.conversa_id,
            troca: r.troca_id,
            tipo: r.tipo.clone(),
            funcionario_slug: slug_do_rotulo(&r.quem),
        })
        .collect()
}

/// Bloco com os retornos guardados, para a sucessora consolidar.
pub fn texto_dos_retornos(retornos: &[RetornoPendente]) -> String {
    if retornos.is_empty() {
        return String::new();
    }
    let blocos: Vec<String> = retornos
        .iter()
        .map(|r| {
            let assunto = if r.assunto.trim().is_empty() {
                String::new()
            } else {
                format!(" ({})", cortar_chars(r.assunto.trim(), 80, true))
            };
            //  C5: cada retorno chega cercado, com a regra.
            crate::cerca::montar(
                &format!(
                    "[RETORNO de {}{} · {} #{}{assunto}]",
                    r.quem,
                    // : a conversa de onde o retorno veio, como no dreno.
                    r.conversa_id
                        .map(|c| format!(" · conversa #{c}"))
                        .unwrap_or_default(),
                    rotulo_tipo(&r.tipo),
                    r.troca_id
                ),
                &r.quem,
                &cortar_chars(
                    if r.resposta.trim().is_empty() {
                        "(sem texto)"
                    } else {
                        r.resposta.trim()
                    },
                    TETO_TEXTO_RETORNO,
                    true,
                ),
                "",
            )
        })
        .collect();
    format!(
        "Retornos dos colegas guardados enquanto a conversa anterior estava com erro (consolidados):\n\n{}",
        blocos.join("\n\n---\n\n")
    )
}

/// Lê as trocas originadas em `conversa_id` e monta o mapa vivo (funciona em pool ou tx).
pub async fn montar_mapa_delegacoes(
    conn: &mut SqliteConnection,
    email: &str,
    conversa_id: i64,
) -> Result<MapaDelegacoes, Recusa> {
    let ph = vec!["?"; TIPOS_DELEGACAO_VIVA.len()].join(", ");
    let sql = format!(
        "SELECT t.id, t.tipo, t.estado, t.assunto, t.mensagem, t.resposta, t.destino_conversa_id, \
         f.slug AS slug, c.titulo AS dest_titulo \
         FROM trocas t \
         LEFT JOIN funcionarios f ON f.id = t.destino_funcionario_id \
         LEFT JOIN conversas c ON c.id = t.destino_conversa_id AND c.email = t.email \
         WHERE t.origem_conversa_id = ? AND t.email = ? AND t.tipo IN ({ph}) \
         ORDER BY t.id ASC LIMIT 60"
    );
    let mut q = sqlx::query(&sql).bind(conversa_id).bind(email);
    for t in TIPOS_DELEGACAO_VIVA {
        q = q.bind(*t);
    }
    let rows = q
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler delegações da mãe: {e}")))?;
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    let mut linhas = Vec::with_capacity(rows.len());
    for r in rows {
        let slug: Option<String> = r.try_get("slug").map_err(e)?;
        let dest_titulo: Option<String> = r.try_get("dest_titulo").map_err(e)?;
        let destino_conversa_id: Option<i64> = r.try_get("destino_conversa_id").map_err(e)?;
        let quem = match (slug, dest_titulo) {
            (Some(s), _) if !s.is_empty() => format!("@{s}"),
            (_, Some(t)) if !t.trim().is_empty() => {
                format!("\"{}\"", cortar_chars(t.trim(), 50, true))
            }
            _ => destino_conversa_id
                .map_or_else(|| "sub chat".to_owned(), |c| format!("conversa #{c}")),
        };
        linhas.push(LinhaTrocaMapa {
            id: r.try_get("id").map_err(e)?,
            tipo: r.try_get("tipo").map_err(e)?,
            estado: r.try_get("estado").map_err(e)?,
            assunto: r.try_get("assunto").map_err(e)?,
            mensagem: r.try_get("mensagem").map_err(e)?,
            resposta: r.try_get("resposta").map_err(e)?,
            destino_conversa_id,
            quem,
        });
    }
    Ok(texto_do_mapa(conversa_id, &linhas))
}

// ── Pedido e resultado da passagem de bastão ───────────────────────────────────────────────

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PedidoBastao {
    pub motivo: String,
    /// A pessoa pediu continuar em conversa nova (`novaConversa: true`): ignora o teto
    /// automático, mas não vale como aprovação humana de nada.
    pub solicitada_pela_pessoa: bool,
    pub texto_extra: String,
    pub item_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoBastao {
    pub sucessora_id: i64,
    pub recuperada_de_id: i64,
    pub ja_substituida: bool,
    pub retornos_entregues: Vec<i64>,
    pub delegados_ativos: usize,
}

/// Última tentativa de entregar um retorno guardado (`trocas.fila_dados.bastao.ultimaEm`).
pub fn ler_tentativa_bastao(fila_dados: &str) -> Option<i64> {
    if !fila_dados.contains("\"bastao\"") {
        return None;
    }
    objeto_json(fila_dados)
        .get("bastao")
        .and_then(|b| b.get("ultimaEm"))
        .and_then(Value::as_i64)
}

pub fn gravar_tentativa_bastao(fila_dados: &str, agora: i64, erro: &str) -> String {
    let mut base = objeto_json(fila_dados);
    let tentativas = tentativas_retorno(fila_dados) + 1;
    let estado = if tentativas >= MAX_TENTATIVAS_RETORNO && !erro.trim().is_empty() {
        "esgotada"
    } else {
        "guardada"
    };
    base.insert(
        "bastao".to_owned(),
        serde_json::json!({
            "tentativas": tentativas,
            "ultimaEm": agora,
            "ultimoErro": cortar_chars(erro, 220, true),
            "estado": estado,
        }),
    );
    Value::Object(base).to_string()
}

/// Tentativas de entrega já feitas deste retorno guardado (`fila_dados.bastao.tentativas`).
pub fn tentativas_retorno(fila_dados: &str) -> i64 {
    objeto_json(fila_dados)
        .get("bastao")
        .and_then(|b| b.get("tentativas"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// Retorno que falhou [`MAX_TENTATIVAS_RETORNO`] vezes: o dreno não tenta mais; a tela mostra
/// `precisa_acao` (a troca segue `respondida`, com a resposta, e a continuação em conversa
/// nova pela pessoa ainda a leva).
pub fn retorno_esgotado(fila_dados: &str) -> bool {
    fila_dados.contains("\"esgotada\"")
        && objeto_json(fila_dados)
            .get("bastao")
            .and_then(|b| b.get("estado"))
            .and_then(Value::as_str)
            == Some("esgotada")
}

/// Fatia R (R-WIRE): começo da recusa passageira do despachante quando não há um nó só para
/// abrir a conversa (zero ou vários candidatos do dono). Nada escolhe por ela: o retorno fica
/// guardado (conta no teto) e a tela mostra `precisa_acao` com este motivo.
pub const ERRO_ESCOLHA_SERVIDOR: &str = "escolha o servidor";

/// Retorno guardado cuja última tentativa parou por falta de nó único
/// ([`ERRO_ESCOLHA_SERVIDOR`]): a pessoa precisa escolher, mesmo antes do teto.
pub fn retorno_pede_servidor(fila_dados: &str) -> bool {
    fila_dados.contains(ERRO_ESCOLHA_SERVIDOR)
        && objeto_json(fila_dados)
            .get("bastao")
            .and_then(|b| b.get("ultimoErro"))
            .and_then(Value::as_str)
            .is_some_and(|e| e.starts_with(ERRO_ESCOLHA_SERVIDOR))
}

// ── Migração dos vínculos na sucessão ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResumoMigracao {
    pub trocas_origem: u64,
    pub trocas_destino: u64,
    pub filhas: u64,
    pub duvidas: u64,
    pub entregas: u64,
    pub agendados: u64,
    pub retomadas: u64,
    pub itens: u64,
    pub retornos_consolidados: u64,
}

#[derive(Debug, Clone)]
pub struct OpcoesMigracao<'a> {
    pub email: &'a str,
    pub antiga_id: i64,
    pub nova_id: i64,
    pub agora: i64,
    pub motivo: &'a str,
    /// Trocas `respondida` cujo texto já foi embutido na abertura da sucessora.
    pub retornos_embutidos: &'a [i64],
    /// Migra também itens `decidido`/`entregando` e o último `entregue` (a `regras` já migra
    /// os irmãos dela no `reabrir_destino`, então passa `false`).
    pub migrar_itens: bool,
    pub arquivar_antiga: bool,
    /// Token de [`reservar_bastao`]: a migração só grava se a antiga ainda tiver esta reserva
    /// e nenhuma sucessora (uma única sucessora por mãe, garantida dentro da transação).
    pub reserva: Option<&'a str>,
}

async fn exec<'q>(
    conn: &mut SqliteConnection,
    q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    oque: &str,
) -> Result<u64, Recusa> {
    q.execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| Recusa::erro_interno(format!("Falha ao migrar {oque} na sucessão: {e}")))
}

/// Migra, dentro da transação do chamador, tudo o que pendia da conversa antiga para a
/// sucessora. Nunca muda estado, sessão nem execução de filho: só o ponteiro de volta.
pub async fn migrar_vinculos_mae_em_tx(
    conn: &mut SqliteConnection,
    op: &OpcoesMigracao<'_>,
) -> Result<ResumoMigracao, Recusa> {
    let (email, antiga, nova, t) = (op.email, op.antiga_id, op.nova_id, op.agora);
    let mut r = ResumoMigracao::default();
    if antiga == nova {
        return Ok(r);
    }

    // 0) Posse, dentro da transação: a antiga é do dono, não tem sucessora gravada e, com
    //    reserva, segue reservada por nós. Uma única sucessora por mãe, garantida por dado.
    let cp: Option<String> =
        sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ? AND email = ?")
            .bind(antiga)
            .bind(email)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("Falha ao conferir a reserva do bastão: {e}"))
            })?;
    let Some(cp) = cp else {
        return Err(Recusa::nao_encontrado("Conversa antiga não encontrada."));
    };
    let ja = ler_checkpoint_bastao(&cp).and_then(|c| c.substituida_por_id);
    let nossa = op
        .reserva
        .is_none_or(|token| ler_reserva_bastao(&cp).is_some_and(|(t, _)| t == token));
    if ja.is_some_and(|j| j != nova) || !nossa {
        return Err(Recusa::conflito(
            "Outra passagem de bastão desta conversa já gravou uma sucessora.",
        ));
    }

    // 1) Trocas originadas na antiga (todas: histórico + vivas) passam a voltar pra sucessora.
    r.trocas_origem = exec(
        conn,
        sqlx::query(
            "UPDATE trocas SET origem_conversa_id = ?, atualizado_em = ? \
             WHERE email = ? AND origem_conversa_id = ?",
        )
        .bind(nova)
        .bind(t)
        .bind(email)
        .bind(antiga),
        "trocas de origem",
    )
    .await?;

    // 2) Se a antiga também era destino de troca ainda em andamento, quem espera passa a
    //    esperar a sucessora.
    r.trocas_destino = exec(
        conn,
        sqlx::query(
            "UPDATE trocas SET destino_conversa_id = ?, atualizado_em = ? \
             WHERE email = ? AND destino_conversa_id = ? \
               AND estado IN ('aberta', 'enfileirada', 'entregue', 'abrindo')",
        )
        .bind(nova)
        .bind(t)
        .bind(email)
        .bind(antiga),
        "trocas de destino",
    )
    .await?;

    // 3) Filhas diretas: só o mae_id muda.
    r.filhas = exec(
        conn,
        sqlx::query(
            "UPDATE conversas SET mae_id = ?, atualizado_em = ? \
             WHERE email = ? AND mae_id = ? AND id != ?",
        )
        .bind(nova)
        .bind(t)
        .bind(email)
        .bind(antiga)
        .bind(nova),
        "conversas filhas",
    )
    .await?;

    // 4) Dúvidas abertas ou respondidas (ainda não entregues).
    r.duvidas = exec(
        conn,
        sqlx::query(
            "UPDATE duvidas SET conversa_id = ? \
             WHERE email = ? AND conversa_id = ? AND estado IN ('aberta', 'respondida')",
        )
        .bind(nova)
        .bind(email)
        .bind(antiga),
        "dúvidas",
    )
    .await?;

    // 5) Entregas ainda abertas.
    r.entregas = exec(
        conn,
        sqlx::query(
            "UPDATE entregas SET conversa_id = ?, atualizado_em = ? \
             WHERE email = ? AND conversa_id = ? \
               AND estado IN ('pronta', 'aprovada', 'subindo', 'falhou')",
        )
        .bind(nova)
        .bind(t)
        .bind(email)
        .bind(antiga),
        "entregas",
    )
    .await?;

    // 6) Agendados ativos.
    r.agendados = exec(
        conn,
        sqlx::query(
            "UPDATE agendados SET conversa_id = ?, atualizado_em = ? \
             WHERE email = ? AND conversa_id = ? AND estado IN ('agendado', 'mandando', 'armado')",
        )
        .bind(nova)
        .bind(t)
        .bind(email)
        .bind(antiga),
        "agendados",
    )
    .await?;

    // 7) Retomadas: ponteiro e nota; estado e tentativas ficam (o teto não renasce na sucessora).
    r.retomadas = exec(
        conn,
        sqlx::query(
            "UPDATE retomadas SET conversa_id = ?, ultimo_erro = ?, atualizado_em = ? \
             WHERE email = ? AND conversa_id = ? AND estado IN ('retomada', 'esgotada')",
        )
        .bind(nova)
        .bind(cortar_chars(
            &format!(
                "Passagem de bastão da conversa #{antiga} para #{nova} ({}).",
                op.motivo
            ),
            300,
            true,
        ))
        .bind(t)
        .bind(email)
        .bind(antiga),
        "retomadas",
    )
    .await?;

    // 8) Itens abertos (quando a regras não migrou os dela).
    if op.migrar_itens {
        r.itens = exec(
            conn,
            sqlx::query(
                "UPDATE itens SET conversa_id = ?, erro = '' \
                 WHERE email = ? AND conversa_id = ? AND ( \
                   estado IN ('decidido', 'entregando') \
                   OR id = (SELECT max(id) FROM itens WHERE email = ? AND conversa_id = ? AND estado = 'entregue'))",
            )
            .bind(nova)
            .bind(email)
            .bind(antiga)
            .bind(email)
            .bind(antiga),
            "itens",
        )
        .await?;
    }

    // 9) Retornos já embutidos na abertura da sucessora viram devolvidos.
    for tid in op.retornos_embutidos {
        r.retornos_consolidados += exec(
            conn,
            sqlx::query(
                "UPDATE trocas SET estado = 'devolvida', fila_dados = '', \
                 fim_em = coalesce(fim_em, ?), atualizado_em = ? \
                 WHERE id = ? AND email = ? AND estado = 'respondida'",
            )
            .bind(t)
            .bind(t)
            .bind(*tid)
            .bind(email),
            "retornos consolidados",
        )
        .await?;
    }

    // 10) Sessões antigas e checkpoint na sucessora; ponteiro e escopo limpo na antiga.
    let lidas = sqlx::query(
        "SELECT id, sessao, sessoes_antes, ultimo_checkpoint FROM conversas \
         WHERE email = ? AND id IN (?, ?)",
    )
    .bind(email)
    .bind(antiga)
    .bind(nova)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler conversas da sucessão: {e}")))?;
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    let mut cp_antiga = String::new();
    let mut cp_nova = String::new();
    let mut sessoes_nova = String::from("[]");
    let mut sessao_nova: Option<String> = None;
    let mut sessoes_antiga: Vec<String> = Vec::new();
    for row in lidas {
        let id: i64 = row.try_get("id").map_err(e)?;
        let sessao: Option<String> = row.try_get("sessao").map_err(e)?;
        let antes: String = row.try_get("sessoes_antes").map_err(e)?;
        let cp: String = row.try_get("ultimo_checkpoint").map_err(e)?;
        if id == antiga {
            cp_antiga = cp;
            sessoes_antiga = lista_strings(&antes);
            if let Some(s) = sessao.filter(|s| !s.trim().is_empty()) {
                sessoes_antiga.push(s);
            }
        } else {
            cp_nova = cp;
            sessoes_nova = antes;
            sessao_nova = sessao;
        }
    }
    let motivo = Some(op.motivo.to_owned());
    let novo_cp_nova = gravar_checkpoint_bastao(
        &cp_nova,
        &CheckpointBastao {
            recuperada_de_id: Some(antiga),
            em: Some(t),
            motivo: motivo.clone(),
            ..CheckpointBastao::default()
        },
    );
    exec(
        conn,
        sqlx::query(
            "UPDATE conversas SET sessoes_antes = ?, ultimo_checkpoint = ?, atualizado_em = ? \
             WHERE id = ? AND email = ?",
        )
        .bind(juntar_sessoes_antes(
            &sessoes_nova,
            &sessoes_antiga,
            sessao_nova.as_deref(),
        ))
        .bind(&novo_cp_nova)
        .bind(t)
        .bind(nova)
        .bind(email),
        "checkpoint da sucessora",
    )
    .await?;
    let novo_cp_antiga = gravar_checkpoint_bastao(
        &sem_marcas_de_passagem(&cp_antiga),
        &CheckpointBastao {
            substituida_por_id: Some(nova),
            em: Some(t),
            motivo,
            ..CheckpointBastao::default()
        },
    );
    // Compare-and-swap sobre o checkpoint lido nesta transação: se outra passagem gravou
    // entre a leitura e aqui, nada é gravado (rollback no chamador).
    let sql_antiga = if op.arquivar_antiga {
        "UPDATE conversas SET estado = 'arquivada', aberta = 0, escopo = '', rodando = 0, \
         ultimo_checkpoint = ?, atualizado_em = ? WHERE id = ? AND email = ? AND ultimo_checkpoint = ?"
    } else {
        "UPDATE conversas SET escopo = '', ultimo_checkpoint = ?, atualizado_em = ? \
         WHERE id = ? AND email = ? AND ultimo_checkpoint = ?"
    };
    let n = exec(
        conn,
        sqlx::query(sql_antiga)
            .bind(&novo_cp_antiga)
            .bind(t)
            .bind(antiga)
            .bind(email)
            .bind(&cp_antiga),
        "conversa antiga",
    )
    .await?;
    if n != 1 {
        return Err(Recusa::conflito(
            "A conversa antiga mudou durante a passagem de bastão; nada foi gravado.",
        ));
    }
    Ok(r)
}

fn lista_strings(json: &str) -> Vec<String> {
    serde_json::from_str::<Vec<Value>>(json)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
        .collect()
}

/// Junta as sessões antigas na lista da sucessora (sem repetir, sem a sessão atual, últimas 8).
pub fn juntar_sessoes_antes(base: &str, extras: &[String], excluir: Option<&str>) -> String {
    let mut vistos: HashSet<String> = HashSet::new();
    let mut saida: Vec<String> = Vec::new();
    for s in lista_strings(base)
        .into_iter()
        .chain(extras.iter().cloned())
    {
        if s.is_empty() || excluir == Some(s.as_str()) || !vistos.insert(s.clone()) {
            continue;
        }
        saida.push(s);
    }
    let ini = saida.len().saturating_sub(8);
    Value::from(saida.get(ini..).unwrap_or(&[]).to_vec()).to_string()
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn classifica_erro_definitivo_e_transitorio() {
        assert!(erro_permanente_de_chat(
            "Error: prompt is too long: 210000 tokens"
        ));
        assert!(erro_permanente_de_chat("session abc not found"));
        assert!(erro_permanente_de_chat("Credit balance is too low"));
        assert!(!erro_permanente_de_chat("ECONNRESET socket hang up"));
        assert!(!erro_permanente_de_chat("getaddrinfo ENOTFOUND api"));
        assert!(erro_de_conta_chat("401 Unauthorized"));
        assert!(!erro_de_conta_chat("503 service unavailable"));
        let lim = r#"{"tipo":"erro","texto":"prompt is too long"}"#;
        assert!(limite_eh_definitivo(lim, Some(10), Some(5)));
        // A pessoa falou depois: superado.
        assert!(!limite_eh_definitivo(lim, Some(10), Some(11)));
        assert!(limite_eh_definitivo(
            r#"{"tipo":"credito","texto":""}"#,
            None,
            None
        ));
        assert!(!limite_eh_definitivo(
            r#"{"tipo":"erro","texto":"SIGTERM"}"#,
            None,
            None
        ));
        // Texto cru (erro de conta transitório gravado pela retomada) não é definitivo.
        assert!(!limite_eh_definitivo("429 rate limit", None, None));
        assert!(
            limite_eh_erro_explicito(r#"{"tipo":"erro","texto":"SIGTERM"}"#, None, None).is_some()
        );
        assert!(limite_eh_erro_explicito("429 rate limit", None, None).is_none());
        let gravado = limite_de_erro("prompt is too long \"x\"");
        assert!(gravado.starts_with(PREFIXO_LIMITE_ERRO));
        assert!(limite_eh_definitivo(&gravado, None, None));
    }

    /// Item 5 da R2: "not found"/"402" genéricos não viram definitivo; classificação antes do
    /// corte de 300 caracteres.
    #[test]
    fn not_found_e_402_genericos_ficam_transitorios_e_classifica_antes_do_corte() {
        for t in [
            "Error: ENOENT: file not found ./x.ts",
            "getaddrinfo ENOTFOUND api.anthropic.com",
            "404 Not Found (fetch https://exemplo)",
            "tool result: module 'foo' not found",
            "connect ECONNREFUSED 127.0.0.1:4021",
            "HTTP 4020 desconhecido",
            "upstream 402",
        ] {
            assert!(!erro_permanente_de_chat(t), "virou definitivo: {t}");
            assert!(!limite_eh_definitivo(&limite_de_erro(t), None, None), "{t}");
        }
        assert!(erro_permanente_de_chat("402 Payment Required"));
        assert!(erro_permanente_de_chat(
            "HTTP 402: credit balance exhausted"
        ));
        assert!(erro_permanente_de_chat(
            "No conversation found with session ID abc"
        ));
        //  (legado, achado 5): arquivo e comando sumidos são da ferramenta; sessão e
        // modelo sumidos são da conversa.
        // DIFERENÇA DO LEGADO (mantida de propósito): o legado põe "resource not found"
        // em RE_ERRO_PERMANENTE (lib/continuacao-mae.ts:67, teste resiliencia-orquestracao
        // .test.ts:873 espera `true`). No núcleo ele segue passageiro (item 5 da R2): o
        // "Resource not found" solto vem do servidor de antes de uma troca de conta, com a sessão
        // inteira no disco (o próprio legado admite isso no cliente da API dele), e virar
        // definitivo abriria um bastão à toa. Sessão sumida de verdade chega como
        // "session ... not found" e esse sim é definitivo (assert abaixo).
        for t in [
            "file not found: foo.ts",
            "bash: rg: command not found",
            "Resource not found",
        ] {
            assert!(!erro_permanente_de_chat(t), "virou definitivo: {t}");
        }
        assert!(erro_permanente_de_chat("session abc123 not found"));
        assert!(erro_permanente_de_chat("model claude-9 not found"));
        assert!(erro_permanente_de_chat("modelo gpt-x não encontrado"));
        assert!(!erro_de_conta_chat("porta 14013 ocupada"));
        assert!(erro_de_conta_chat("HTTP 401"));
        // O padrão depois dos 300 caracteres ainda conta (classificado antes do corte).
        let longo = format!("{} prompt is too long", "x".repeat(400));
        let gravado = limite_de_erro(&longo);
        assert!(!gravado.contains("prompt is too long"));
        assert!(limite_eh_definitivo(&gravado, None, None));
        // Limite antigo sem a chave `definitivo` segue classificado pelo texto.
        assert!(limite_eh_definitivo(
            r#"{"tipo":"erro","texto":"prompt is too long"}"#,
            None,
            None
        ));
        assert!(!limite_eh_definitivo(
            r#"{"tipo":"erro","texto":"x","definitivo":false}"#,
            None,
            None
        ));
    }

    /// R3 (F): 403 de proxy/WAF não é erro de conta nem definitivo; com contexto de credencial é.
    #[test]
    fn r3_403_so_e_de_conta_com_contexto_de_credencial() {
        for t in [
            "HTTP 403 Forbidden (proxy)",
            "403 Forbidden",
            "Forbidden by WAF rule 1234",
            "403 from gateway: rate exceeded",
        ] {
            assert!(!erro_de_conta_chat(t), "virou conta: {t}");
            assert!(!limite_eh_definitivo(&limite_de_erro(t), None, None), "{t}");
        }
        assert!(erro_de_conta_chat(
            "403 permission_error: OAuth token does not have access to this organization"
        ));
        assert!(erro_de_conta_chat("HTTP 403: API key disabled"));
        assert!(!erro_de_conta_chat("HTTP 403: API key via proxy"));
    }

    /// R3 (B): teto de tentativas do retorno guardado.
    #[test]
    fn r3_retorno_esgota_no_teto_e_posse_sem_erro_nao_esgota() {
        let mut fila = String::new();
        for i in 1..MAX_TENTATIVAS_RETORNO {
            fila = gravar_tentativa_bastao(&fila, i, "ECONNRESET");
            assert!(!retorno_esgotado(&fila), "tentativa {i}");
        }
        // A posse (sem erro) nunca esgota; o erro que bate o teto esgota.
        assert!(!retorno_esgotado(&gravar_tentativa_bastao(&fila, 99, "")));
        let fim = gravar_tentativa_bastao(&fila, 100, "ECONNRESET");
        assert!(retorno_esgotado(&fim));
        assert_eq!(tentativas_retorno(&fim), MAX_TENTATIVAS_RETORNO);
    }

    #[test]
    fn checkpoint_preserva_chaves_alheias_e_ignora_ids_invalidos() {
        let atual = r#"{"outra":"x","recuperadaDeId":-3}"#;
        assert_eq!(ler_checkpoint_bastao(atual), None);
        let gravado = gravar_checkpoint_bastao(
            atual,
            &CheckpointBastao {
                substituida_por_id: Some(42),
                em: Some(7),
                ..CheckpointBastao::default()
            },
        );
        let v: Value = serde_json::from_str(&gravado).unwrap_or(Value::Null);
        assert_eq!(v.get("outra").and_then(Value::as_str), Some("x"));
        let cp = ler_checkpoint_bastao(&gravado).unwrap_or_default();
        assert_eq!(cp.substituida_por_id, Some(42));
        assert_eq!(cp.recuperada_de_id, None);
        assert_eq!(ler_checkpoint_bastao("lixo"), None);
    }

    #[test]
    fn teto_anti_laco_do_delegado_janela_cooldown_e_total() -> Result<(), String> {
        let t0 = 1_000_000_000i64;
        let mut meta: Option<RetomadaTrocaMeta> = None;
        let mut t = t0;
        // 3 tentativas dentro da janela, cada uma depois do cooldown.
        for esperado in 1..=TETO_RETOMADA_DELEGADO {
            match decidir_retomada_delegado(meta.as_ref(), t, "ECONNRESET") {
                DecisaoTetoDelegado::Retomar { tentativa, meta: m } => {
                    assert_eq!(tentativa, esperado);
                    meta = Some(m);
                }
                outra => return Err(format!("esperava Retomar, veio {outra:?}")),
            }
            // Dentro do cooldown: espera.
            assert_eq!(
                decidir_retomada_delegado(meta.as_ref(), t + 1_000, "x"),
                DecisaoTetoDelegado::Esperar
            );
            t += COOLDOWN_RETOMADA_DELEGADO_MS + 1;
        }
        // 4ª dentro da janela: esgota.
        let esgotada = match decidir_retomada_delegado(meta.as_ref(), t, "ECONNRESET") {
            DecisaoTetoDelegado::Esgotar { meta: m } => m,
            outra => return Err(format!("esperava Esgotar, veio {outra:?}")),
        };
        assert_eq!(esgotada.estado, "esgotada");
        // Esgotada é terminal para o automático, mesmo depois da janela.
        assert_eq!(
            decidir_retomada_delegado(Some(&esgotada), t + 10 * JANELA_TETO_DELEGADO_MS, "x"),
            DecisaoTetoDelegado::Esperar
        );
        // Janela vencida sem esgotar: zera a janela, mas o total continua contando.
        let velha = RetomadaTrocaMeta {
            tentativas: 3,
            total: TETO_TOTAL_RETOMADA_DELEGADO - 1,
            primeira_em: t0,
            ultima_em: t0,
            estado: "retomada".to_owned(),
            ultimo_erro: String::new(),
        };
        let depois = t0 + JANELA_TETO_DELEGADO_MS + 1;
        match decidir_retomada_delegado(Some(&velha), depois, "x") {
            DecisaoTetoDelegado::Retomar { tentativa, meta: m } => {
                assert_eq!(tentativa, 1);
                assert_eq!(m.total, TETO_TOTAL_RETOMADA_DELEGADO);
                // Teto total batido: a próxima esgota mesmo em janela nova.
                let mais = depois + JANELA_TETO_DELEGADO_MS + 1;
                assert!(matches!(
                    decidir_retomada_delegado(Some(&m), mais, "x"),
                    DecisaoTetoDelegado::Esgotar { .. }
                ));
            }
            outra => return Err(format!("esperava Retomar, veio {outra:?}")),
        }
        // Meta gravada em fila_dados preserva chaves existentes.
        let fd = gravar_retomada_troca(r#"{"naFila":1}"#, &esgotada);
        assert!(fd.contains("\"naFila\""));
        assert_eq!(
            ler_retomada_troca(&fd).map(|m| m.estado),
            Some("esgotada".to_owned())
        );
        Ok(())
    }

    #[test]
    fn mapa_vivo_separa_estados_e_proibe_redelegar() {
        let linha = |id: i64, estado: &str, resposta: &str| LinhaTrocaMapa {
            id,
            tipo: "subchat".to_owned(),
            estado: estado.to_owned(),
            assunto: format!("parte {id} [orquestrador #9]"),
            mensagem: String::new(),
            resposta: resposta.to_owned(),
            destino_conversa_id: Some(100 + id),
            quem: format!("@dev-{id}"),
        };
        let mapa = texto_do_mapa(
            7,
            &[
                linha(1, "entregue", ""),
                linha(2, "enfileirada", ""),
                linha(3, "respondida", "feito A"),
                linha(4, "erro", "caiu"),
            ],
        );
        assert_eq!(
            (mapa.ativas, mapa.na_fila, mapa.respondidas, mapa.com_erro),
            (1, 1, 1, 1)
        );
        assert_eq!(mapa.retornos.len(), 1);
        assert!(mapa.texto.contains("Não re-delegue"));
        assert!(!mapa.texto.contains("[orquestrador"));
        let ret = texto_dos_retornos(&mapa.retornos);
        // : o bloco do bastão leva a conversa de onde o retorno veio.
        assert!(ret.contains("[RETORNO de @dev-3 · conversa #103 · sub chat #3"));
        assert_eq!(mapa.retornos[0].conversa_id, Some(103));
        assert!(ret.contains("feito A"));
        assert_eq!(
            juntar_sessoes_antes(r#"["a","b"]"#, &["b".to_owned(), "c".to_owned()], Some("c")),
            r#"["a","b"]"#
        );
    }

    /// R-res-1 (legado 957): o erro de conta vira `{"tipo":"conta"}` com `definitivo`
    /// classificado no texto inteiro; o texto cru de antes continua `tipo conta` sem
    /// `definitivo`.
    #[test]
    fn r_res_1_limite_de_conta_em_json_com_definitivo() -> Result<(), String> {
        let assinatura = "Claude Code can't use your Claude subscription, usually because a \
                          payment is past due · Pay or renew at https://claude.ai/settings/billing";
        let g = limite_de_conta(assinatura);
        assert!(g.starts_with(PREFIXO_LIMITE_CONTA), "{g}");
        let lido = ler_limite_bruto(&g).ok_or("lido")?;
        assert_eq!(lido.tipo, "conta");
        assert_eq!(lido.definitivo, Some(true));
        assert!(lido.texto.contains("past due"));
        let v: Value = serde_json::from_str(&g).map_err(|e| e.to_string())?;
        assert!(v["volta"].is_null() && v["janela"].is_null());

        for t in [
            "401 Unauthorized",
            "Credit balance is too low",
            "please run /login",
        ] {
            assert_eq!(
                ler_limite_bruto(&limite_de_conta(t)).and_then(|l| l.definitivo),
                Some(true),
                "{t}"
            );
        }
        // Limite de uso volta sozinho: não é definitivo.
        for t in [
            "429 rate limit",
            "You've hit your limit · resets 5pm",
            "529 overloaded",
        ] {
            assert_eq!(
                ler_limite_bruto(&limite_de_conta(t)).and_then(|l| l.definitivo),
                Some(false),
                "{t}"
            );
        }
        // O padrão depois do corte de 300 ainda conta.
        let longo = format!("{} payment is past due", "x".repeat(400));
        let g = limite_de_conta(&longo);
        assert!(
            !ler_limite_bruto(&g)
                .ok_or("lido")?
                .texto
                .contains("past due")
        );
        assert_eq!(ler_limite_bruto(&g).and_then(|l| l.definitivo), Some(true));

        // R-res-2: o `definitivo` vale para o bastão; limite de uso e cru antigo seguem esperando.
        assert!(limite_eh_definitivo(
            &limite_de_conta(assinatura),
            Some(10),
            None
        ));
        assert!(!limite_eh_definitivo(
            &limite_de_conta(assinatura),
            Some(10),
            Some(11)
        ));
        assert!(!limite_eh_definitivo(
            &limite_de_conta("429 rate limit"),
            None,
            None
        ));
        assert!(!limite_eh_definitivo("401 Unauthorized", None, None));
        assert!(!limite_eh_definitivo(
            r#"{"tipo":"conta","texto":"x"}"#,
            None,
            None
        ));

        // Texto cru antigo: lido igual (conta, sem `definitivo`).
        let cru = ler_limite_bruto("401 Unauthorized").ok_or("cru")?;
        assert_eq!(cru.tipo, "conta");
        assert_eq!(cru.definitivo, None);
        Ok(())
    }

    ///  item 2: os `retornos[]` saem na ordem dos blocos do texto do bastão e param no
    /// teto [`MAX_RETORNOS_EMBUTIDOS`] (os primeiros, na ordem das trocas).
    #[test]
    fn retornos_do_bastao_na_ordem_do_texto_e_no_teto() {
        let total = MAX_RETORNOS_EMBUTIDOS as i64 + 5;
        let linhas: Vec<LinhaTrocaMapa> = (1..=total)
            .flat_map(|i| {
                let id = i * 10;
                let resp = LinhaTrocaMapa {
                    id,
                    tipo: if i % 2 == 0 { "consulta" } else { "subchat" }.to_owned(),
                    estado: "respondida".to_owned(),
                    assunto: format!("parte {i}"),
                    mensagem: String::new(),
                    resposta: format!("feito {i}"),
                    destino_conversa_id: (i % 3 != 0).then_some(500 + i),
                    quem: if i % 4 == 0 {
                        "Conversa solta".to_owned()
                    } else {
                        format!("@dev-{i}")
                    },
                };
                // Trocas em outros estados no meio não entram nem mudam a ordem.
                let viva = LinhaTrocaMapa {
                    id: id + 1,
                    estado: "entregue".to_owned(),
                    ..resp.clone()
                };
                [resp, viva]
            })
            .collect();
        let mapa = texto_do_mapa(7, &linhas);
        assert_eq!(mapa.respondidas, total as usize);
        assert_eq!(mapa.retornos.len(), MAX_RETORNOS_EMBUTIDOS);
        let rets = retornos_de_conversa(&mapa.retornos);
        assert_eq!(rets.len(), MAX_RETORNOS_EMBUTIDOS);
        let esperadas: Vec<i64> = (1..=MAX_RETORNOS_EMBUTIDOS as i64)
            .map(|i| i * 10)
            .collect();
        assert_eq!(rets.iter().map(|r| r.troca).collect::<Vec<_>>(), esperadas);
        // A ordem dos cabeçalhos no texto é a mesma do vetor, item a item.
        let texto = texto_dos_retornos(&mapa.retornos);
        let mut pos = 0usize;
        for r in &rets {
            let cab = format!(
                "[RETORNO de {}{} · {} #{} (",
                r.funcionario_slug
                    .as_ref()
                    .map_or_else(|| "Conversa solta".to_owned(), |s| format!("@{s}")),
                r.conversa_id
                    .map(|c| format!(" · conversa #{c}"))
                    .unwrap_or_default(),
                rotulo_tipo(&r.tipo),
                r.troca
            );
            let achado = texto[pos..].find(&cab);
            assert!(achado.is_some(), "{cab} fora de ordem ou ausente");
            pos += achado.unwrap_or_default() + cab.len();
        }
        assert_eq!(
            texto.matches("[RETORNO de ").count(),
            MAX_RETORNOS_EMBUTIDOS
        );
        let fora = format!("#{} (", (MAX_RETORNOS_EMBUTIDOS as i64 + 1) * 10);
        assert!(!texto.contains(&fora), "passou do teto");
    }
}
