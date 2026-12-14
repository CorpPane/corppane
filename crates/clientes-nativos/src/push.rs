//! Roteador estritamente neutro de Push (`R$ 0`, `CM-23..26`, `M-16`).
//!
//! **Regra inviolável:** nenhum texto sensível (título, corpo, nome de pessoa, conversa ou
//! app) jamais sai pelos canais APNs, FCM ou Web Push. O tipo [`PayloadPushNeutro`] e os envelopes
//! fechados [`EnvelopePushProvedor`] tornam impossível, por construção de tipo e conferência
//! estrita em runtime, emitir qualquer campo fora de `{"ref":"...","cat":"...","n":N}` (e
//! sinalizadores neutros mínimos de despertar no APNs/FCM data-only).
//!
//! Os detalhes ficam somente em `avisos_refs_push` no servidor e são lidos sob demanda em
//! `GET /api/v1/avisos/{ref}` pelo aparelho autenticado ou token estrito `avisos:ler`.

use nucleo_fundacao::{Cofre, EscopoCofre};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::sessao_e_dpop::{CODIGO_APARELHO_REVOGADO, validar_token_avisos};
use super::{
    ErroClienteNativo, anexar_campo_canonico, calcular_sha256_hex, gerar_id_hex_128bits,
    igual_tempo_constante_str, iniciar_tx_imediata, tem_controle_c0_c1,
};

/// Janela de foco ativo em primeiro plano para suprimir push imediato (`15 s`, `CM-25.2`).
pub const JANELA_FOCO_ATIVO_S: i64 = 15;

/// Adiamento sugerido quando o push é suprimido por foco ativo (`30 s`, `CM-25.2`).
pub const ADIAMENTO_FOCO_ATIVO_S: i64 = 30;

/// TTL padrão das referências opacas de aviso (`7 dias`).
pub const TTL_AVISO_REF_PADRAO_S: i64 = 7 * 86_400;

/// TTL padrão de deduplicação de envio de push (`300 s`).
pub const TTL_DEDUP_PUSH_S: i64 = 300;

/// Base do backoff exponencial após falha temporária (`30 s`, teto `3600 s`).
pub const BACKOFF_BASE_PUSH_S: i64 = 30;

/// Teto do backoff exponencial (`1 h`).
pub const BACKOFF_TETO_PUSH_S: i64 = 3_600;

/// Limite de falhas temporárias consecutivas antes de colocar inscrição em quarentena.
pub const MAX_FALHAS_CONSECUTIVAS_PUSH: i64 = 10;

/// Chave localizada fechada obrigatória para alertas APNs visíveis (`CM-24.1` /).
pub const APNS_ALERT_LOC_KEY_NEUTRO: &str = "AVISO_NEUTRO";

/// Chaves estritamente proibidas em qualquer nível de payload enviado a provedores de push.
/// (Exceção única validada separadamente: `aps.alert == {"loc-key":"AVISO_NEUTRO"}` no APNs visível.)
const CHAVES_PROIBIDAS_PUSH_897: &[&str] = &[
    "title",
    "titulo",
    "body",
    "corpo",
    "alert",
    "subtitle",
    "subtitulo",
    "notification",
    "message",
    "mensagem",
    "text",
    "texto",
    "pessoa",
    "email",
    "nome",
    "conversa",
    "conversa_id",
    "sessao",
    "sessao_id",
    "app",
    "app_slug",
    "resumo",
    "rota",
    "url",
];

/// Deriva um `collapse_id` estritamente opaco (32 dígitos hex = 128 bits, compatível com APNs,
/// FCM e Web Push `Topic <= 32 B`), sem vazar tipo nem identificador do recurso.
pub fn derivar_collapse_id_opaco(pessoa: &str, recurso_tipo: &str, recurso_id: &str) -> String {
    let mut buf = Vec::with_capacity(64 + pessoa.len() + recurso_tipo.len() + recurso_id.len());
    buf.extend_from_slice(b"push-collapse/v1\0");
    anexar_campo_canonico(&mut buf, pessoa.as_bytes());
    anexar_campo_canonico(&mut buf, recurso_tipo.as_bytes());
    anexar_campo_canonico(&mut buf, recurso_id.as_bytes());
    let hex = calcular_sha256_hex(&buf);
    hex.get(0..32).unwrap_or(&hex).to_owned()
}

/// Valida que um `collapse_id` enviado a provedor externo é estritamente hexadecimal opaco
/// (`[0-9a-f]{16,32}`), bloqueando qualquer texto livre ou ID interno.
pub fn validar_collapse_id_opaco(collapse_id: &str) -> Result<(), ErroClienteNativo> {
    if !(16..=32).contains(&collapse_id.len())
        || !collapse_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "collapse_id de push deve ser hash hexadecimal opaco [0-9a-f]{16,32}",
        )
        .com_regra("#897"));
    }
    Ok(())
}

/// Canal suportado de entrega de push (alinhado à tabela `push_inscricoes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanalPush {
    Apns,
    Fcm,
    WebPush,
}

impl CanalPush {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::Fcm => "fcm",
            Self::WebPush => "web_push",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "apns" => Some(Self::Apns),
            "fcm" => Some(Self::Fcm),
            "web_push" => Some(Self::WebPush),
            _ => None,
        }
    }
}

/// Categoria fechada do push neutro (/ `CM-24.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoriaPush {
    Duvida,
    Permissao,
    Aviso,
    Entrega,
    Leitura,
}

impl CategoriaPush {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Duvida => "duvida",
            Self::Permissao => "permissao",
            Self::Aviso => "aviso",
            Self::Entrega => "entrega",
            Self::Leitura => "leitura",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "duvida" => Some(Self::Duvida),
            "permissao" => Some(Self::Permissao),
            "aviso" => Some(Self::Aviso),
            "entrega" => Some(Self::Entrega),
            "leitura" => Some(Self::Leitura),
            _ => None,
        }
    }

    pub fn eh_silenciosa(self) -> bool {
        matches!(self, Self::Leitura)
    }
}

/// Referência opaca de `>= 128 bits` (apenas hexadecimal ASCII minúsculo, sem texto legível).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct RefOpacaPush(String);

impl RefOpacaPush {
    /// Gera nova referência opaca CSPRNG de `128 bits` (`32` dígitos hex minúsculos).
    pub fn gerar() -> Result<Self, ErroClienteNativo> {
        Ok(Self(gerar_id_hex_128bits()?))
    }

    /// Valida referência opaca estrita (`32..=64` dígitos hexadecimais minúsculos).
    /// Impede embutir frases, nomes ou textos livres dentro do campo `ref`.
    pub fn parse_estrito(s: &str) -> Result<Self, ErroClienteNativo> {
        if !(32..=64).contains(&s.len())
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "ref de push deve ser identificador hexadecimal opaco de 128..=256 bits",
            )
            .com_regra("#897"));
        }
        Ok(Self(s.to_owned()))
    }

    pub fn como_str(&self) -> &str {
        &self.0
    }
}

/// Payload neutro inviolável: serializa EXCLUSIVAMENTE `{"ref":"...","cat":"...","n":N}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PayloadPushNeutro {
    #[serde(rename = "ref")]
    ref_opaca: RefOpacaPush,
    cat: CategoriaPush,
    n: u32,
}

impl PayloadPushNeutro {
    pub fn novo(ref_opaca: RefOpacaPush, cat: CategoriaPush, n: u32) -> Self {
        Self { ref_opaca, cat, n }
    }

    pub fn ref_opaca(&self) -> &RefOpacaPush {
        &self.ref_opaca
    }

    pub fn categoria(&self) -> CategoriaPush {
        self.cat
    }

    pub fn contador(&self) -> u32 {
        self.n
    }

    /// Serializa para JSON e executa a auditoria estrita antes de devolver.
    pub fn serializar_json_neutro(&self) -> Result<String, ErroClienteNativo> {
        let json = serde_json::to_string(self)
            .map_err(|e| ErroClienteNativo::erro_interno("push_serializar", e.to_string()))?;
        validar_json_push_estritamente_neutro(&json)?;
        Ok(json)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AlertaApnsNeutro {
    #[serde(rename = "loc-key")]
    loc_key: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BlocoApsNeutro {
    #[serde(skip_serializing_if = "Option::is_none")]
    alert: Option<AlertaApnsNeutro>,
    #[serde(rename = "content-available", skip_serializing_if = "Option::is_none")]
    content_available: Option<u8>,
    #[serde(rename = "mutable-content", skip_serializing_if = "Option::is_none")]
    mutable_content: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    badge: Option<u32>,
}

/// Envelope APNs fechado (`CM-24.1` /): alerta visível usa apenas
/// `aps.alert = {"loc-key":"AVISO_NEUTRO"}` + `mutable-content: 1`, e leitura usa `content-available: 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeApns {
    aps: BlocoApsNeutro,
    #[serde(rename = "ref")]
    ref_opaca: RefOpacaPush,
    cat: CategoriaPush,
    n: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DadosFcmNeutros {
    #[serde(rename = "ref")]
    ref_opaca: RefOpacaPush,
    cat: CategoriaPush,
    n: String,
}

/// Envelope FCM estritamente `data`-only sem bloco `notification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeFcmData {
    data: DadosFcmNeutros,
}

/// Envelope pronto por provedor construído exclusivamente a partir de [`PayloadPushNeutro`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopePushProvedor {
    Apns(EnvelopeApns),
    Fcm(EnvelopeFcmData),
    WebPush(PayloadPushNeutro),
}

impl EnvelopePushProvedor {
    pub fn construir(canal: CanalPush, payload: &PayloadPushNeutro) -> Self {
        match canal {
            CanalPush::Apns => {
                let aps = if payload.cat.eh_silenciosa() {
                    BlocoApsNeutro {
                        alert: None,
                        content_available: Some(1),
                        mutable_content: None,
                        badge: Some(payload.n),
                    }
                } else {
                    BlocoApsNeutro {
                        alert: Some(AlertaApnsNeutro {
                            loc_key: APNS_ALERT_LOC_KEY_NEUTRO,
                        }),
                        content_available: None,
                        mutable_content: Some(1),
                        badge: Some(payload.n),
                    }
                };
                Self::Apns(EnvelopeApns {
                    aps,
                    ref_opaca: payload.ref_opaca.clone(),
                    cat: payload.cat,
                    n: payload.n,
                })
            }
            CanalPush::Fcm => Self::Fcm(EnvelopeFcmData {
                data: DadosFcmNeutros {
                    ref_opaca: payload.ref_opaca.clone(),
                    cat: payload.cat,
                    n: payload.n.to_string(),
                },
            }),
            CanalPush::WebPush => Self::WebPush(payload.clone()),
        }
    }

    pub fn serializar_json_verificado(&self) -> Result<String, ErroClienteNativo> {
        let json = match self {
            Self::Apns(e) => serde_json::to_string(e),
            Self::Fcm(e) => serde_json::to_string(e),
            Self::WebPush(e) => serde_json::to_string(e),
        }
        .map_err(|e| ErroClienteNativo::erro_interno("push_serializar", e.to_string()))?;
        validar_json_push_estritamente_neutro(&json)?;
        Ok(json)
    }
}

fn eh_alerta_apns_neutro_permitido(valor: &serde_json::Value) -> bool {
    let Some(mapa) = valor.as_object() else {
        return false;
    };
    mapa.len() == 1
        && mapa
            .get("loc-key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| v == APNS_ALERT_LOC_KEY_NEUTRO)
}

/// Validador defensivo de runtime: rejeita qualquer JSON de push que carregue chave
/// sensível, bloco `notification`, texto em `alert` (permitindo somente a constante fechada
/// `aps.alert = {"loc-key":"AVISO_NEUTRO"}`), campos extras ou `ref` fora do padrão hex opaco.
pub fn validar_json_push_estritamente_neutro(json_str: &str) -> Result<(), ErroClienteNativo> {
    let valor: serde_json::Value = serde_json::from_str(json_str).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "payload de push não é JSON válido",
        )
        .com_regra("#897")
    })?;

    let Some(obj) = valor.as_object() else {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "raiz do payload de push deve ser objeto JSON",
        )
        .com_regra("#897"));
    };

    // Caso 1: FCM data-only `{ "data": { "ref", "cat", "n" } }`
    if obj.len() == 1 && obj.contains_key("data") {
        verificar_sem_chaves_proibidas(&valor, false)?;
        let Some(data) = obj.get("data").and_then(serde_json::Value::as_object) else {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "campo data FCM deve ser objeto",
            )
            .com_regra("#897"));
        };
        return validar_tripla_neutra(data, true);
    }

    // Caso 2: APNs `{ "aps": { ... }, "ref", "cat", "n" }`
    if let Some(aps_val) = obj.get("aps") {
        verificar_sem_chaves_proibidas(&valor, true)?;
        if obj.len() != 4 {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "envelope APNs só pode conter aps, ref, cat e n",
            )
            .com_regra("#897"));
        }
        let Some(aps) = aps_val.as_object() else {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "bloco aps deve ser objeto JSON",
            )
            .com_regra("#897"));
        };
        if aps.contains_key("content-available") && aps.contains_key("mutable-content") {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "bloco aps não pode misturar content-available com mutable-content",
            )
            .com_regra("#897"));
        }
        for (k, v) in aps {
            match k.as_str() {
                "alert" => {
                    if !eh_alerta_apns_neutro_permitido(v) {
                        return Err(ErroClienteNativo::entrada_invalida(
                            "push_payload_proibido",
                            "aps.alert deve ser estritamente {\"loc-key\":\"AVISO_NEUTRO\"}",
                        )
                        .com_regra("#897"));
                    }
                }
                "content-available" | "mutable-content" | "badge" if v.is_u64() => {}
                _ => {
                    return Err(ErroClienteNativo::entrada_invalida(
                        "push_payload_proibido",
                        format!("chave ou tipo proibido no bloco aps: '{k}'"),
                    )
                    .com_regra("#897"));
                }
            }
        }
        let mut copia = serde_json::Map::new();
        for chave in ["ref", "cat", "n"] {
            if let Some(v) = obj.get(chave) {
                copia.insert(chave.to_owned(), v.clone());
            }
        }
        return validar_tripla_neutra(&copia, false);
    }

    // Caso 3: Payload neutro direto / Web Push `{ "ref", "cat", "n" }`
    verificar_sem_chaves_proibidas(&valor, false)?;
    validar_tripla_neutra(obj, false)
}

fn verificar_sem_chaves_proibidas(
    valor: &serde_json::Value,
    permitir_aps_alert_constante: bool,
) -> Result<(), ErroClienteNativo> {
    match valor {
        serde_json::Value::Object(mapa) => {
            for (k, v) in mapa {
                let low = k.to_ascii_lowercase();
                if permitir_aps_alert_constante
                    && low == "aps"
                    && let Some(aps_mapa) = v.as_object()
                {
                    for (ak, av) in aps_mapa {
                        let alow = ak.to_ascii_lowercase();
                        if alow == "alert" && eh_alerta_apns_neutro_permitido(av) {
                            continue;
                        }
                        if CHAVES_PROIBIDAS_PUSH_897.contains(&alow.as_str()) {
                            return Err(ErroClienteNativo::entrada_invalida(
                                "push_payload_proibido",
                                format!("chave sensível '{ak}' proibida pela regra #897"),
                            )
                            .com_regra("#897"));
                        }
                        verificar_sem_chaves_proibidas(av, false)?;
                    }
                    continue;
                }
                if CHAVES_PROIBIDAS_PUSH_897.contains(&low.as_str()) {
                    return Err(ErroClienteNativo::entrada_invalida(
                        "push_payload_proibido",
                        format!("chave sensível '{k}' proibida pela regra #897"),
                    )
                    .com_regra("#897"));
                }
                verificar_sem_chaves_proibidas(v, false)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                verificar_sem_chaves_proibidas(item, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validar_tripla_neutra(
    mapa: &serde_json::Map<String, serde_json::Value>,
    n_como_string: bool,
) -> Result<(), ErroClienteNativo> {
    if mapa.len() != 3 {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "payload neutro deve conter exclusivamente as 3 chaves: ref, cat e n",
        )
        .com_regra("#897"));
    }
    let Some(ref_str) = mapa.get("ref").and_then(serde_json::Value::as_str) else {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "campo ref ausente ou não textual",
        )
        .com_regra("#897"));
    };
    let _ = RefOpacaPush::parse_estrito(ref_str)?;

    let Some(cat_str) = mapa.get("cat").and_then(serde_json::Value::as_str) else {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "campo cat ausente ou não textual",
        )
        .com_regra("#897"));
    };
    if CategoriaPush::parse(cat_str).is_none() {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            format!("categoria de push desconhecida: '{cat_str}'"),
        )
        .com_regra("#897"));
    }

    let n_valido = match mapa.get("n") {
        Some(serde_json::Value::Number(num)) if !n_como_string => num.as_u64().is_some(),
        Some(serde_json::Value::String(s)) if n_como_string => s.parse::<u32>().is_ok(),
        _ => false,
    };
    if !n_valido {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_payload_proibido",
            "campo n do payload neutro inválido",
        )
        .com_regra("#897"));
    }
    Ok(())
}

/// Resultado retornado pelo transporte de push (APNs HTTP/2, FCM HTTP v1 ou Web Push VAPID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEnvioPush {
    Enviado {
        codigo_http: u16,
    },
    FalhaTemporaria {
        codigo_http: u16,
        retry_after_s: Option<u64>,
    },
    InscricaoInvalida410 {
        codigo_http: u16,
        motivo: String,
    },
    /// Erro de autenticação/configuração do provedor (ex.: APNs `403 InvalidProviderToken`,
    /// FCM `401`/`403` ou credencial OAuth recusada). Nunca pune nem coloca a inscrição em quarentena.
    ErroCredencialProvedor {
        codigo_http: u16,
        motivo: String,
    },
}

/// Sinal operacional emitido quando um provedor de push recusa as credenciais do servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertaCredencialProvedor {
    pub canal: CanalPush,
    pub codigo_http: u16,
    pub motivo: String,
}

/// Transporte externo de push isolado atrás de trait puro (pronto para APNs/FCM/VAPID em `M1-WIRE`).
pub trait EnviadorPush: Send + Sync {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo>;
}

/// Detalhe de aviso retornado por `GET /api/v1/avisos/{ref}` após autenticação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DetalheAvisoPush {
    pub ref_opaca: String,
    pub categoria: CategoriaPush,
    pub recurso_tipo: String,
    pub recurso_id: String,
    pub seq_evento: u64,
    pub titulo_curto: String,
    pub resumo_seguro: String,
    pub rota_relativa: String,
    pub criado_em: i64,
    pub expira_em: i64,
}

/// Pedido de registro de aviso opaco (`avisos_refs_push`) + geração do [`PayloadPushNeutro`].
#[derive(Debug, Clone)]
pub struct PedidoRegistrarAvisoPush {
    pub pessoa: String,
    pub categoria: CategoriaPush,
    pub recurso_tipo: String,
    pub recurso_id: String,
    pub seq_evento: u64,
    pub contador_pendentes: u32,
    pub titulo_curto: String,
    pub resumo_seguro: String,
    pub rota_relativa: String,
    pub ttl_s: i64,
    pub agora_s: i64,
}

/// Registra o detalhe do aviso em `avisos_refs_push` e devolve o [`PayloadPushNeutro`] pronto para roteamento.
pub async fn registrar_aviso_push(
    pool_nucleo: &SqlitePool,
    pedido: PedidoRegistrarAvisoPush,
) -> Result<PayloadPushNeutro, ErroClienteNativo> {
    let titulo = pedido.titulo_curto.trim();
    let resumo = pedido.resumo_seguro.trim();
    if titulo.is_empty() || titulo.chars().count() > 120 || tem_controle_c0_c1(titulo) {
        return Err(ErroClienteNativo::entrada_invalida(
            "aviso_titulo_invalido",
            "titulo_curto deve ter entre 1 e 120 caracteres sem controles",
        ));
    }
    if resumo.chars().count() > 280 || tem_controle_c0_c1(resumo) {
        return Err(ErroClienteNativo::entrada_invalida(
            "aviso_resumo_invalido",
            "resumo_seguro excede 280 caracteres ou contém controles",
        ));
    }
    if !pedido.rota_relativa.starts_with('/')
        || pedido.rota_relativa.starts_with("//")
        || pedido.rota_relativa.contains("..")
        || pedido.rota_relativa.contains('\\')
        || tem_controle_c0_c1(&pedido.rota_relativa)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "aviso_rota_invalida",
            "rota_relativa do aviso inválida",
        ));
    }
    let ttl = if pedido.ttl_s <= 0 {
        TTL_AVISO_REF_PADRAO_S
    } else {
        pedido.ttl_s
    };

    let ref_opaca = RefOpacaPush::gerar()?;
    let expira_em = pedido.agora_s.saturating_add(ttl);

    sqlx::query(
        "INSERT INTO avisos_refs_push \
         (ref_opaca, pessoa, categoria, recurso_tipo, recurso_id, seq_evento, \
          titulo_curto, resumo_seguro, rota_relativa, criado_em, expira_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(ref_opaca.como_str())
    .bind(&pedido.pessoa)
    .bind(pedido.categoria.como_str())
    .bind(&pedido.recurso_tipo)
    .bind(&pedido.recurso_id)
    .bind(i64::try_from(pedido.seq_evento).unwrap_or(0))
    .bind(titulo)
    .bind(resumo)
    .bind(&pedido.rota_relativa)
    .bind(pedido.agora_s)
    .bind(expira_em)
    .execute(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_aviso", e.to_string()))?;

    Ok(PayloadPushNeutro::novo(
        ref_opaca,
        pedido.categoria,
        pedido.contador_pendentes,
    ))
}

/// Busca detalhe do aviso em `GET /api/v1/avisos/{ref}` conferindo propriedade da pessoa (sem oráculo).
pub async fn buscar_aviso_por_ref(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    ref_opaca: &str,
    agora_s: i64,
) -> Result<DetalheAvisoPush, ErroClienteNativo> {
    let ref_ok = RefOpacaPush::parse_estrito(ref_opaca)?;
    let row = sqlx::query(
        "SELECT pessoa, categoria, recurso_tipo, recurso_id, seq_evento, \
                titulo_curto, resumo_seguro, rota_relativa, criado_em, expira_em \
           FROM avisos_refs_push \
          WHERE ref_opaca = ?",
    )
    .bind(ref_ok.como_str())
    .fetch_optional(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "aviso_nao_encontrado",
            "aviso inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = row
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono, pessoa) || agora_s > expira_em {
        return Err(ErroClienteNativo::nao_encontrado(
            "aviso_nao_encontrado",
            "aviso inexistente",
        ));
    }

    let cat_str: String = row
        .try_get("categoria")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let categoria = CategoriaPush::parse(&cat_str).ok_or_else(|| {
        ErroClienteNativo::erro_interno("aviso_cat_invalida", "categoria corrompida")
    })?;

    Ok(DetalheAvisoPush {
        ref_opaca: ref_ok.como_str().to_owned(),
        categoria,
        recurso_tipo: row.try_get("recurso_tipo").unwrap_or_default(),
        recurso_id: row.try_get("recurso_id").unwrap_or_default(),
        seq_evento: u64::try_from(row.try_get::<i64, _>("seq_evento").unwrap_or(0)).unwrap_or(0),
        titulo_curto: row.try_get("titulo_curto").unwrap_or_default(),
        resumo_seguro: row.try_get("resumo_seguro").unwrap_or_default(),
        rota_relativa: row.try_get("rota_relativa").unwrap_or_default(),
        criado_em: row.try_get("criado_em").unwrap_or(0),
        expira_em,
    })
}

/// Busca detalhe do aviso usando o token estrito `avisos:ler` da Notification Service Extension.
pub async fn buscar_aviso_com_token_avisos(
    pool_nucleo: &SqlitePool,
    avisos_token: &str,
    ref_opaca: &str,
    agora_s: i64,
) -> Result<DetalheAvisoPush, ErroClienteNativo> {
    let rota = format!("/api/v1/avisos/{ref_opaca}");
    let (pessoa, _aparelho_id) =
        validar_token_avisos(pool_nucleo, avisos_token, "GET", &rota, agora_s).await?;
    buscar_aviso_por_ref(pool_nucleo, &pessoa, ref_opaca, agora_s).await
}

/// Pedido de registro de inscrição de push cifrada no [`Cofre`].
#[derive(Debug, Clone)]
pub struct PedidoRegistrarInscricaoPush<'a> {
    pub pessoa: &'a str,
    pub aparelho_id: Option<&'a str>,
    pub sessao_web_hash: Option<&'a str>,
    pub canal: CanalPush,
    pub destino_claro: &'a str,
    pub topico_app: &'a str,
    pub agora_s: i64,
}

/// Registra (ou reativa) uma inscrição de push cifrando o destino no [`Cofre`].
pub async fn registrar_inscricao_push(
    pool_nucleo: &SqlitePool,
    cofre: &Cofre,
    pedido: PedidoRegistrarInscricaoPush<'_>,
) -> Result<String, ErroClienteNativo> {
    let PedidoRegistrarInscricaoPush {
        pessoa,
        aparelho_id,
        sessao_web_hash,
        canal,
        destino_claro,
        topico_app,
        agora_s,
    } = pedido;
    if aparelho_id.is_none() && sessao_web_hash.is_none() {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_origem_obrigatoria",
            "inscrição de push requer aparelho_id ou sessao_web_hash",
        ));
    }
    let destino_limpo = destino_claro.trim();
    if destino_limpo.is_empty() || tem_controle_c0_c1(destino_limpo) {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_destino_invalido",
            "token/endpoint de push vazio ou inválido",
        ));
    }
    match canal {
        CanalPush::Apns => super::push_apns::validar_device_token_apns(destino_limpo)?,
        CanalPush::Fcm => super::push_fcm::validar_token_dispositivo_fcm(destino_limpo)?,
        CanalPush::WebPush => {
            let _ = super::push_web::validar_inscricao_web_push_sintaxe(destino_limpo)?;
        }
    }

    let escopo = EscopoCofre::Pessoa(pessoa.to_owned());
    let destino_enc = cofre.cifrar_no_escopo(&escopo, destino_limpo)?;
    let novo_inscricao_id = format!("pi_{}", gerar_id_hex_128bits()?);

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;

    // Confere conta ativa e épocas de segurança antes de registrar inscrição (`M1-04` + defesa em profundidade R2)
    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    let conta_row = sqlx::query(
        "SELECT estado, versao_seguranca, epoca_aparelhos FROM auth_contas WHERE pessoa = ?",
    )
    .bind(pessoa)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
    let Some(conta_row) = conta_row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "conta_nao_encontrada",
            "conta inexistente",
        ));
    };
    let conta_estado: String = conta_row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = conta_row
        .try_get("versao_seguranca")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = conta_row
        .try_get("epoca_aparelhos")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if conta_estado != "ativa" {
        return Err(ErroClienteNativo::proibido(
            "conta_suspensa",
            "conta não ativa não pode registrar inscrição de push",
        ));
    }

    if let Some(ap_id) = aparelho_id {
        let ap_row = sqlx::query(
            "SELECT pessoa, revogado_em, versao_seguranca, epoca_aparelhos, epoca_seguranca_global \
               FROM sessoes_dispositivo WHERE aparelho_id = ?",
        )
        .bind(ap_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
        let Some(ap_row) = ap_row else {
            return Err(ErroClienteNativo::nao_encontrado(
                "aparelho_nao_encontrado",
                "aparelho inexistente",
            ));
        };
        let dono_ap: String = ap_row
            .try_get("pessoa")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let rev_ap: Option<i64> = ap_row
            .try_get("revogado_em")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let sd_vseg: i64 = ap_row
            .try_get("versao_seguranca")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let sd_ep_ap: i64 = ap_row
            .try_get("epoca_aparelhos")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let sd_ep_gl: i64 = ap_row
            .try_get("epoca_seguranca_global")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        if !igual_tempo_constante_str(&dono_ap, pessoa) {
            return Err(ErroClienteNativo::nao_encontrado(
                "aparelho_nao_encontrado",
                "aparelho inexistente",
            ));
        }
        if rev_ap.is_some() || sd_vseg != c_vseg || sd_ep_ap != c_ep_ap || sd_ep_gl != epoca_global
        {
            return Err(ErroClienteNativo::nao_autenticado(
                CODIGO_APARELHO_REVOGADO,
                "aparelho revogado não pode registrar inscrição de push",
            ));
        }
    }

    if let Some(sw_hash) = sessao_web_hash {
        let sw_row = sqlx::query(
            "SELECT pessoa, revogada_em, expira_em, versao_seguranca, epoca_seguranca_global \
               FROM sessoes_web WHERE sessao_hash = ?",
        )
        .bind(sw_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;
        let Some(sw_row) = sw_row else {
            return Err(ErroClienteNativo::nao_encontrado(
                "sessao_web_nao_encontrada",
                "sessão web inexistente",
            ));
        };
        let dono_sw: String = sw_row
            .try_get("pessoa")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let rev_sw: Option<i64> = sw_row
            .try_get("revogada_em")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let exp_sw: i64 = sw_row
            .try_get("expira_em")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let sw_vseg: i64 = sw_row
            .try_get("versao_seguranca")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let sw_ep_gl: i64 = sw_row
            .try_get("epoca_seguranca_global")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        if !igual_tempo_constante_str(&dono_sw, pessoa) {
            return Err(ErroClienteNativo::nao_encontrado(
                "sessao_web_nao_encontrada",
                "sessão web inexistente",
            ));
        }
        if rev_sw.is_some() || agora_s >= exp_sw || sw_vseg != c_vseg || sw_ep_gl != epoca_global {
            return Err(ErroClienteNativo::nao_autenticado(
                "sessao_web_invalidada",
                "sessão web revogada ou expirada não pode registrar inscrição de push",
            ));
        }
    }

    // Upsert/reativação idempotente por (aparelho_id | sessao_web_hash, canal) (Achado F):
    // garante no máximo 1 inscrição ativa por par e zera backoff/quarentena ao re-registrar.
    let existentes: Vec<String> = if let Some(ap_id) = aparelho_id {
        sqlx::query(
            "SELECT id FROM push_inscricoes \
              WHERE pessoa = ? AND aparelho_id = ? AND canal = ? \
              ORDER BY ativa DESC, atualizado_em DESC, criado_em DESC",
        )
        .bind(pessoa)
        .bind(ap_id)
        .bind(canal.como_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect()
    } else if let Some(sw_hash) = sessao_web_hash {
        sqlx::query(
            "SELECT id FROM push_inscricoes \
              WHERE pessoa = ? AND sessao_web_hash = ? AND canal = ? \
              ORDER BY ativa DESC, atualizado_em DESC, criado_em DESC",
        )
        .bind(pessoa)
        .bind(sw_hash)
        .bind(canal.como_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect()
    } else {
        Vec::new()
    };

    let inscricao_id = if let Some(id_existente) = existentes.first() {
        sqlx::query(
            "UPDATE push_inscricoes \
                SET destino_enc = ?, topico_app = ?, ativa = 1, atualizado_em = ? \
              WHERE id = ?",
        )
        .bind(&destino_enc)
        .bind(topico_app)
        .bind(agora_s)
        .bind(id_existente)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd_push_insc", e.to_string()))?;

        // Desativa eventuais duplicatas históricas remanescentes do mesmo par.
        for dup_id in existentes.iter().skip(1) {
            sqlx::query("UPDATE push_inscricoes SET ativa = 0, atualizado_em = ? WHERE id = ?")
                .bind(agora_s)
                .bind(dup_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ErroClienteNativo::erro_interno("sqlite_upd_push_dup", e.to_string())
                })?;
        }

        sqlx::query(
            "INSERT INTO push_inscricoes_estado \
             (inscricao_id, falhas_consecutivas, proxima_tentativa_em, quarentena_em, motivo_quarentena, atualizado_em) \
             VALUES (?, 0, 0, NULL, '', ?) \
             ON CONFLICT(inscricao_id) DO UPDATE \
                SET falhas_consecutivas = 0, \
                    proxima_tentativa_em = 0, \
                    quarentena_em = NULL, \
                    motivo_quarentena = '', \
                    atualizado_em = excluded.atualizado_em",
        )
        .bind(id_existente)
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd_push_est", e.to_string()))?;

        id_existente.clone()
    } else {
        sqlx::query(
            "INSERT INTO push_inscricoes \
             (id, pessoa, aparelho_id, sessao_web_hash, canal, destino_enc, topico_app, ativa, criado_em, atualizado_em) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
        )
        .bind(&novo_inscricao_id)
        .bind(pessoa)
        .bind(aparelho_id)
        .bind(sessao_web_hash)
        .bind(canal.como_str())
        .bind(&destino_enc)
        .bind(topico_app)
        .bind(agora_s)
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_push_insc", e.to_string()))?;

        sqlx::query(
            "INSERT INTO push_inscricoes_estado \
             (inscricao_id, falhas_consecutivas, proxima_tentativa_em, atualizado_em) \
             VALUES (?, 0, 0, ?)",
        )
        .bind(&novo_inscricao_id)
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_push_est", e.to_string()))?;

        novo_inscricao_id
    };

    // Teto por pessoa: passou de `MAX_INSCRICOES_ATIVAS_PESSOA` ativas, saem as
    // mais antigas na mesma transação; a nova nunca é recusada (é o navegador/aparelho em uso).
    // Cada registro mantém o teto, então a janela lida (teto + folga, com `LIMIT`) basta.
    let ativas: Vec<String> = sqlx::query(
        "SELECT id FROM push_inscricoes \
          WHERE pessoa = ? AND ativa = 1 \
          ORDER BY atualizado_em DESC, criado_em DESC, id DESC \
          LIMIT ?",
    )
    .bind(pessoa)
    .bind(MAX_INSCRICOES_ATIVAS_PESSOA + FOLGA_TETO_INSCRICOES)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
    .into_iter()
    .filter_map(|r| r.try_get::<String, _>("id").ok())
    .collect();
    let teto = usize::try_from(MAX_INSCRICOES_ATIVAS_PESSOA).unwrap_or(64);
    for velha in ativas.iter().skip(teto).filter(|id| **id != inscricao_id) {
        sqlx::query("DELETE FROM push_inscricoes WHERE id = ? AND pessoa = ?")
            .bind(velha)
            .bind(pessoa)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_push_teto", e.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
    Ok(inscricao_id)
}

/// Preferências de push e janela de silêncio (DND) da pessoa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PreferenciasPush {
    pub duvida: bool,
    pub permissao: bool,
    pub aviso: bool,
    pub entrega: bool,
    pub silencio_inicio_min: Option<u16>,
    pub silencio_fim_min: Option<u16>,
    pub fuso_iana: String,
}

impl Default for PreferenciasPush {
    fn default() -> Self {
        Self {
            duvida: true,
            permissao: true,
            aviso: true,
            entrega: true,
            silencio_inicio_min: None,
            silencio_fim_min: None,
            fuso_iana: "UTC".to_owned(),
        }
    }
}

/// Atualiza preferências e janela de silêncio/DND em `push_preferencias`.
pub async fn salvar_preferencias_push(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    prefs: &PreferenciasPush,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    if prefs.silencio_inicio_min.is_some() != prefs.silencio_fim_min.is_some() {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_silencio_invalido",
            "silencio_inicio_min e silencio_fim_min devem ser ambos informados ou ambos nulos",
        ));
    }
    if let Some(ini) = prefs.silencio_inicio_min
        && ini > 1439
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_silencio_invalido",
            "silencio_inicio_min deve estar entre 0 e 1439",
        ));
    }
    if let Some(fim) = prefs.silencio_fim_min
        && fim > 1439
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_silencio_invalido",
            "silencio_fim_min deve estar entre 0 e 1439",
        ));
    }

    sqlx::query(
        "INSERT INTO push_preferencias \
         (pessoa, duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min, fuso_iana, atualizado_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(pessoa) DO UPDATE \
            SET duvida = excluded.duvida, \
                permissao = excluded.permissao, \
                aviso = excluded.aviso, \
                entrega = excluded.entrega, \
                silencio_inicio_min = excluded.silencio_inicio_min, \
                silencio_fim_min = excluded.silencio_fim_min, \
                fuso_iana = excluded.fuso_iana, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(pessoa)
    .bind(i64::from(prefs.duvida))
    .bind(i64::from(prefs.permissao))
    .bind(i64::from(prefs.aviso))
    .bind(i64::from(prefs.entrega))
    .bind(prefs.silencio_inicio_min.map(i64::from))
    .bind(prefs.silencio_fim_min.map(i64::from))
    .bind(&prefs.fuso_iana)
    .bind(agora_s)
    .execute(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upsert_prefs", e.to_string()))?;
    Ok(())
}

/// Registra foco ativo em primeiro plano de um aparelho sobre um recurso (para supressão de `15 s`),
/// validando em `BEGIN IMMEDIATE` que a conta está ativa e o aparelho pertence à pessoa sem revogação.
pub async fn registrar_foco_ativo(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    aparelho_id: &str,
    recurso_tipo: &str,
    recurso_id: &str,
    agora_s: i64,
) -> Result<(), ErroClienteNativo> {
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;

    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    let linha = sqlx::query(
        "SELECT sd.pessoa, sd.revogado_em, sd.versao_seguranca AS sd_vseg, \
                sd.epoca_aparelhos AS sd_ep_ap, sd.epoca_seguranca_global AS sd_ep_gl, \
                c.estado AS conta_estado, c.versao_seguranca AS c_vseg, c.epoca_aparelhos AS c_ep_ap \
           FROM sessoes_dispositivo sd \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE sd.aparelho_id = ?",
    )
    .bind(aparelho_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(linha) = linha else {
        return Err(ErroClienteNativo::nao_encontrado(
            "aparelho_nao_encontrado",
            "aparelho inexistente",
        ));
    };
    let dono_ap: String = linha
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let rev_ap: Option<i64> = linha
        .try_get("revogado_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_vseg: i64 = linha
        .try_get("sd_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_ap: i64 = linha
        .try_get("sd_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sd_ep_gl: i64 = linha
        .try_get("sd_ep_gl")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let conta_estado: String = linha
        .try_get("conta_estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_vseg: i64 = linha
        .try_get("c_vseg")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let c_ep_ap: i64 = linha
        .try_get("c_ep_ap")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if !igual_tempo_constante_str(&dono_ap, pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "aparelho_nao_encontrado",
            "aparelho inexistente",
        ));
    }
    if conta_estado != "ativa" {
        return Err(ErroClienteNativo::proibido(
            "conta_suspensa",
            "conta não ativa não pode registrar foco ativo",
        ));
    }
    if rev_ap.is_some() || sd_vseg != c_vseg || sd_ep_ap != c_ep_ap || sd_ep_gl != epoca_global {
        return Err(ErroClienteNativo::nao_autenticado(
            CODIGO_APARELHO_REVOGADO,
            "aparelho revogado não pode registrar foco ativo",
        ));
    }

    sqlx::query(
        "INSERT INTO push_foco_ativo (pessoa, aparelho_id, recurso_tipo, recurso_id, visto_foco_em) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT(pessoa, aparelho_id) DO UPDATE \
            SET recurso_tipo = excluded.recurso_tipo, \
                recurso_id = excluded.recurso_id, \
                visto_foco_em = excluded.visto_foco_em",
    )
    .bind(pessoa)
    .bind(aparelho_id)
    .bind(recurso_tipo)
    .bind(recurso_id)
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upsert_foco", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
    Ok(())
}

/// Avalia se o minuto local do dia (`0..=1439`) está dentro da janela de silêncio/DND
/// (suporta virada da meia-noite, ex.: `22:00..07:00`).
pub fn esta_em_horario_silencio(
    minuto_local_dia: u16,
    inicio: Option<i64>,
    fim: Option<i64>,
) -> bool {
    let (Some(ini), Some(f)) = (inicio, fim) else {
        return false;
    };
    let m = i64::from(minuto_local_dia);
    if ini == f {
        return false;
    }
    if ini < f {
        m >= ini && m < f
    } else {
        m >= ini || m < f
    }
}

/// Motivo determinístico de supressão global de um despacho de push.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoSupressaoPush {
    PreferenciaDesligada,
    HorarioSilencio,
    FocoAtivo,
}

/// Teto de inscrições ativas por pessoa: ao passar, `registrar_inscricao_push`
/// descarta as mais antigas.
pub const MAX_INSCRICOES_ATIVAS_PESSOA: i64 = 64;

/// Folga da janela lida ao aplicar o teto (o teto vale a cada registro; a folga cobre corrida).
const FOLGA_TETO_INSCRICOES: i64 = 8;

/// Inscrições lidas por envio: o teto por pessoa; as mais recentes primeiro.
pub const MAX_INSCRICOES_POR_ENVIO: i64 = MAX_INSCRICOES_ATIVAS_PESSOA;

/// Pedido de despacho neutro para todas as inscrições elegíveis de uma pessoa.
#[derive(Debug, Clone)]
pub struct PedidoRoteamentoPush<'a> {
    pub pessoa: &'a str,
    pub payload: PayloadPushNeutro,
    pub recurso_tipo: &'a str,
    pub recurso_id: &'a str,
    pub chave_dedup: &'a str,
    pub collapse_id: Option<&'a str>,
    pub excluir_aparelho_id: Option<&'a str>,
    /// Deslocamento em minutos do fuso da pessoa em relação ao UTC (ex.: `-180` para BRT).
    pub deslocamento_fuso_min: i32,
    pub agora_s: i64,
}

/// Relatório detalhado do despacho de push neutro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatorioEnvioPush {
    pub suprimido_global: Option<MotivoSupressaoPush>,
    pub adiar_s: Option<i64>,
    pub enviados: usize,
    pub falhas_temporarias: usize,
    pub removidos_410: usize,
    pub falhas_provedor: usize,
    pub alertas_provedor: Vec<AlertaCredencialProvedor>,
    pub ignorados_dedup: usize,
    pub ignorados_backoff_ou_quarentena: usize,
}

fn classificar_erro_transporte_push(erro: &ErroClienteNativo) -> ResultadoEnvioPush {
    if erro.pode_repetir {
        return ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: erro.status,
            retry_after_s: None,
        };
    }
    let eh_destino_invalido = matches!(
        erro.codigo.as_str(),
        "apns_token_invalido"
            | "apns_canal_invalido"
            | "fcm_token_invalido"
            | "fcm_canal_invalido"
            | "web_push_canal_invalido"
            | "web_push_destino_invalido"
            | "web_push_endpoint_invalido"
            | "web_push_https_obrigatorio"
            | "web_push_ssrf_bloqueado"
            | "web_push_sni_invalido"
            | "web_push_p256dh_invalido"
            | "web_push_auth_invalido"
    );
    if eh_destino_invalido {
        return ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: erro.status,
            motivo: erro.codigo.clone(),
        };
    }
    ResultadoEnvioPush::ErroCredencialProvedor {
        codigo_http: erro.status,
        motivo: erro.codigo.clone(),
    }
}

struct RegistroTrilhaPush<'a> {
    inscricao_id: &'a str,
    pessoa: &'a str,
    canal: CanalPush,
    payload: &'a PayloadPushNeutro,
    estado: &'a str,
    codigo_http: Option<u16>,
    agora_s: i64,
}

async fn gravar_trilha_push(
    pool_eventos: &SqlitePool,
    reg: RegistroTrilhaPush<'_>,
) -> Result<(), ErroClienteNativo> {
    sqlx::query(
        "INSERT INTO push_entregas \
         (inscricao_id, pessoa, canal, categoria, ref_opaca, estado, codigo_http, criado_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(reg.inscricao_id)
    .bind(reg.pessoa)
    .bind(reg.canal.como_str())
    .bind(reg.payload.categoria().como_str())
    .bind(reg.payload.ref_opaca().como_str())
    .bind(reg.estado)
    .bind(reg.codigo_http.map(i64::from))
    .bind(reg.agora_s)
    .execute(pool_eventos)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_push_ent", e.to_string()))?;
    Ok(())
}

/// Calcula o backoff exponencial limitado a `3600 s` (`30, 60, 120, 240, ...`).
pub fn calcular_backoff_push_s(falhas_consecutivas: i64, retry_after_s: Option<u64>) -> i64 {
    let exp = u32::try_from(falhas_consecutivas.saturating_sub(1).clamp(0, 10)).unwrap_or(0);
    let calc = BACKOFF_BASE_PUSH_S
        .saturating_mul(1_i64.checked_shl(exp).unwrap_or(i64::MAX))
        .min(BACKOFF_TETO_PUSH_S);
    let hint = retry_after_s
        .and_then(|s| i64::try_from(s).ok())
        .unwrap_or(0)
        .min(BACKOFF_TETO_PUSH_S);
    calc.max(hint)
}

/// Roteia um [`PayloadPushNeutro`] respeitando a regra inviolável, preferências, DND,
/// foco ativo (`15 s`), deduplicação, backoff exponencial e quarentena automática em `410 Gone`.
pub async fn enviar_push_neutro(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    cofre: &Cofre,
    enviador: &dyn EnviadorPush,
    pedido: PedidoRoteamentoPush<'_>,
) -> Result<RelatorioEnvioPush, ErroClienteNativo> {
    // Valida previamente a serialização estritamente neutra, fuso e `collapse_id` opaco
    let _ = pedido.payload.serializar_json_neutro()?;
    if !(-720..=840).contains(&pedido.deslocamento_fuso_min) {
        return Err(ErroClienteNativo::entrada_invalida(
            "push_fuso_invalido",
            "deslocamento_fuso_min deve estar entre -720 e +840 minutos",
        ));
    }
    if let Some(cid) = pedido.collapse_id {
        validar_collapse_id_opaco(cid)?;
    }

    let mut rel = RelatorioEnvioPush {
        suprimido_global: None,
        adiar_s: None,
        enviados: 0,
        falhas_temporarias: 0,
        removidos_410: 0,
        falhas_provedor: 0,
        alertas_provedor: Vec::new(),
        ignorados_dedup: 0,
        ignorados_backoff_ou_quarentena: 0,
    };

    // Conta não ativa nunca recebe push (`M1-04`)
    let conta_ativa: Option<i64> =
        sqlx::query("SELECT 1 AS ok FROM auth_contas WHERE pessoa = ? AND estado = 'ativa'")
            .bind(pedido.pessoa)
            .fetch_optional(pool_nucleo)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("ok").ok());
    if conta_ativa.is_none() {
        return Ok(rel);
    }

    // Avalia supressão global (exceto `leitura`, que é sincronização silenciosa de badge/estado)
    if !pedido.payload.categoria().eh_silenciosa() {
        let pref = sqlx::query(
            "SELECT duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min \
               FROM push_preferencias WHERE pessoa = ?",
        )
        .bind(pedido.pessoa)
        .fetch_optional(pool_nucleo)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

        if let Some(p) = pref {
            let ligada = match pedido.payload.categoria() {
                CategoriaPush::Duvida => p.try_get::<i64, _>("duvida").unwrap_or(1) == 1,
                CategoriaPush::Permissao => p.try_get::<i64, _>("permissao").unwrap_or(1) == 1,
                CategoriaPush::Aviso => p.try_get::<i64, _>("aviso").unwrap_or(1) == 1,
                CategoriaPush::Entrega => p.try_get::<i64, _>("entrega").unwrap_or(1) == 1,
                CategoriaPush::Leitura => true,
            };
            if !ligada {
                rel.suprimido_global = Some(MotivoSupressaoPush::PreferenciaDesligada);
                return Ok(rel);
            }
            let ini: Option<i64> = p.try_get("silencio_inicio_min").ok().flatten();
            let fim: Option<i64> = p.try_get("silencio_fim_min").ok().flatten();
            let seg_local = pedido
                .agora_s
                .saturating_add(i64::from(pedido.deslocamento_fuso_min) * 60)
                .rem_euclid(86_400);
            let min_local = u16::try_from(seg_local / 60).unwrap_or(0);
            if esta_em_horario_silencio(min_local, ini, fim) {
                rel.suprimido_global = Some(MotivoSupressaoPush::HorarioSilencio);
                return Ok(rel);
            }
        }

        // Supressão por foco ativo nos últimos 15 s no mesmo recurso (`CM-25.2`)
        let limite_foco = pedido.agora_s.saturating_sub(JANELA_FOCO_ATIVO_S);
        let foco = sqlx::query(
            "SELECT 1 FROM push_foco_ativo \
              WHERE pessoa = ? AND recurso_tipo = ? AND recurso_id = ? AND visto_foco_em >= ? \
              LIMIT 1",
        )
        .bind(pedido.pessoa)
        .bind(pedido.recurso_tipo)
        .bind(pedido.recurso_id)
        .bind(limite_foco)
        .fetch_optional(pool_nucleo)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

        if foco.is_some() {
            rel.suprimido_global = Some(MotivoSupressaoPush::FocoAtivo);
            rel.adiar_s = Some(ADIAMENTO_FOCO_ATIVO_S);
            return Ok(rel);
        }
    }

    let epoca_global: i64 =
        sqlx::query("SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1")
            .fetch_optional(pool_nucleo)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
            .and_then(|r| r.try_get("epoca_seguranca_global").ok())
            .unwrap_or(1);

    let inscricoes = sqlx::query(
        "SELECT i.id, i.aparelho_id, i.canal, i.destino_enc, \
                COALESCE(e.proxima_tentativa_em, 0) AS prox_em, \
                e.quarentena_em \
           FROM push_inscricoes i \
           JOIN auth_contas c ON c.pessoa = i.pessoa AND c.estado = 'ativa' \
      LEFT JOIN sessoes_dispositivo sd ON sd.aparelho_id = i.aparelho_id \
      LEFT JOIN sessoes_web sw ON sw.sessao_hash = i.sessao_web_hash \
      LEFT JOIN push_inscricoes_estado e ON e.inscricao_id = i.id \
          WHERE i.pessoa = ? \
            AND i.ativa = 1 \
            AND (i.aparelho_id IS NULL OR ( \
                sd.pessoa = i.pessoa \
                AND sd.revogado_em IS NULL \
                AND sd.versao_seguranca = c.versao_seguranca \
                AND sd.epoca_aparelhos = c.epoca_aparelhos \
                AND sd.epoca_seguranca_global = ? \
            )) \
            AND (i.sessao_web_hash IS NULL OR ( \
                sw.pessoa = i.pessoa \
                AND sw.revogada_em IS NULL \
                AND sw.expira_em > ? \
                AND sw.versao_seguranca = c.versao_seguranca \
                AND sw.epoca_seguranca_global = ? \
            )) \
          ORDER BY i.atualizado_em DESC, i.criado_em DESC \
          LIMIT ?",
    )
    .bind(pedido.pessoa)
    .bind(epoca_global)
    .bind(pedido.agora_s)
    .bind(epoca_global)
    .bind(MAX_INSCRICOES_POR_ENVIO)
    .fetch_all(pool_nucleo)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let escopo_cofre = EscopoCofre::Pessoa(pedido.pessoa.to_owned());

    for row in inscricoes {
        let inscricao_id: String = row
            .try_get("id")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let ap_id: Option<String> = row.try_get("aparelho_id").ok().flatten();
        if let (Some(excluir), Some(atual)) = (pedido.excluir_aparelho_id, ap_id.as_deref())
            && excluir == atual
        {
            continue;
        }

        let canal_str: String = row
            .try_get("canal")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let Some(canal) = CanalPush::parse(&canal_str) else {
            continue;
        };
        // M1-WIRE-2: o Web Push é `userVisibleOnly` e o service worker só mostra
        // o que é visível; categoria silenciosa (`leitura`) nunca vai para `web_push` (o navegador
        // se acerta por SSE e delta). Nos canais nativos segue como push silencioso.
        if canal == CanalPush::WebPush && pedido.payload.categoria().eh_silenciosa() {
            continue;
        }
        let destino_enc: String = row
            .try_get("destino_enc")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let prox_em: i64 = row.try_get("prox_em").unwrap_or(0);
        let quarentena_em: Option<i64> = row.try_get("quarentena_em").ok().flatten();

        if quarentena_em.is_some() || prox_em > pedido.agora_s {
            rel.ignorados_backoff_ou_quarentena += 1;
            gravar_trilha_push(
                pool_eventos,
                RegistroTrilhaPush {
                    inscricao_id: &inscricao_id,
                    pessoa: pedido.pessoa,
                    canal,
                    payload: &pedido.payload,
                    estado: "suprimido",
                    codigo_http: None,
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            continue;
        }

        // Deduplicação atômica por (inscricao_id, chave_dedup)
        if !pedido.chave_dedup.is_empty() {
            let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
            sqlx::query("DELETE FROM push_dedup_chaves WHERE inscricao_id = ? AND expira_em <= ?")
                .bind(&inscricao_id)
                .bind(pedido.agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_dedup", e.to_string()))?;

            let ins = sqlx::query(
                "INSERT INTO push_dedup_chaves (inscricao_id, chave_dedup, expira_em) \
                 VALUES (?, ?, ?) \
                 ON CONFLICT(inscricao_id, chave_dedup) DO NOTHING",
            )
            .bind(&inscricao_id)
            .bind(pedido.chave_dedup)
            .bind(pedido.agora_s.saturating_add(TTL_DEDUP_PUSH_S))
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_dedup", e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

            if ins.rows_affected() != 1 {
                rel.ignorados_dedup += 1;
                gravar_trilha_push(
                    pool_eventos,
                    RegistroTrilhaPush {
                        inscricao_id: &inscricao_id,
                        pessoa: pedido.pessoa,
                        canal,
                        payload: &pedido.payload,
                        estado: "suprimido",
                        codigo_http: None,
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
                continue;
            }
        }

        let Some(destino_claro) = cofre.abrir_no_escopo(&escopo_cofre, &destino_enc) else {
            if !pedido.chave_dedup.is_empty() {
                let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
                sqlx::query(
                    "DELETE FROM push_dedup_chaves WHERE inscricao_id = ? AND chave_dedup = ?",
                )
                .bind(&inscricao_id)
                .bind(pedido.chave_dedup)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_del_dedup", e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            }
            rel.falhas_temporarias += 1;
            continue;
        };

        let envelope = EnvelopePushProvedor::construir(canal, &pedido.payload);
        // Garantia dupla em runtime de neutralidade antes de qualquer envio externo
        let _ = envelope.serializar_json_verificado()?;

        // Achado A: nunca propagar `?` do transporte externo — tratar erro por inscrição sem
        // derrubar o laço das demais inscrições (FCM/APNs/Web Push).
        let resultado = match enviador.enviar(canal, &destino_claro, &envelope, pedido.collapse_id)
        {
            Ok(r) => r,
            Err(erro) => classificar_erro_transporte_push(&erro),
        };
        match resultado {
            ResultadoEnvioPush::Enviado { codigo_http } => {
                let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
                sqlx::query(
                    "UPDATE push_inscricoes SET ultimo_envio_em = ?, atualizado_em = ? WHERE id = ?",
                )
                .bind(pedido.agora_s)
                .bind(pedido.agora_s)
                .bind(&inscricao_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                sqlx::query(
                    "INSERT INTO push_inscricoes_estado \
                     (inscricao_id, falhas_consecutivas, proxima_tentativa_em, atualizado_em) \
                     VALUES (?, 0, 0, ?) \
                     ON CONFLICT(inscricao_id) DO UPDATE \
                        SET falhas_consecutivas = 0, proxima_tentativa_em = 0, atualizado_em = excluded.atualizado_em",
                )
                .bind(&inscricao_id)
                .bind(pedido.agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

                rel.enviados += 1;
                gravar_trilha_push(
                    pool_eventos,
                    RegistroTrilhaPush {
                        inscricao_id: &inscricao_id,
                        pessoa: pedido.pessoa,
                        canal,
                        payload: &pedido.payload,
                        estado: "enviado",
                        codigo_http: Some(codigo_http),
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
            }
            ResultadoEnvioPush::FalhaTemporaria {
                codigo_http,
                retry_after_s,
            } => {
                let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
                if !pedido.chave_dedup.is_empty() {
                    sqlx::query(
                        "DELETE FROM push_dedup_chaves WHERE inscricao_id = ? AND chave_dedup = ?",
                    )
                    .bind(&inscricao_id)
                    .bind(pedido.chave_dedup)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        ErroClienteNativo::erro_interno("sqlite_del_dedup", e.to_string())
                    })?;
                }
                // Incremento atômico em SQL para eliminar lost update sob falhas concorrentes (`M1-09`)
                sqlx::query(
                    "INSERT INTO push_inscricoes_estado \
                     (inscricao_id, falhas_consecutivas, proxima_tentativa_em, atualizado_em) \
                     VALUES (?, 1, 0, ?) \
                     ON CONFLICT(inscricao_id) DO UPDATE \
                        SET falhas_consecutivas = push_inscricoes_estado.falhas_consecutivas + 1, \
                            atualizado_em = excluded.atualizado_em",
                )
                .bind(&inscricao_id)
                .bind(pedido.agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

                let novas_falhas: i64 = sqlx::query(
                    "SELECT falhas_consecutivas FROM push_inscricoes_estado WHERE inscricao_id = ?",
                )
                .bind(&inscricao_id)
                .fetch_one(&mut *tx)
                .await
                .and_then(|r| r.try_get("falhas_consecutivas"))
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

                let backoff = calcular_backoff_push_s(novas_falhas, retry_after_s);
                let prox = pedido.agora_s.saturating_add(backoff);
                let em_quarentena = novas_falhas >= MAX_FALHAS_CONSECUTIVAS_PUSH;

                if em_quarentena {
                    sqlx::query(
                        "UPDATE push_inscricoes SET ativa = 0, atualizado_em = ? WHERE id = ?",
                    )
                    .bind(pedido.agora_s)
                    .bind(&inscricao_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                }
                sqlx::query(
                    "UPDATE push_inscricoes_estado \
                        SET proxima_tentativa_em = ?, \
                            quarentena_em = COALESCE(quarentena_em, ?), \
                            motivo_quarentena = CASE \
                                WHEN ? != '' THEN ? \
                                ELSE motivo_quarentena \
                            END, \
                            atualizado_em = ? \
                      WHERE inscricao_id = ?",
                )
                .bind(prox)
                .bind(if em_quarentena {
                    Some(pedido.agora_s)
                } else {
                    None
                })
                .bind(if em_quarentena {
                    "falhas_consecutivas_excedidas"
                } else {
                    ""
                })
                .bind(if em_quarentena {
                    "falhas_consecutivas_excedidas"
                } else {
                    ""
                })
                .bind(pedido.agora_s)
                .bind(&inscricao_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

                rel.falhas_temporarias += 1;
                gravar_trilha_push(
                    pool_eventos,
                    RegistroTrilhaPush {
                        inscricao_id: &inscricao_id,
                        pessoa: pedido.pessoa,
                        canal,
                        payload: &pedido.payload,
                        estado: "falha_temporaria",
                        codigo_http: Some(codigo_http),
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
            }
            ResultadoEnvioPush::InscricaoInvalida410 {
                codigo_http,
                motivo,
            } => {
                let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
                if !pedido.chave_dedup.is_empty() {
                    sqlx::query(
                        "DELETE FROM push_dedup_chaves WHERE inscricao_id = ? AND chave_dedup = ?",
                    )
                    .bind(&inscricao_id)
                    .bind(pedido.chave_dedup)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        ErroClienteNativo::erro_interno("sqlite_del_dedup", e.to_string())
                    })?;
                }
                sqlx::query("UPDATE push_inscricoes SET ativa = 0, atualizado_em = ? WHERE id = ?")
                    .bind(pedido.agora_s)
                    .bind(&inscricao_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                sqlx::query(
                    "INSERT INTO push_inscricoes_estado \
                     (inscricao_id, falhas_consecutivas, proxima_tentativa_em, quarentena_em, motivo_quarentena, atualizado_em) \
                     VALUES (?, 1, 0, ?, ?, ?) \
                     ON CONFLICT(inscricao_id) DO UPDATE \
                        SET falhas_consecutivas = push_inscricoes_estado.falhas_consecutivas + 1, \
                            quarentena_em = COALESCE(push_inscricoes_estado.quarentena_em, excluded.quarentena_em), \
                            motivo_quarentena = excluded.motivo_quarentena, \
                            atualizado_em = excluded.atualizado_em",
                )
                .bind(&inscricao_id)
                .bind(pedido.agora_s)
                .bind(&motivo)
                .bind(pedido.agora_s)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

                rel.removidos_410 += 1;
                gravar_trilha_push(
                    pool_eventos,
                    RegistroTrilhaPush {
                        inscricao_id: &inscricao_id,
                        pessoa: pedido.pessoa,
                        canal,
                        payload: &pedido.payload,
                        estado: "removido_410",
                        codigo_http: Some(codigo_http),
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
            }
            ResultadoEnvioPush::ErroCredencialProvedor {
                codigo_http,
                motivo,
            } => {
                // Achado E: erro de credencial/configuração do provedor NÃO pune nem coloca
                // a inscrição em quarentena; remove dedup da rodada para permitir reenvio
                // quando a credencial for restaurada e emite alerta operacional no relatório.
                if !pedido.chave_dedup.is_empty() {
                    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
                    sqlx::query(
                        "DELETE FROM push_dedup_chaves WHERE inscricao_id = ? AND chave_dedup = ?",
                    )
                    .bind(&inscricao_id)
                    .bind(pedido.chave_dedup)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        ErroClienteNativo::erro_interno("sqlite_del_dedup", e.to_string())
                    })?;
                    tx.commit().await.map_err(|e| {
                        ErroClienteNativo::erro_interno("sqlite_commit", e.to_string())
                    })?;
                }

                rel.falhas_provedor += 1;
                rel.alertas_provedor.push(AlertaCredencialProvedor {
                    canal,
                    codigo_http,
                    motivo,
                });
                gravar_trilha_push(
                    pool_eventos,
                    RegistroTrilhaPush {
                        inscricao_id: &inscricao_id,
                        pessoa: pedido.pessoa,
                        canal,
                        payload: &pedido.payload,
                        estado: "falha_temporaria",
                        codigo_http: Some(codigo_http),
                        agora_s: pedido.agora_s,
                    },
                )
                .await?;
            }
        }
    }

    Ok(rel)
}

/// Pedido para marcar leitura monotônica e espelhar push silencioso aos demais aparelhos (`CM-26`).
#[derive(Debug, Clone)]
pub struct PedidoMarcarLeituraEspelhar<'a> {
    pub pessoa: &'a str,
    pub aparelho_origem_id: Option<&'a str>,
    pub recurso_tipo: &'a str,
    pub recurso_id: &'a str,
    pub lido_ate_seq: u64,
    pub pendentes_restantes: u32,
    pub agora_s: i64,
}

/// Atualiza monotonicamente `estados_leitura` e espelha push silencioso `cat: "leitura"` para
/// os demais aparelhos da mesma pessoa (`CM-26`).
pub async fn marcar_leitura_e_espelhar(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    cofre: &Cofre,
    enviador: &dyn EnviadorPush,
    pedido: PedidoMarcarLeituraEspelhar<'_>,
) -> Result<(u64, RelatorioEnvioPush), ErroClienteNativo> {
    let PedidoMarcarLeituraEspelhar {
        pessoa,
        aparelho_origem_id,
        recurso_tipo,
        recurso_id,
        lido_ate_seq,
        pendentes_restantes,
        agora_s,
    } = pedido;
    let seq_i64 = i64::try_from(lido_ate_seq).map_err(|_| {
        ErroClienteNativo::entrada_invalida("leitura_seq_invalido", "seq fora da faixa i64")
    })?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    sqlx::query(
        "INSERT INTO estados_leitura (pessoa, recurso_tipo, recurso_id, lido_ate_seq, atualizado_em) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT(pessoa, recurso_tipo, recurso_id) DO UPDATE \
            SET lido_ate_seq = CASE \
                    WHEN excluded.lido_ate_seq > estados_leitura.lido_ate_seq \
                    THEN excluded.lido_ate_seq \
                    ELSE estados_leitura.lido_ate_seq \
                END, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(pessoa)
    .bind(recurso_tipo)
    .bind(recurso_id)
    .bind(seq_i64)
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upsert_leitura", e.to_string()))?;

    let seq_efetivo: i64 = sqlx::query(
        "SELECT lido_ate_seq FROM estados_leitura \
          WHERE pessoa = ? AND recurso_tipo = ? AND recurso_id = ?",
    )
    .bind(pessoa)
    .bind(recurso_tipo)
    .bind(recurso_id)
    .fetch_one(&mut *tx)
    .await
    .and_then(|r| r.try_get("lido_ate_seq"))
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    let ref_opaca = RefOpacaPush::gerar()?;
    let payload = PayloadPushNeutro::novo(ref_opaca, CategoriaPush::Leitura, pendentes_restantes);
    let collapse = derivar_collapse_id_opaco(pessoa, recurso_tipo, recurso_id);
    let dedup = format!("leitura:{collapse}:{seq_efetivo}");

    let rel = enviar_push_neutro(
        pool_nucleo,
        pool_eventos,
        cofre,
        enviador,
        PedidoRoteamentoPush {
            pessoa,
            payload,
            recurso_tipo,
            recurso_id,
            chave_dedup: &dedup,
            collapse_id: Some(&collapse),
            excluir_aparelho_id: aparelho_origem_id,
            deslocamento_fuso_min: 0,
            agora_s,
        },
    )
    .await?;

    Ok((u64::try_from(seq_efetivo).unwrap_or(0), rel))
}
