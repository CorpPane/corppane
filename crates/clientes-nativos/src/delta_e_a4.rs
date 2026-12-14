//! Sincronização delta versionada (`g1:<n>`) e guarda servidor-side `A4` (`CM-28`, `CM-29`, `CM-30`).
//!
//! - [`CursorDelta`]: parser/formatador estrito `g1:<n>` (rejeita cursores sem versão, zeros à
//!   esquerda ou regressivos) com comparação monotônica;
//! - [`sincronizar_delta`]: paginação determinística sobre `eventos_consumo` (`seq_global > n`,
//!   sem perda nem duplicação, limite `<= 1000`, `ressincronizar` fora da retenção de 7 dias ou
//!   cursor inválido/adiantado, sem `COUNT(*)`);
//! - [`validar_guarda_a4`]: valida `visto_ate_evento_id <= ultimo_seq_entregue`, monotonicidade
//!   estrita de avanço, rebaixamento unilateral de `origem_entrada` (nunca eleva privilégio) e
//!   as 4 condições cumulativas de confirmação humana em 2 passos (`CM-28.4`).

use std::fmt;

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::{
    ErroClienteNativo, EventoSegurancaAparelho, iniciar_tx_imediata, registrar_evento_seguranca,
    tem_controle_c0_c1,
};

/// Prefixo versionado canônico do cursor delta (`CM-29`).
pub const PREFIXO_CURSOR_DELTA: &str = "g1:";

/// Teto máximo de eventos por página delta (`CM-29`).
pub const MAX_LIMITE_DELTA: u32 = 1000;

/// Janela de retenção da linha do tempo delta (`7 dias`).
pub const RETENCAO_DELTA_S: i64 = 7 * 86_400;

/// Cursor global monotônico versionado (`g1:<seq>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CursorDelta {
    seq: u64,
}

impl CursorDelta {
    pub const ZERO: Self = Self { seq: 0 };

    pub const fn novo(seq: u64) -> Self {
        Self { seq }
    }

    pub const fn seq(self) -> u64 {
        self.seq
    }

    /// Interpreta estritamente `g1:<n>` rejeitando cursores sem versão, negativos, espaços,
    /// sinais ou zeros à esquerda (`g1:01`).
    pub fn parse_estrito(s: &str) -> Result<Self, ErroClienteNativo> {
        if tem_controle_c0_c1(s) {
            return Err(ErroClienteNativo::conflito(
                "a4_cursor_invalido",
                "cursor delta contém caracteres de controle",
            ));
        }
        let Some(resto) = s.strip_prefix(PREFIXO_CURSOR_DELTA) else {
            return Err(ErroClienteNativo::conflito(
                "a4_cursor_invalido",
                "cursor delta deve usar formato versionado g1:<n>",
            ));
        };
        if resto.is_empty() || !resto.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErroClienteNativo::conflito(
                "a4_cursor_invalido",
                "sequência do cursor delta deve conter apenas dígitos decimais",
            ));
        }
        if resto.len() > 1 && resto.starts_with('0') {
            return Err(ErroClienteNativo::conflito(
                "a4_cursor_invalido",
                "cursor delta não aceita zeros à esquerda",
            ));
        }
        let seq = resto.parse::<u64>().map_err(|_| {
            ErroClienteNativo::conflito(
                "a4_cursor_invalido",
                "sequência numérica do cursor delta fora da faixa u64",
            )
        })?;
        Ok(Self { seq })
    }

    /// Garante avanço monotônico (`candidato >= self`), recusando regressão com `409`.
    pub fn avancar_monotonico(self, candidato: Self) -> Result<Self, ErroClienteNativo> {
        if candidato.seq < self.seq {
            return Err(ErroClienteNativo::conflito(
                "a4_cursor_regressivo",
                format!("cursor não pode regredir de {} para {}", self, candidato),
            ));
        }
        Ok(candidato)
    }
}

impl fmt::Display for CursorDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIXO_CURSOR_DELTA}{}", self.seq)
    }
}

impl Serialize for CursorDelta {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CursorDelta {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let texto = String::deserialize(deserializer)?;
        Self::parse_estrito(&texto).map_err(serde::de::Error::custom)
    }
}

/// Modo de resposta devolvido pelo endpoint de sincronização delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoDelta {
    Delta,
    Ressincronizar,
}

/// Motivo determinístico para o servidor orientar ressincronização completa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoRessincronizar {
    CursorInvalidoOuAusente,
    ForaDaRetencao,
    CursorAdiantado,
}

/// Item de evento devolvido numa página delta ordenada por `seq_global ASC`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EventoDeltaItem {
    pub seq_global: u64,
    pub cursor: CursorDelta,
    pub evento_id: Option<i64>,
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub nome: String,
    pub hora: String,
    pub envelope_json: String,
    pub criado_em: i64,
}

/// Pedido de sincronização delta para uma credencial de pessoa.
#[derive(Debug, Clone)]
pub struct PedidoSincronizarDelta<'a> {
    pub pessoa: &'a str,
    pub credencial_ref: &'a str,
    pub cursor_str: Option<&'a str>,
    pub limite: u32,
    pub agora_s: i64,
}

/// Resposta da sincronização delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaSincronizarDelta {
    pub modo: ModoDelta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivo_ressincronizar: Option<MotivoRessincronizar>,
    pub proximo_cursor: CursorDelta,
    pub tem_mais: bool,
    pub eventos: Vec<EventoDeltaItem>,
}

/// Registra de forma monotônica em `a4_entregas_cursor` o maior `seq_global` entregue à credencial.
pub async fn registrar_entrega_a4(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    credencial_ref: &str,
    seq_entregue: u64,
    agora_s: i64,
) -> Result<u64, ErroClienteNativo> {
    if credencial_ref.is_empty() || credencial_ref.len() > 128 || tem_controle_c0_c1(credencial_ref)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "credencial_ref_invalida",
            "referência de credencial inválida para cursor A4",
        ));
    }
    let seq_i64 = i64::try_from(seq_entregue).map_err(|_| {
        ErroClienteNativo::entrada_invalida("a4_cursor_invalido", "seq excede faixa i64")
    })?;

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    sqlx::query(
        "INSERT INTO a4_entregas_cursor \
         (pessoa, credencial_ref, ultimo_seq_entregue, ultimo_visto_confirmado, atualizado_em) \
         VALUES (?, ?, ?, 0, ?) \
         ON CONFLICT(pessoa, credencial_ref) DO UPDATE \
            SET ultimo_seq_entregue = CASE \
                    WHEN excluded.ultimo_seq_entregue > a4_entregas_cursor.ultimo_seq_entregue \
                    THEN excluded.ultimo_seq_entregue \
                    ELSE a4_entregas_cursor.ultimo_seq_entregue \
                END, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(pessoa)
    .bind(credencial_ref)
    .bind(seq_i64)
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upsert_a4", e.to_string()))?;

    let atual: i64 = sqlx::query(
        "SELECT ultimo_seq_entregue FROM a4_entregas_cursor WHERE pessoa = ? AND credencial_ref = ?",
    )
    .bind(pessoa)
    .bind(credencial_ref)
    .fetch_one(&mut *tx)
    .await
    .and_then(|r| r.try_get("ultimo_seq_entregue"))
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
    Ok(u64::try_from(atual).unwrap_or(0))
}

/// Executa paginação determinística sobre `eventos_consumo` (`seq_global > n`, sem `COUNT(*)`),
/// avançando `a4_entregas_cursor` para a credencial atendida.
pub async fn sincronizar_delta(
    pool_eventos: &SqlitePool,
    pool_nucleo: &SqlitePool,
    pedido: PedidoSincronizarDelta<'_>,
) -> Result<RespostaSincronizarDelta, ErroClienteNativo> {
    if pedido.limite == 0 || pedido.limite > MAX_LIMITE_DELTA {
        return Err(ErroClienteNativo::entrada_invalida(
            "delta_limite_invalido",
            format!("limite delta deve estar entre 1 e {MAX_LIMITE_DELTA}"),
        ));
    }

    // M1-08: todas as leituras de eventos_consumo ocorrem num único snapshot transacional.
    let mut tx_ev = pool_eventos
        .begin()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_tx", e.to_string()))?;

    // Busca O(1) nas bordas da árvore B (`PRIMARY KEY seq_global`), zero COUNT(*).
    let min_row = sqlx::query(
        "SELECT seq_global, criado_em FROM eventos_consumo ORDER BY seq_global ASC LIMIT 1",
    )
    .fetch_optional(&mut *tx_ev)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let max_row =
        sqlx::query("SELECT seq_global FROM eventos_consumo ORDER BY seq_global DESC LIMIT 1")
            .fetch_optional(&mut *tx_ev)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let min_seq = min_row
        .as_ref()
        .and_then(|r| r.try_get::<i64, _>("seq_global").ok())
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let max_seq = max_row
        .as_ref()
        .and_then(|r| r.try_get::<i64, _>("seq_global").ok())
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let cursor = match pedido.cursor_str.map(CursorDelta::parse_estrito) {
        Some(Ok(c)) => c,
        _ => {
            tx_ev
                .commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            return Ok(RespostaSincronizarDelta {
                modo: ModoDelta::Ressincronizar,
                motivo_ressincronizar: Some(MotivoRessincronizar::CursorInvalidoOuAusente),
                proximo_cursor: CursorDelta::novo(max_seq),
                tem_mais: false,
                eventos: Vec::new(),
            });
        }
    };

    if cursor.seq() > max_seq {
        tx_ev
            .commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Ok(RespostaSincronizarDelta {
            modo: ModoDelta::Ressincronizar,
            motivo_ressincronizar: Some(MotivoRessincronizar::CursorAdiantado),
            proximo_cursor: CursorDelta::novo(max_seq),
            tem_mais: false,
            eventos: Vec::new(),
        });
    }

    let limite_retencao = pedido.agora_s.saturating_sub(RETENCAO_DELTA_S);
    let cursor_i64 = i64::try_from(cursor.seq()).unwrap_or(i64::MAX);

    // Trata também `Some("g1:0")` após poda física (`min_seq > 1`), preservando `min_seq == 1` (`1 > 1` é falso).
    if min_seq > 0 && min_seq > cursor.seq().saturating_add(1) {
        tx_ev
            .commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Ok(RespostaSincronizarDelta {
            modo: ModoDelta::Ressincronizar,
            motivo_ressincronizar: Some(MotivoRessincronizar::ForaDaRetencao),
            proximo_cursor: CursorDelta::novo(max_seq),
            tem_mais: false,
            eventos: Vec::new(),
        });
    }

    if cursor.seq() > 0 && min_seq > 0 {
        let criado_cursor: Option<i64> =
            sqlx::query("SELECT criado_em FROM eventos_consumo WHERE seq_global = ?")
                .bind(cursor_i64)
                .fetch_optional(&mut *tx_ev)
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
                .and_then(|r| r.try_get("criado_em").ok());

        if let Some(ts) = criado_cursor
            && ts < limite_retencao
        {
            tx_ev
                .commit()
                .await
                .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
            return Ok(RespostaSincronizarDelta {
                modo: ModoDelta::Ressincronizar,
                motivo_ressincronizar: Some(MotivoRessincronizar::ForaDaRetencao),
                proximo_cursor: CursorDelta::novo(max_seq),
                tem_mais: false,
                eventos: Vec::new(),
            });
        }
    }

    // M1-08: evita descarte silencioso quando cursor é g1:0 ou min_seq-1 e existem eventos
    // da pessoa posteriores ao cursor que já saíram da retenção de 7 dias (ainda não podados).
    let existe_fora_retencao: Option<i64> = sqlx::query(
        "SELECT seq_global \
           FROM eventos_consumo \
          WHERE pessoa = ? AND seq_global > ? AND criado_em < ? \
          ORDER BY seq_global ASC \
          LIMIT 1",
    )
    .bind(pedido.pessoa)
    .bind(cursor_i64)
    .bind(limite_retencao)
    .fetch_optional(&mut *tx_ev)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
    .and_then(|r| r.try_get("seq_global").ok());

    if existe_fora_retencao.is_some() {
        tx_ev
            .commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        return Ok(RespostaSincronizarDelta {
            modo: ModoDelta::Ressincronizar,
            motivo_ressincronizar: Some(MotivoRessincronizar::ForaDaRetencao),
            proximo_cursor: CursorDelta::novo(max_seq),
            tem_mais: false,
            eventos: Vec::new(),
        });
    }

    let busca_limite = i64::from(pedido.limite) + 1;
    let linhas = sqlx::query(
        "SELECT seq_global, evento_id, sessao_id, no_id, area_id, nome, hora, envelope_json, criado_em \
           FROM eventos_consumo \
          WHERE pessoa = ? AND seq_global > ? AND criado_em >= ? \
          ORDER BY seq_global ASC \
          LIMIT ?",
    )
    .bind(pedido.pessoa)
    .bind(cursor_i64)
    .bind(limite_retencao)
    .bind(busca_limite)
    .fetch_all(&mut *tx_ev)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    tx_ev
        .commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    let tem_mais = linhas.len() > usize::try_from(pedido.limite).unwrap_or(0);
    let max_itens = usize::try_from(pedido.limite).unwrap_or(0);
    let mut eventos = Vec::with_capacity(linhas.len().min(max_itens));

    for linha in linhas.into_iter().take(max_itens) {
        let seq_i64: i64 = linha
            .try_get("seq_global")
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
        let seq_u64 = u64::try_from(seq_i64).unwrap_or(0);
        eventos.push(EventoDeltaItem {
            seq_global: seq_u64,
            cursor: CursorDelta::novo(seq_u64),
            evento_id: linha.try_get("evento_id").ok().flatten(),
            sessao_id: linha.try_get("sessao_id").unwrap_or_default(),
            no_id: linha.try_get("no_id").unwrap_or_default(),
            area_id: linha.try_get("area_id").unwrap_or_default(),
            nome: linha.try_get("nome").unwrap_or_default(),
            hora: linha.try_get("hora").unwrap_or_default(),
            envelope_json: linha.try_get("envelope_json").unwrap_or_default(),
            criado_em: linha.try_get("criado_em").unwrap_or(0),
        });
    }

    let proximo_seq = eventos.last().map_or(cursor.seq(), |ev| ev.seq_global);

    if proximo_seq > 0 {
        registrar_entrega_a4(
            pool_nucleo,
            pedido.pessoa,
            pedido.credencial_ref,
            proximo_seq,
            pedido.agora_s,
        )
        .await?;
    }

    Ok(RespostaSincronizarDelta {
        modo: ModoDelta::Delta,
        motivo_ressincronizar: None,
        proximo_cursor: CursorDelta::novo(proximo_seq),
        tem_mais,
        eventos,
    })
}

/// Origem declarada ou inferida de uma interação sob a guarda `A4` (`CM-28.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemEntradaA4 {
    App,
    Notificacao,
    FilaOffline,
    Ditado,
    Compartilhar,
    Externo,
}

impl OrigemEntradaA4 {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Notificacao => "notificacao",
            Self::FilaOffline => "fila_offline",
            Self::Ditado => "ditado",
            Self::Compartilhar => "compartilhar",
            Self::Externo => "externo",
        }
    }

    /// Nível de privilégio interativo (somente `App = 2` é elegível para confirmação humana em 2 passos).
    pub const fn nivel_privilegio(self) -> u8 {
        match self {
            Self::App => 2,
            Self::Notificacao => 1,
            Self::FilaOffline | Self::Ditado | Self::Compartilhar | Self::Externo => 0,
        }
    }
}

/// Regra inviolável de `origem_entrada`: **só rebaixa privilégio, nunca eleva**.
///
/// Mesmo que o cliente declare `App`, qualquer contexto servidor não interativo (`FilaOffline`,
/// `Notificacao`, `Ditado`, `Compartilhar`, `Externo`) rebaixa a origem efetiva. E se o cliente
/// declarar uma origem menos privilegiada numa rota interativa, ela permanece rebaixada.
pub fn rebaixar_origem_entrada(
    origem_declarada: OrigemEntradaA4,
    contexto_servidor: OrigemEntradaA4,
) -> OrigemEntradaA4 {
    if contexto_servidor.nivel_privilegio() < origem_declarada.nivel_privilegio() {
        contexto_servidor
    } else if origem_declarada.nivel_privilegio() < contexto_servidor.nivel_privilegio() {
        origem_declarada
    } else {
        contexto_servidor
    }
}

/// Pedido de avaliação da guarda servidor-side `A4` (`CM-28`).
#[derive(Debug, Clone)]
pub struct PedidoGuardaA4<'a> {
    pub pessoa: &'a str,
    pub credencial_ref: &'a str,
    pub visto_ate_evento_id: &'a str,
    pub origem_declarada: OrigemEntradaA4,
    pub contexto_servidor: OrigemEntradaA4,
    /// `true` somente quando a pessoa ditou, revisou o texto na tela e clicou no botão do app (`CM-28.4`).
    pub auxiliado_por_ditado: bool,
    /// `true` apenas quando a credencial é sessão humana direta (nunca agente, rotina ou webhook).
    pub ator_humano_direto: bool,
    /// `true` somente quando o aparelho está desbloqueado na sessão ativa (`CM-28.4`, `CTM-18`).
    pub aparelho_desbloqueado: bool,
    pub exige_confirmacao_2_passos: bool,
    pub evento_alvo_seq: u64,
    pub confirmado_na_tela: bool,
    pub agora_s: i64,
}

/// Decisão consolidada da guarda `A4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DecisaoGuardaA4 {
    pub visto_confirmado: CursorDelta,
    pub origem_efetiva: OrigemEntradaA4,
    pub auxiliado_por_ditado: bool,
    pub confirmacao_2_passos_aprovada: bool,
}

/// Avalia estritamente a guarda `A4` em transação `BEGIN IMMEDIATE`:
/// 1. exige cursor versionado `g1:<n>` (rejeita sem versão com `409`);
/// 2. exige `visto_ate_evento_id <= ultimo_seq_entregue` (impede cursor forjado no futuro, `409`);
/// 3. exige avanço monotônico `visto_ate_evento_id >= ultimo_visto_confirmado` (`409`);
/// 4. aplica rebaixamento unilateral de `origem_entrada` (nunca eleva para `app`);
/// 5. valida as 4 condições cumulativas quando `exige_confirmacao_2_passos = true`.
pub async fn validar_guarda_a4(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    pedido: PedidoGuardaA4<'_>,
) -> Result<DecisaoGuardaA4, ErroClienteNativo> {
    let visto = CursorDelta::parse_estrito(pedido.visto_ate_evento_id)?;
    let origem_efetiva = rebaixar_origem_entrada(pedido.origem_declarada, pedido.contexto_servidor);

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT ultimo_seq_entregue, ultimo_visto_confirmado \
           FROM a4_entregas_cursor \
          WHERE pessoa = ? AND credencial_ref = ?",
    )
    .bind(pedido.pessoa)
    .bind(pedido.credencial_ref)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let (ultimo_entregue, ultimo_visto) = match linha {
        Some(r) => {
            let e_i64: i64 = r.try_get("ultimo_seq_entregue").unwrap_or(0);
            let v_i64: i64 = r.try_get("ultimo_visto_confirmado").unwrap_or(0);
            (
                u64::try_from(e_i64).unwrap_or(0),
                u64::try_from(v_i64).unwrap_or(0),
            )
        }
        None => (0, 0),
    };

    if visto.seq() > ultimo_entregue {
        drop(tx);
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "a4_rejeitado",
                pessoa: pedido.pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: pedido.credencial_ref,
                codigo_resultado: "a4_cursor_adiantado",
                detalhe: &serde_json::json!({
                    "visto_enviado": visto.to_string(),
                    "ultimo_entregue": CursorDelta::novo(ultimo_entregue).to_string()
                }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::conflito(
            "a4_cursor_adiantado",
            "visto_ate_evento_id excede o último evento efetivamente entregue à credencial",
        ));
    }

    if visto.seq() < ultimo_visto {
        drop(tx);
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "a4_rejeitado",
                pessoa: pedido.pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: pedido.credencial_ref,
                codigo_resultado: "a4_cursor_regressivo",
                detalhe: &serde_json::json!({
                    "visto_enviado": visto.to_string(),
                    "ultimo_visto": CursorDelta::novo(ultimo_visto).to_string()
                }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::conflito(
            "a4_cursor_regressivo",
            "visto_ate_evento_id não pode regredir abaixo do último cursor confirmado",
        ));
    }

    if !pedido.aparelho_desbloqueado && origem_efetiva == OrigemEntradaA4::Notificacao {
        drop(tx);
        registrar_evento_seguranca(
            pool_eventos,
            EventoSegurancaAparelho {
                evento_tipo: "a4_rejeitado",
                pessoa: pedido.pessoa,
                aparelho_id: "",
                familia_id: "",
                referencia_id: pedido.credencial_ref,
                codigo_resultado: "a4_aparelho_bloqueado",
                detalhe: &serde_json::json!({
                    "origem_efetiva": origem_efetiva.como_str(),
                    "aparelho_desbloqueado": false
                }),
                agora_s: pedido.agora_s,
            },
        )
        .await?;
        return Err(ErroClienteNativo::proibido(
            "a4_aparelho_bloqueado",
            "resposta pela extensão de notificação exige aparelho desbloqueado",
        ));
    }

    let aprovado_2_passos = if pedido.exige_confirmacao_2_passos {
        let ok = pedido.ator_humano_direto
            && pedido.aparelho_desbloqueado
            && origem_efetiva == OrigemEntradaA4::App
            && pedido.evento_alvo_seq >= 1
            && visto.seq() >= 1
            && ultimo_entregue >= 1
            && visto.seq() >= pedido.evento_alvo_seq
            && pedido.confirmado_na_tela;
        if !ok {
            drop(tx);
            registrar_evento_seguranca(
                pool_eventos,
                EventoSegurancaAparelho {
                    evento_tipo: "a4_rejeitado",
                    pessoa: pedido.pessoa,
                    aparelho_id: "",
                    familia_id: "",
                    referencia_id: pedido.credencial_ref,
                    codigo_resultado: "a4_confirmacao_humana_exigida",
                    detalhe: &serde_json::json!({
                        "ator_humano_direto": pedido.ator_humano_direto,
                        "aparelho_desbloqueado": pedido.aparelho_desbloqueado,
                        "origem_efetiva": origem_efetiva.como_str(),
                        "visto_seq": visto.seq(),
                        "ultimo_entregue": ultimo_entregue,
                        "evento_alvo_seq": pedido.evento_alvo_seq,
                        "confirmado_na_tela": pedido.confirmado_na_tela
                    }),
                    agora_s: pedido.agora_s,
                },
            )
            .await?;
            return Err(ErroClienteNativo::proibido(
                "a4_confirmacao_humana_exigida",
                "ação exige confirmação humana direta em 2 passos na tela do app desbloqueado após receber e visualizar evento válido",
            ));
        }
        true
    } else {
        false
    };

    let visto_i64 = i64::try_from(visto.seq()).unwrap_or(i64::MAX);
    let entregue_i64 = i64::try_from(ultimo_entregue).unwrap_or(i64::MAX);

    sqlx::query(
        "INSERT INTO a4_entregas_cursor \
         (pessoa, credencial_ref, ultimo_seq_entregue, ultimo_visto_confirmado, atualizado_em) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT(pessoa, credencial_ref) DO UPDATE \
            SET ultimo_visto_confirmado = CASE \
                    WHEN excluded.ultimo_visto_confirmado > a4_entregas_cursor.ultimo_visto_confirmado \
                    THEN excluded.ultimo_visto_confirmado \
                    ELSE a4_entregas_cursor.ultimo_visto_confirmado \
                END, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(pedido.pessoa)
    .bind(pedido.credencial_ref)
    .bind(entregue_i64)
    .bind(visto_i64)
    .bind(pedido.agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upsert_a4", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    Ok(DecisaoGuardaA4 {
        visto_confirmado: visto,
        origem_efetiva,
        auxiliado_por_ditado: pedido.auxiliado_por_ditado && origem_efetiva == OrigemEntradaA4::App,
        confirmacao_2_passos_aprovada: aprovado_2_passos,
    })
}
