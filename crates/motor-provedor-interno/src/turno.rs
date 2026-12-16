#![forbid(unsafe_code)]
//! Máquina de estados de fim de turno real, janela de sossego, promoção de comando
//! longo para segundo plano e turnos espontâneos (`C12-04.1`, `C12-06`..`C12-09`).
//!
//! Todos os prazos são monotônicos (`Instant`) e configuráveis dentro das faixas
//! fechadas da especificação. A máquina não faz polling nem executa I/O: devolve
//! efeitos puros e o próximo instante `proximo_prazo()` para o `select!` do motor.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{
    MAX_TURNOS_ESPONTANEOS_MAX, MAX_TURNOS_ESPONTANEOS_MIN, MAX_TURNOS_ESPONTANEOS_PADRAO,
    PRAZO_COMANDO_TURNO_S_MAX, PRAZO_COMANDO_TURNO_S_MIN, PRAZO_COMANDO_TURNO_S_PADRAO,
    PRAZO_PASSO_SEM_USO_MS_MAX, PRAZO_PASSO_SEM_USO_MS_MIN, PRAZO_PASSO_SEM_USO_MS_PADRAO,
    PRAZO_SOSSEGO_MS_MAX, PRAZO_SOSSEGO_MS_MIN, PRAZO_SOSSEGO_MS_PADRAO, TETO_SEGUNDO_PLANO_S,
};

/// Configuração calibrada da máquina de fim de turno real (`C12-07`, `C12-08`, `C12-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigTurnoReal {
    pub prazo_sossego_ms: u64,
    pub prazo_passo_sem_uso_ms: u64,
    pub prazo_comando_turno_s: u64,
    pub max_turnos_espontaneos_consecutivos: u32,
    /// Prazo de cancelamento `M-74` (padrão `5 s`; encurtável em testes).
    pub prazo_parada_m74_ms: u64,
    /// Permite reduzir o piso de `prazo_comando_turno_s` apenas em testes sintéticos
    /// via `config.toml`? Em produção `sanitizar()` aplica estritamente `60..=3600`.
    pub permitir_prazos_curtos_teste: bool,
}

impl Default for ConfigTurnoReal {
    fn default() -> Self {
        Self {
            prazo_sossego_ms: PRAZO_SOSSEGO_MS_PADRAO,
            prazo_passo_sem_uso_ms: PRAZO_PASSO_SEM_USO_MS_PADRAO,
            prazo_comando_turno_s: PRAZO_COMANDO_TURNO_S_PADRAO,
            max_turnos_espontaneos_consecutivos: MAX_TURNOS_ESPONTANEOS_PADRAO,
            prazo_parada_m74_ms: 5_000,
            permitir_prazos_curtos_teste: false,
        }
    }
}

impl ConfigTurnoReal {
    /// Aplica as faixas normativas fechadas de `C12-07`, `C12-08` e `C12-09`.
    pub fn sanitizar(mut self) -> Self {
        if !self.permitir_prazos_curtos_teste {
            self.prazo_sossego_ms = self
                .prazo_sossego_ms
                .clamp(PRAZO_SOSSEGO_MS_MIN, PRAZO_SOSSEGO_MS_MAX);
            self.prazo_passo_sem_uso_ms = self
                .prazo_passo_sem_uso_ms
                .clamp(PRAZO_PASSO_SEM_USO_MS_MIN, PRAZO_PASSO_SEM_USO_MS_MAX);
            self.prazo_comando_turno_s = self
                .prazo_comando_turno_s
                .clamp(PRAZO_COMANDO_TURNO_S_MIN, PRAZO_COMANDO_TURNO_S_MAX);
        } else {
            self.prazo_sossego_ms = self.prazo_sossego_ms.clamp(20, PRAZO_SOSSEGO_MS_MAX);
            self.prazo_passo_sem_uso_ms = self
                .prazo_passo_sem_uso_ms
                .clamp(20, PRAZO_PASSO_SEM_USO_MS_MAX);
            self.prazo_comando_turno_s = self
                .prazo_comando_turno_s
                .clamp(1, PRAZO_COMANDO_TURNO_S_MAX);
        }
        self.max_turnos_espontaneos_consecutivos = self
            .max_turnos_espontaneos_consecutivos
            .clamp(MAX_TURNOS_ESPONTANEOS_MIN, MAX_TURNOS_ESPONTANEOS_MAX);
        self.prazo_parada_m74_ms = self.prazo_parada_m74_ms.clamp(100, 60_000);
        self
    }

    pub fn prazo_sossego(&self) -> Duration {
        Duration::from_millis(self.prazo_sossego_ms)
    }

    pub fn prazo_passo_sem_uso(&self) -> Duration {
        Duration::from_millis(self.prazo_passo_sem_uso_ms)
    }

    pub fn prazo_comando_turno(&self) -> Duration {
        Duration::from_secs(self.prazo_comando_turno_s)
    }

    pub fn prazo_parada_m74(&self) -> Duration {
        Duration::from_millis(self.prazo_parada_m74_ms)
    }
}

/// Estados internos do turno real (`C12-06.2`, `EP12-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaseTurnoReal {
    #[default]
    Ocioso,
    RpcAtivo,
    AguardandoPassos,
    JanelaSossego,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FerramentaAbertaPersistida {
    pub chamada_id: String,
    pub aberta_em_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FerramentaSegundoPlanoPersistida {
    pub chamada_id: String,
    pub promovida_em_utc: String,
}

/// Subconjunto mínimo persistido em `redb` dentro de `DadosSessao` (`C12-04.1`, `EP12-06`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoPersistidoTurno {
    #[serde(default)]
    pub fase_turno_real: FaseTurnoReal,
    #[serde(default)]
    pub ferramentas_abertas: Vec<FerramentaAbertaPersistida>,
    #[serde(default)]
    pub ferramentas_em_segundo_plano: Vec<FerramentaSegundoPlanoPersistida>,
    #[serde(default)]
    pub turno_espontaneo: bool,
    #[serde(default)]
    pub prompt_rpc_concluido: bool,
}

#[derive(Debug, Clone)]
struct FerramentaRastreada {
    aberta_em_mono: Instant,
    aberta_em_utc: String,
}

#[derive(Debug, Clone)]
struct FerramentaPromovida {
    promovida_em_utc: String,
}

/// Consolidação de tokens do turno real sem dupla contagem (`C12-06.4`, `M12-03`).
#[derive(Debug, Clone, Default)]
pub struct TokensConsolidados {
    entrada: Option<u64>,
    saida: Option<u64>,
    total: Option<u64>,
    cache_lida: Option<u64>,
    cache_gravada: Option<u64>,
    prompt_usage_registrado: bool,
}

impl TokensConsolidados {
    /// Registra o bloco `usage` devolvido no `PROMPT_RESULT`.
    /// Mantém o valor exato reportado no RPC sem duplicar com `usage_update.used`.
    pub fn registrar_do_prompt(&mut self, tokens: &Value) {
        if tokens.is_null() {
            return;
        }
        let ent = tokens.get("entrada").and_then(Value::as_u64);
        let sai = tokens.get("saida").and_then(Value::as_u64);
        let tot = tokens.get("total").and_then(Value::as_u64);
        let cl = tokens.get("cache_lida").and_then(Value::as_u64);
        let cg = tokens.get("cache_gravada").and_then(Value::as_u64);
        if ent.is_none() && sai.is_none() && tot.is_none() {
            return;
        }
        self.entrada = ent.or(self.entrada);
        self.saida = sai.or(self.saida);
        self.total = tot.or(self.total);
        self.cache_lida = cl.or(self.cache_lida);
        self.cache_gravada = cg.or(self.cache_gravada);
        self.prompt_usage_registrado = true;
    }

    /// Registra telemetria complementar vinda de `usage_update` (quando houver
    /// `_meta` detalhado em passo pós-RPC ou turno espontâneo). Nunca soma
    /// `usage_update.used` por cima de `PROMPT_RESULT.usage`.
    pub fn registrar_do_uso(&mut self, meta: &Value) {
        if self.prompt_usage_registrado {
            // Se o RPC já trouxe o `usage` oficial, só atualiza se `_meta`
            // trouxer um acumulado estritamente maior de passos posteriores.
            if let Some(tot) = meta
                .get("totalTokens")
                .or_else(|| meta.get("total_tokens"))
                .and_then(Value::as_u64)
                && self.total.is_none_or(|atual| tot > atual)
            {
                self.total = Some(tot);
                if let Some(e) = meta
                    .get("inputTokens")
                    .or_else(|| meta.get("input_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.entrada = Some(e);
                }
                if let Some(s) = meta
                    .get("outputTokens")
                    .or_else(|| meta.get("output_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.saida = Some(s);
                }
            }
            return;
        }
        let ent = meta
            .get("inputTokens")
            .or_else(|| meta.get("input_tokens"))
            .and_then(Value::as_u64);
        let sai = meta
            .get("outputTokens")
            .or_else(|| meta.get("output_tokens"))
            .and_then(Value::as_u64);
        let tot = meta
            .get("totalTokens")
            .or_else(|| meta.get("total_tokens"))
            .and_then(Value::as_u64);
        let cl = meta
            .get("cachedReadTokens")
            .or_else(|| meta.get("cached_read_tokens"))
            .and_then(Value::as_u64);
        let cg = meta
            .get("cachedWriteTokens")
            .or_else(|| meta.get("cached_write_tokens"))
            .and_then(Value::as_u64);
        if let Some(e) = ent {
            self.entrada = Some(self.entrada.map_or(e, |a| a.max(e)));
        }
        if let Some(s) = sai {
            self.saida = Some(self.saida.map_or(s, |a| a.max(s)));
        }
        if let Some(t) = tot {
            self.total = Some(self.total.map_or(t, |a| a.max(t)));
        }
        if let Some(v) = cl {
            self.cache_lida = Some(self.cache_lida.map_or(v, |a| a.max(v)));
        }
        if let Some(v) = cg {
            self.cache_gravada = Some(self.cache_gravada.map_or(v, |a| a.max(v)));
        }
    }

    pub fn para_json(&self) -> Value {
        if self.entrada.is_none()
            && self.saida.is_none()
            && self.total.is_none()
            && self.cache_lida.is_none()
            && self.cache_gravada.is_none()
        {
            return Value::Null;
        }
        let mut obj = serde_json::Map::new();
        if let Some(v) = self.entrada {
            obj.insert("entrada".into(), json!(v));
        }
        if let Some(v) = self.saida {
            obj.insert("saida".into(), json!(v));
        }
        if let Some(v) = self.total {
            obj.insert("total".into(), json!(v));
        }
        if let Some(v) = self.cache_lida {
            obj.insert("cache_lida".into(), json!(v));
        }
        if let Some(v) = self.cache_gravada {
            obj.insert("cache_gravada".into(), json!(v));
        }
        Value::Object(obj)
    }
}

/// Estado de parada em curso após `sessao.parar` (`C12-06.5`).
#[derive(Debug, Clone)]
struct ParadaEmCurso {
    modo: ModoParada,
    prazo_m74: Instant,
    silencio_desde: Option<Instant>,
}

/// Silêncio de desarme depois de atividade (pedaço ou plano) durante a parada: em
/// `AguardandoPassos*` sem ferramenta aberta, a janela recomeça em `agora`. Zerar sem rearmar
/// deixava a parada esperando o M-74 (kill do filho) em vez de concluir pelo silêncio.
fn silencio_rearmado(
    modo: ModoParada,
    ferramentas_abertas: &BTreeMap<String, FerramentaRastreada>,
    agora: Instant,
) -> Option<Instant> {
    match modo {
        ModoParada::AguardandoPassosComFerramentas | ModoParada::AguardandoPassosSemFerramentas
            if ferramentas_abertas.is_empty() =>
        {
            Some(agora)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModoParada {
    /// Em `RpcAtivo`: espera resposta do RPC + `ferramentas_abertas` vazia.
    RpcAtivo,
    /// Em `AguardandoPassos` com ferramentas abertas: espera ferramentas terminarem + 250 ms.
    AguardandoPassosComFerramentas,
    /// Em `AguardandoPassos` sem ferramentas: espera 500 ms de silêncio sem pedaço/ferramenta.
    AguardandoPassosSemFerramentas,
    /// Em `Ocioso` com `ferramentas_em_segundo_plano`: espera promovidas terminarem (sem `turno.fim`).
    SegundoPlanoEmOcioso,
}

/// Bloqueio pendente de fechamento enquanto `ferramentas_abertas` ainda termina (`C12-06.4`).
#[derive(Debug, Clone)]
pub struct BloqueioPendente {
    pub motivo_parada: String,
    pub motivo_fim: &'static str,
}

/// Efeito produzido ao alimentar um evento de execução na máquina.
#[derive(Debug, Clone, PartialEq)]
pub enum EfeitoEvento {
    Nenhum,
    IgnorarReplay,
    AbrirTurnoEspontaneo,
    TetoEspontaneosAtingido {
        teto: u32,
    },
    /// Ferramenta promovida concluiu isoladamente em `Ocioso` (sem abrir turno fantasma, `C12-09.2`).
    AtualizacaoSegundoPlanoTerminal {
        chamada: String,
    },
    /// Bloqueio pendente disparou fechamento imediato assim que `ferramentas_abertas` esvaziou.
    FecharPorBloqueio {
        motivo_fim: &'static str,
        motivo_parada: String,
        tokens: Value,
    },
    /// Parada (`sessao.parar`) concluiu com o filho vivo (desarmou `M-74`).
    ParadaConcluida {
        emitir_turno_fim: bool,
        tokens: Value,
    },
}

/// Efeito ao receber a resposta final de `session/prompt`.
#[derive(Debug, Clone, PartialEq)]
pub enum EfeitoFimRpc {
    /// Motivo não normal (`cancelado`, `recusa`, `limite_de_tokens`, `limite_de_passos`) → fecha na hora.
    FecharImediato {
        motivo_fim: &'static str,
        tokens: Value,
    },
    /// Bloqueio já marcado no turno com `ferramentas_abertas` vazia → fecha na hora em `parada_no_limite`.
    FecharPorBloqueio {
        motivo_fim: &'static str,
        motivo_parada: String,
        tokens: Value,
    },
    /// RPC terminou `end_turn`, mas há ferramentas/passo/permissão em curso → `AguardandoPassos`.
    AguardandoPassos,
    /// RPC terminou `end_turn` sem outros sinais ativos → arma `JanelaSossego`.
    ArmarSossego,
    /// `sessao.parar` já estava em curso e todas as ferramentas já terminaram → desarma `M-74`.
    ParadaConcluida { tokens: Value },
}

/// Ação imediata exigida ao receber `sessao.parar` (`C12-06.5`).
#[derive(Debug, Clone, PartialEq)]
pub enum AcaoParada {
    SemTurno,
    /// `RpcAtivo`: envia `session/cancel` e arma `M-74` (aguarda resposta + ferramentas).
    CancelarRpcAtivo,
    /// `AguardandoPassos`: envia `session/cancel` e arma `M-74` com regra de desarme por silêncio/ferramentas.
    CancelarAguardandoPassos {
        tinha_ferramentas: bool,
    },
    /// `JanelaSossego`: cancela timer, envia `session/cancel` preventivo SEM `M-74`, fecha turno mantendo PID vivo.
    CancelarImediatoSemM74 {
        tokens: Value,
    },
    /// `Ocioso` com `ferramentas_em_segundo_plano`: encerra leases, envia `session/cancel` e arma `M-74` sem `turno.fim`.
    CancelarSegundoPlanoEmOcioso,
}

/// Evento emitido quando um temporizador monotônico vence em `avancar_tempo()`.
#[derive(Debug, Clone, PartialEq)]
pub enum EventoTemporizador {
    /// Ferramenta ultrapassou `prazo_comando_turno_s` e foi promovida para 2º plano (`C12-08.2`).
    PromoverSegundoPlano {
        chamada: String,
        decorrido_s: u64,
        primeira_promocao: bool,
    },
    /// `JanelaSossego` venceu em silêncio completo → emite `turno.fim { motivo: "fim" }` (`C12-06.4`).
    FecharTurnoFim { tokens: Value },
    /// Bloqueio pendente disparou fechamento após `ferramentas_abertas` esvaziar por promoção.
    FecharPorBloqueio {
        motivo_fim: &'static str,
        motivo_parada: String,
        tokens: Value,
    },
    /// Parada em `AguardandoPassos` concluiu por desarme de silêncio (`250 ms` / `500 ms`), filho preservado vivo.
    ParadaConcluida {
        emitir_turno_fim: bool,
        tokens: Value,
    },
    /// Prazo de `5 s` do `M-74` venceu sem o agente encerrar o trabalho → `cgroup.kill` + `sessao.cancelamento_sem_resposta`.
    ParadaSemRespostaM74 { emitir_turno_fim: bool },
    /// Todas as ferramentas promovidas terminaram e `prazo_sossego_ms` passou em silêncio (ou teto de 6 h venceu).
    EncerrarSegundoPlanoInterno { motivo: &'static str },
}

/// Máquina de estados de fim de turno real do adaptador interno (`C12-06`..`C12-09`).
#[derive(Debug, Clone)]
pub struct MaquinaTurnoReal {
    cfg: ConfigTurnoReal,
    fase: FaseTurnoReal,
    pedido_rpc_aberto: bool,
    prompt_rpc_concluido: bool,
    turno_espontaneo: bool,
    turnos_espontaneos_consecutivos: u32,
    ferramentas_abertas: BTreeMap<String, FerramentaRastreada>,
    ferramentas_em_segundo_plano: BTreeMap<String, FerramentaPromovida>,
    segundo_plano_iniciado_em: Option<Instant>,
    segundo_plano_encerra_desde: Option<Instant>,
    passo_modelo_ativo: bool,
    ultima_atividade_modelo: Option<Instant>,
    permissoes_pendentes: usize,
    perguntas_pendentes: usize,
    sossego_desde: Option<Instant>,
    bloqueio_pendente: Option<BloqueioPendente>,
    parada_em_curso: Option<ParadaEmCurso>,
    em_replay: bool,
    tokens: TokensConsolidados,
}

impl MaquinaTurnoReal {
    pub fn nova(cfg: ConfigTurnoReal) -> Self {
        Self {
            cfg: cfg.sanitizar(),
            fase: FaseTurnoReal::Ocioso,
            pedido_rpc_aberto: false,
            prompt_rpc_concluido: false,
            turno_espontaneo: false,
            turnos_espontaneos_consecutivos: 0,
            ferramentas_abertas: BTreeMap::new(),
            ferramentas_em_segundo_plano: BTreeMap::new(),
            segundo_plano_iniciado_em: None,
            segundo_plano_encerra_desde: None,
            passo_modelo_ativo: false,
            ultima_atividade_modelo: None,
            permissoes_pendentes: 0,
            perguntas_pendentes: 0,
            sossego_desde: None,
            bloqueio_pendente: None,
            parada_em_curso: None,
            em_replay: false,
            tokens: TokensConsolidados::default(),
        }
    }

    pub fn config(&self) -> ConfigTurnoReal {
        self.cfg
    }

    pub fn fase(&self) -> FaseTurnoReal {
        self.fase
    }

    pub fn em_turno_real(&self) -> bool {
        !matches!(self.fase, FaseTurnoReal::Ocioso)
    }

    pub fn pedido_rpc_aberto(&self) -> bool {
        self.pedido_rpc_aberto
    }

    pub fn prompt_rpc_concluido(&self) -> bool {
        self.prompt_rpc_concluido
    }

    pub fn turno_espontaneo(&self) -> bool {
        self.turno_espontaneo
    }

    pub fn ferramentas_abertas_qtd(&self) -> usize {
        self.ferramentas_abertas.len()
    }

    pub fn ferramentas_em_segundo_plano_qtd(&self) -> usize {
        self.ferramentas_em_segundo_plano.len()
    }

    pub fn tem_segundo_plano_interno(&self) -> bool {
        !self.ferramentas_em_segundo_plano.is_empty() || self.segundo_plano_encerra_desde.is_some()
    }

    /// `C12-02.3` / `C12-04.2`: verdadeiro sempre que há turno real aberto,
    /// ferramenta promovida em 2º plano ou parada em andamento.
    pub fn tem_atividade_em_curso(&self) -> bool {
        self.em_turno_real()
            || self.pedido_rpc_aberto
            || !self.ferramentas_abertas.is_empty()
            || self.passo_modelo_ativo
            || self.permissao_ou_pergunta_pendente()
            || self.sossego_desde.is_some()
            || !self.ferramentas_em_segundo_plano.is_empty()
            || self.parada_em_curso.is_some()
    }

    pub fn permissao_ou_pergunta_pendente(&self) -> bool {
        self.permissoes_pendentes > 0 || self.perguntas_pendentes > 0
    }

    pub fn em_replay(&self) -> bool {
        self.em_replay
    }

    pub fn iniciar_replay(&mut self) {
        self.em_replay = true;
    }

    pub fn encerrar_replay(&mut self) {
        self.em_replay = false;
    }

    pub fn tokens_consolidados(&self) -> Value {
        self.tokens.para_json()
    }

    /// Exporta o estado mínimo para persistência atômica em `redb` (`C12-04.1`).
    pub fn exportar_persistido(&self) -> EstadoPersistidoTurno {
        EstadoPersistidoTurno {
            fase_turno_real: self.fase,
            ferramentas_abertas: self
                .ferramentas_abertas
                .iter()
                .map(|(id, f)| FerramentaAbertaPersistida {
                    chamada_id: id.clone(),
                    aberta_em_utc: f.aberta_em_utc.clone(),
                })
                .collect(),
            ferramentas_em_segundo_plano: self
                .ferramentas_em_segundo_plano
                .iter()
                .map(|(id, f)| FerramentaSegundoPlanoPersistida {
                    chamada_id: id.clone(),
                    promovida_em_utc: f.promovida_em_utc.clone(),
                })
                .collect(),
            turno_espontaneo: self.turno_espontaneo,
            prompt_rpc_concluido: self.prompt_rpc_concluido,
        }
    }

    /// Reidrata a máquina a partir do estado salvo em `redb` na adoção do anfitrião (`C12-04.1`, `TC12-21`).
    pub fn restaurar_persistido(
        &mut self,
        est: &EstadoPersistidoTurno,
        permissoes_pendentes: usize,
        perguntas_pendentes: usize,
        agora: Instant,
        agora_utc: OffsetDateTime,
    ) {
        self.fase = est.fase_turno_real;
        self.turno_espontaneo = est.turno_espontaneo;
        self.prompt_rpc_concluido = est.prompt_rpc_concluido;
        self.pedido_rpc_aberto = matches!(est.fase_turno_real, FaseTurnoReal::RpcAtivo);
        self.permissoes_pendentes = permissoes_pendentes;
        self.perguntas_pendentes = perguntas_pendentes;
        self.ferramentas_abertas.clear();
        for f in &est.ferramentas_abertas {
            let decorrido = calcular_decorrido_seguro(&f.aberta_em_utc, agora_utc);
            let mono = agora.checked_sub(decorrido).unwrap_or(agora);
            self.ferramentas_abertas.insert(
                f.chamada_id.clone(),
                FerramentaRastreada {
                    aberta_em_mono: mono,
                    aberta_em_utc: f.aberta_em_utc.clone(),
                },
            );
        }
        self.ferramentas_em_segundo_plano.clear();
        let mut mais_antiga_sp: Option<Instant> = None;
        for f in &est.ferramentas_em_segundo_plano {
            let decorrido = calcular_decorrido_seguro(&f.promovida_em_utc, agora_utc);
            let mono = agora.checked_sub(decorrido).unwrap_or(agora);
            mais_antiga_sp = Some(match mais_antiga_sp {
                Some(a) => a.min(mono),
                None => mono,
            });
            self.ferramentas_em_segundo_plano.insert(
                f.chamada_id.clone(),
                FerramentaPromovida {
                    promovida_em_utc: f.promovida_em_utc.clone(),
                },
            );
        }
        self.segundo_plano_iniciado_em = mais_antiga_sp;
        self.segundo_plano_encerra_desde = None;
        self.passo_modelo_ativo = false;
        self.ultima_atividade_modelo = None;
        self.sossego_desde = match self.fase {
            FaseTurnoReal::JanelaSossego if !self.permissao_ou_pergunta_pendente() => Some(agora),
            FaseTurnoReal::JanelaSossego => {
                self.fase = FaseTurnoReal::AguardandoPassos;
                None
            }
            FaseTurnoReal::AguardandoPassos
                if self.ferramentas_abertas.is_empty()
                    && !self.permissao_ou_pergunta_pendente() =>
            {
                // Se adotou em AguardandoPassos sem ferramentas nem permissão pendente,
                // rearma sossego para fechar limpo se o agente já terminou.
                self.fase = FaseTurnoReal::JanelaSossego;
                Some(agora)
            }
            _ => None,
        };
    }

    /// `Ocioso → RpcAtivo` ao despachar um pedido da fila ou de `sessao.enviar` (`C12-06.4`).
    pub fn iniciar_turno_pedido(&mut self) {
        self.fase = FaseTurnoReal::RpcAtivo;
        self.pedido_rpc_aberto = true;
        self.prompt_rpc_concluido = false;
        self.turno_espontaneo = false;
        self.turnos_espontaneos_consecutivos = 0;
        self.passo_modelo_ativo = false;
        self.ultima_atividade_modelo = None;
        self.sossego_desde = None;
        self.segundo_plano_encerra_desde = None;
        self.bloqueio_pendente = None;
        self.parada_em_curso = None;
        self.tokens = TokensConsolidados::default();
    }

    /// Alimenta `mensagem.pedaco` com `de ∈ {"agente", "raciocinio"}` (`C12-06.3`, `C12-09.1`).
    pub fn ao_pedaco_modelo(&mut self, agora: Instant) -> EfeitoEvento {
        if self.em_replay {
            return EfeitoEvento::IgnorarReplay;
        }
        if let Some(ref mut parada) = self.parada_em_curso {
            // Chegou atividade durante parada → a janela de silêncio recomeça agora.
            parada.silencio_desde =
                silencio_rearmado(parada.modo, &self.ferramentas_abertas, agora);
            return EfeitoEvento::Nenhum;
        }
        let efeito = self.garantir_turno_para_atividade(agora);
        if matches!(efeito, EfeitoEvento::TetoEspontaneosAtingido { .. }) {
            return efeito;
        }
        self.passo_modelo_ativo = true;
        self.ultima_atividade_modelo = Some(agora);
        efeito
    }

    /// Alimenta `plano` (`C12-06.3`, `C12-09.1`).
    pub fn ao_plano(&mut self, agora: Instant) -> EfeitoEvento {
        if self.em_replay {
            return EfeitoEvento::IgnorarReplay;
        }
        if let Some(ref mut parada) = self.parada_em_curso {
            parada.silencio_desde =
                silencio_rearmado(parada.modo, &self.ferramentas_abertas, agora);
            return EfeitoEvento::Nenhum;
        }
        let efeito = self.garantir_turno_para_atividade(agora);
        if matches!(efeito, EfeitoEvento::TetoEspontaneosAtingido { .. }) {
            return efeito;
        }
        if self.passo_modelo_ativo {
            self.ultima_atividade_modelo = Some(agora);
        }
        efeito
    }

    /// Alimenta `tool_call` / `tool_call_update` (`C12-06`, `C12-08`, `C12-09.2`).
    pub fn ao_ferramenta(
        &mut self,
        chamada: &str,
        estado: Option<&str>,
        agora: Instant,
        agora_utc: &str,
    ) -> EfeitoEvento {
        if self.em_replay {
            return EfeitoEvento::IgnorarReplay;
        }
        let eh_terminal = matches!(estado, Some("concluida" | "falhou"));

        // C12-09.2: atualização terminal de chamada promovida em Ocioso não abre turno fantasma.
        if eh_terminal && self.ferramentas_em_segundo_plano.remove(chamada).is_some() {
            if let Some(ref parada) = self.parada_em_curso
                && parada.modo == ModoParada::SegundoPlanoEmOcioso
                && self.ferramentas_em_segundo_plano.is_empty()
            {
                self.parada_em_curso = None;
                self.segundo_plano_iniciado_em = None;
                self.segundo_plano_encerra_desde = None;
                return EfeitoEvento::ParadaConcluida {
                    emitir_turno_fim: false,
                    tokens: Value::Null,
                };
            }
            if self.ferramentas_em_segundo_plano.is_empty() && !self.em_turno_real() {
                self.segundo_plano_encerra_desde = Some(agora);
            }
            return EfeitoEvento::AtualizacaoSegundoPlanoTerminal {
                chamada: chamada.to_owned(),
            };
        }

        if eh_terminal {
            self.ferramentas_abertas.remove(chamada);
            return self.avaliar_pos_encerramento_ferramenta(agora);
        }

        // Atualização de ferramenta já promovida ainda rodando em Ocioso não abre turno.
        if self.ferramentas_em_segundo_plano.contains_key(chamada) && !self.em_turno_real() {
            return EfeitoEvento::Nenhum;
        }

        if let Some(ref mut parada) = self.parada_em_curso {
            // Nova ferramenta durante parada em curso.
            self.ferramentas_abertas
                .entry(chamada.to_owned())
                .or_insert_with(|| FerramentaRastreada {
                    aberta_em_mono: agora,
                    aberta_em_utc: agora_utc.to_owned(),
                });
            parada.silencio_desde = None;
            return EfeitoEvento::Nenhum;
        }

        let efeito = self.garantir_turno_para_atividade(agora);
        if matches!(efeito, EfeitoEvento::TetoEspontaneosAtingido { .. }) {
            return efeito;
        }

        self.ferramentas_abertas
            .entry(chamada.to_owned())
            .or_insert_with(|| FerramentaRastreada {
                aberta_em_mono: agora,
                aberta_em_utc: agora_utc.to_owned(),
            });
        efeito
    }

    /// Alimenta abertura de `permissao.pedida` ou `pergunta.pedida` (`C12-06.3`, `C12-09.1`).
    pub fn ao_interacao_aberta(&mut self, eh_pergunta: bool, agora: Instant) -> EfeitoEvento {
        if self.em_replay {
            return EfeitoEvento::IgnorarReplay;
        }
        let efeito = self.garantir_turno_para_atividade(agora);
        if matches!(efeito, EfeitoEvento::TetoEspontaneosAtingido { .. }) {
            return efeito;
        }
        if eh_pergunta {
            self.perguntas_pendentes = self.perguntas_pendentes.saturating_add(1);
        } else {
            self.permissoes_pendentes = self.permissoes_pendentes.saturating_add(1);
        }
        efeito
    }

    /// Alimenta encerramento de `permissao.encerrada` ou `pergunta.respondida`.
    pub fn ao_interacao_encerrada(&mut self, eh_pergunta: bool, agora: Instant) {
        if eh_pergunta {
            self.perguntas_pendentes = self.perguntas_pendentes.saturating_sub(1);
        } else {
            self.permissoes_pendentes = self.permissoes_pendentes.saturating_sub(1);
        }
        self.tentar_armar_sossego(agora);
    }

    /// Zera os contadores locais de interações pendentes (ex.: ao cancelar turno).
    pub fn limpar_interacoes_pendentes(&mut self) {
        self.permissoes_pendentes = 0;
        self.perguntas_pendentes = 0;
    }

    /// Alimenta `usage_update` (`C12-06.3`, `C12-06.4`).
    pub fn ao_uso_update(&mut self, meta: &Value, agora: Instant) -> EfeitoEvento {
        if self.em_replay {
            return EfeitoEvento::IgnorarReplay;
        }
        self.tokens.registrar_do_uso(meta);
        if self.parada_em_curso.is_some() {
            return EfeitoEvento::Nenhum;
        }
        match self.fase {
            FaseTurnoReal::JanelaSossego => {
                // C12-06.4: evento de execução chegando em JanelaSossego cancela o timer.
                self.sossego_desde = None;
                self.fase = FaseTurnoReal::AguardandoPassos;
                self.passo_modelo_ativo = false;
                self.ultima_atividade_modelo = None;
                // Reavalia imediatamente: se não há mais nada aberto, rearma sossego do novo `agora`.
                self.tentar_armar_sossego(agora);
            }
            FaseTurnoReal::AguardandoPassos | FaseTurnoReal::RpcAtivo => {
                self.passo_modelo_ativo = false;
                self.ultima_atividade_modelo = None;
                self.tentar_armar_sossego(agora);
            }
            FaseTurnoReal::Ocioso => {}
        }
        EfeitoEvento::Nenhum
    }

    /// Registra um bloqueio de cota, crédito à parte ou verificação detectado no turno (`C12-06.4`).
    ///
    /// - Se `ferramentas_abertas` está vazia: o chamador fecha imediatamente sem `JanelaSossego`.
    /// - Se há ferramenta em execução: guarda `bloqueio_pendente` e fecha assim que esvaziar.
    pub fn marcar_bloqueio(
        &mut self,
        motivo_parada: String,
        motivo_fim: &'static str,
    ) -> Option<(String, &'static str, Value)> {
        if self.ferramentas_abertas.is_empty() {
            let tokens = self.finalizar_para_ocioso();
            return Some((motivo_parada, motivo_fim, tokens));
        }
        self.bloqueio_pendente = Some(BloqueioPendente {
            motivo_parada,
            motivo_fim,
        });
        None
    }

    /// Registra bloqueio pendente antes de avaliar `ao_fim_rpc` (`C12-06.4`, `C12-13.3`).
    pub fn registrar_bloqueio_pendente(&mut self, motivo_parada: String, motivo_fim: &'static str) {
        self.bloqueio_pendente = Some(BloqueioPendente {
            motivo_parada,
            motivo_fim,
        });
    }

    /// Trata o retorno final de `session/prompt` (`C12-06.4`).
    pub fn ao_fim_rpc(
        &mut self,
        motivo_normal: bool,
        motivo_fim: &'static str,
        tokens_rpc: &Value,
        agora: Instant,
    ) -> EfeitoFimRpc {
        self.tokens.registrar_do_prompt(tokens_rpc);
        self.pedido_rpc_aberto = false;
        self.prompt_rpc_concluido = true;

        // Parada explícita em andamento (sessao.parar em RpcAtivo).
        if let Some(ref mut parada) = self.parada_em_curso
            && parada.modo == ModoParada::RpcAtivo
        {
            if self.ferramentas_abertas.is_empty() {
                let tokens = self.finalizar_para_ocioso();
                return EfeitoFimRpc::ParadaConcluida { tokens };
            }
            // RPC retornou, mas ainda há ferramenta em voo → aguarda esvaziar sob o mesmo M-74.
            parada.modo = ModoParada::AguardandoPassosComFerramentas;
            self.fase = FaseTurnoReal::AguardandoPassos;
            return EfeitoFimRpc::AguardandoPassos;
        }

        // Bloqueio classificado no turno (limite de grupo, modelo, crédito à parte, verificação
        // ou falta de login, `C12-06.4`, `C12-13.3`): prevalece sobre `!motivo_normal` quando
        // não foi cancelado explicitamente, fechando imediato se não há ferramenta em voo.
        if motivo_fim != "cancelado"
            && let Some(bloq) = self.bloqueio_pendente.clone()
        {
            if self.ferramentas_abertas.is_empty() {
                let tokens = self.finalizar_para_ocioso();
                return EfeitoFimRpc::FecharPorBloqueio {
                    motivo_fim: bloq.motivo_fim,
                    motivo_parada: bloq.motivo_parada,
                    tokens,
                };
            }
            self.fase = FaseTurnoReal::AguardandoPassos;
            return EfeitoFimRpc::AguardandoPassos;
        }

        // Motivo não normal (cancelado, recusa, limite_de_tokens, limite_de_passos) fecha na hora.
        if !motivo_normal {
            let tokens = self.finalizar_para_ocioso();
            return EfeitoFimRpc::FecharImediato { motivo_fim, tokens };
        }

        // C12-06.3: no retorno normal do RPC, `passo_modelo_ativo` desliga se não
        // há ferramentas nem interações em aberto (a fala que acabou de encerrar
        // pertenceu ao próprio RPC; se o modelo voltar a falar depois, `ao_pedaco_modelo`
        // relança `passo_modelo_ativo = true`).
        if self.ferramentas_abertas.is_empty() && !self.permissao_ou_pergunta_pendente() {
            self.passo_modelo_ativo = false;
            self.ultima_atividade_modelo = None;
            self.fase = FaseTurnoReal::JanelaSossego;
            self.sossego_desde = Some(agora);
            EfeitoFimRpc::ArmarSossego
        } else {
            self.fase = FaseTurnoReal::AguardandoPassos;
            self.sossego_desde = None;
            EfeitoFimRpc::AguardandoPassos
        }
    }

    /// Trata `sessao.parar` conforme o estado exato da máquina (`C12-06.5`).
    pub fn ao_sessao_parar(&mut self, agora: Instant) -> AcaoParada {
        self.limpar_interacoes_pendentes();
        match self.fase {
            FaseTurnoReal::RpcAtivo => {
                self.parada_em_curso = Some(ParadaEmCurso {
                    modo: ModoParada::RpcAtivo,
                    prazo_m74: agora + self.cfg.prazo_parada_m74(),
                    silencio_desde: None,
                });
                AcaoParada::CancelarRpcAtivo
            }
            FaseTurnoReal::AguardandoPassos => {
                let tinha_ferramentas = !self.ferramentas_abertas.is_empty();
                let modo = if tinha_ferramentas {
                    ModoParada::AguardandoPassosComFerramentas
                } else {
                    ModoParada::AguardandoPassosSemFerramentas
                };
                self.parada_em_curso = Some(ParadaEmCurso {
                    modo,
                    prazo_m74: agora + self.cfg.prazo_parada_m74(),
                    silencio_desde: if tinha_ferramentas { None } else { Some(agora) },
                });
                AcaoParada::CancelarAguardandoPassos { tinha_ferramentas }
            }
            FaseTurnoReal::JanelaSossego => {
                // C12-06.5: em JanelaSossego, fecha imediatamente SEM M-74 e preserva o PID vivo.
                let tokens = self.finalizar_para_ocioso();
                AcaoParada::CancelarImediatoSemM74 { tokens }
            }
            FaseTurnoReal::Ocioso => {
                if !self.ferramentas_em_segundo_plano.is_empty() {
                    self.segundo_plano_encerra_desde = None;
                    self.parada_em_curso = Some(ParadaEmCurso {
                        modo: ModoParada::SegundoPlanoEmOcioso,
                        prazo_m74: agora + self.cfg.prazo_parada_m74(),
                        silencio_desde: None,
                    });
                    AcaoParada::CancelarSegundoPlanoEmOcioso
                } else {
                    AcaoParada::SemTurno
                }
            }
        }
    }

    /// Limpa o estado quando o processo filho morre (`agente.morreu` / `M-74`).
    pub fn ao_agente_morrer(&mut self) -> Value {
        self.ferramentas_em_segundo_plano.clear();
        self.segundo_plano_iniciado_em = None;
        self.segundo_plano_encerra_desde = None;
        self.finalizar_para_ocioso()
    }

    /// Calcula o próximo instante em que algum temporizador monotônico vence.
    /// Retorna `None` quando totalmente ocioso → 0% CPU (`C12-22`).
    pub fn proximo_prazo(&self) -> Option<Instant> {
        let mut menor: Option<Instant> = None;
        let mut considerar = |t: Instant| {
            menor = Some(match menor {
                Some(m) => m.min(t),
                None => t,
            });
        };

        if let Some(ref parada) = self.parada_em_curso {
            considerar(parada.prazo_m74);
            if let Some(sil) = parada.silencio_desde {
                match parada.modo {
                    ModoParada::AguardandoPassosComFerramentas => {
                        considerar(sil + Duration::from_millis(250));
                    }
                    ModoParada::AguardandoPassosSemFerramentas => {
                        considerar(sil + Duration::from_millis(500));
                    }
                    _ => {}
                }
            }
            return menor;
        }

        // Guarda monotônica de silêncio de passo sem usage_update (`C12-06.3`, `C12-07.1`).
        if !self.pedido_rpc_aberto
            && self.ferramentas_abertas.is_empty()
            && !self.permissao_ou_pergunta_pendente()
            && self.passo_modelo_ativo
            && let Some(ult) = self.ultima_atividade_modelo
        {
            considerar(ult + self.cfg.prazo_passo_sem_uso());
        }

        // Promoção de comando em fundo que excede `prazo_comando_turno_s` (`C12-08.2`).
        if !self.pedido_rpc_aberto && !self.passo_modelo_ativo {
            for f in self.ferramentas_abertas.values() {
                considerar(f.aberta_em_mono + self.cfg.prazo_comando_turno());
            }
        }

        // Janela de sossego (`C12-06.4`, `C12-07.1`).
        if matches!(self.fase, FaseTurnoReal::JanelaSossego)
            && let Some(desde) = self.sossego_desde
        {
            considerar(desde + self.cfg.prazo_sossego());
        }

        // Teto duro de 6 h de segundo_plano_interno (`C12-08.3`).
        if let Some(ini) = self.segundo_plano_iniciado_em {
            considerar(ini + Duration::from_secs(TETO_SEGUNDO_PLANO_S));
        }

        // Encerramento de `segundo_plano_interno` após sossego em Ocioso (`C12-08.3`).
        if let Some(desde) = self.segundo_plano_encerra_desde {
            considerar(desde + self.cfg.prazo_sossego());
        }

        menor
    }

    /// Processa todos os temporizadores vencidos até `agora` (`Instant::now()`).
    pub fn avancar_tempo(&mut self, agora: Instant, agora_utc: &str) -> Vec<EventoTemporizador> {
        let mut saida = Vec::new();

        // 1. Parada em curso (`C12-06.5`).
        if let Some(parada) = self.parada_em_curso.clone() {
            if let Some(sil) = parada.silencio_desde {
                let janela = match parada.modo {
                    ModoParada::AguardandoPassosComFerramentas => Some(Duration::from_millis(250)),
                    ModoParada::AguardandoPassosSemFerramentas => Some(Duration::from_millis(500)),
                    _ => None,
                };
                if let Some(j) = janela
                    && agora.saturating_duration_since(sil) >= j
                {
                    let tokens = self.finalizar_para_ocioso();
                    saida.push(EventoTemporizador::ParadaConcluida {
                        emitir_turno_fim: true,
                        tokens,
                    });
                    return saida;
                }
            }
            if agora >= parada.prazo_m74 {
                let emitir_turno_fim = parada.modo != ModoParada::SegundoPlanoEmOcioso;
                self.ferramentas_em_segundo_plano.clear();
                self.segundo_plano_iniciado_em = None;
                self.segundo_plano_encerra_desde = None;
                let _ = self.finalizar_para_ocioso();
                saida.push(EventoTemporizador::ParadaSemRespostaM74 { emitir_turno_fim });
            }
            return saida;
        }

        // 2. Guarda monotônica de silêncio do passo sem usage_update (`C12-06.3`, `C12-07.1`).
        if !self.pedido_rpc_aberto
            && self.ferramentas_abertas.is_empty()
            && !self.permissao_ou_pergunta_pendente()
            && self.passo_modelo_ativo
            && let Some(ult) = self.ultima_atividade_modelo
            && agora.saturating_duration_since(ult) >= self.cfg.prazo_passo_sem_uso()
        {
            self.passo_modelo_ativo = false;
            self.ultima_atividade_modelo = None;
            self.tentar_armar_sossego(agora);
        }

        // 3. Promoção de ferramentas que excederam `prazo_comando_turno_s` (`C12-08.2`).
        if !self.pedido_rpc_aberto && !self.passo_modelo_ativo {
            let vencidas: Vec<(String, u64)> = self
                .ferramentas_abertas
                .iter()
                .filter_map(|(id, f)| {
                    let dec = agora.saturating_duration_since(f.aberta_em_mono);
                    if dec >= self.cfg.prazo_comando_turno() {
                        Some((id.clone(), dec.as_secs()))
                    } else {
                        None
                    }
                })
                .collect();

            for (id, decorrido_s) in vencidas {
                self.ferramentas_abertas.remove(&id);
                let primeira_promocao = self.ferramentas_em_segundo_plano.is_empty()
                    && self.segundo_plano_iniciado_em.is_none();
                if primeira_promocao {
                    self.segundo_plano_iniciado_em = Some(agora);
                }
                self.segundo_plano_encerra_desde = None;
                self.ferramentas_em_segundo_plano.insert(
                    id.clone(),
                    FerramentaPromovida {
                        promovida_em_utc: agora_utc.to_owned(),
                    },
                );
                saida.push(EventoTemporizador::PromoverSegundoPlano {
                    chamada: id,
                    decorrido_s,
                    primeira_promocao,
                });
            }

            if self.ferramentas_abertas.is_empty() {
                if let Some(bloq) = self.bloqueio_pendente.clone() {
                    let tokens = self.finalizar_para_ocioso();
                    saida.push(EventoTemporizador::FecharPorBloqueio {
                        motivo_fim: bloq.motivo_fim,
                        motivo_parada: bloq.motivo_parada,
                        tokens,
                    });
                    return saida;
                }
                self.tentar_armar_sossego(agora);
            }
        }

        // 4. Vencimento da janela de sossego (`C12-06.4`).
        if matches!(self.fase, FaseTurnoReal::JanelaSossego)
            && let Some(desde) = self.sossego_desde
            && agora.saturating_duration_since(desde) >= self.cfg.prazo_sossego()
        {
            let tokens = self.finalizar_para_ocioso();
            saida.push(EventoTemporizador::FecharTurnoFim { tokens });
        }

        // 5. Teto duro de 6 h do `segundo_plano_interno` (`C12-08.3`).
        if let Some(ini) = self.segundo_plano_iniciado_em
            && agora.saturating_duration_since(ini) >= Duration::from_secs(TETO_SEGUNDO_PLANO_S)
        {
            self.ferramentas_em_segundo_plano.clear();
            self.segundo_plano_iniciado_em = None;
            self.segundo_plano_encerra_desde = None;
            saida.push(EventoTemporizador::EncerrarSegundoPlanoInterno {
                motivo: "teto_atingido",
            });
            return saida;
        }

        // 6. Conclusão limpa do `segundo_plano_interno` após sossego em Ocioso (`C12-08.3`).
        if let Some(desde) = self.segundo_plano_encerra_desde
            && !self.em_turno_real()
            && self.ferramentas_em_segundo_plano.is_empty()
            && agora.saturating_duration_since(desde) >= self.cfg.prazo_sossego()
        {
            self.segundo_plano_iniciado_em = None;
            self.segundo_plano_encerra_desde = None;
            saida.push(EventoTemporizador::EncerrarSegundoPlanoInterno {
                motivo: "comando_concluido",
            });
        }

        saida
    }

    fn garantir_turno_para_atividade(&mut self, agora: Instant) -> EfeitoEvento {
        match self.fase {
            FaseTurnoReal::Ocioso => {
                if self.turnos_espontaneos_consecutivos
                    >= self.cfg.max_turnos_espontaneos_consecutivos
                {
                    return EfeitoEvento::TetoEspontaneosAtingido {
                        teto: self.cfg.max_turnos_espontaneos_consecutivos,
                    };
                }
                self.turnos_espontaneos_consecutivos =
                    self.turnos_espontaneos_consecutivos.saturating_add(1);
                self.fase = FaseTurnoReal::AguardandoPassos;
                self.pedido_rpc_aberto = false;
                self.prompt_rpc_concluido = true;
                self.turno_espontaneo = true;
                self.sossego_desde = None;
                self.segundo_plano_encerra_desde = None;
                self.bloqueio_pendente = None;
                self.tokens = TokensConsolidados::default();
                let _ = agora;
                EfeitoEvento::AbrirTurnoEspontaneo
            }
            FaseTurnoReal::JanelaSossego => {
                self.sossego_desde = None;
                self.fase = FaseTurnoReal::AguardandoPassos;
                EfeitoEvento::Nenhum
            }
            FaseTurnoReal::RpcAtivo | FaseTurnoReal::AguardandoPassos => EfeitoEvento::Nenhum,
        }
    }

    fn avaliar_pos_encerramento_ferramenta(&mut self, agora: Instant) -> EfeitoEvento {
        if let Some(ref mut parada) = self.parada_em_curso {
            match parada.modo {
                ModoParada::RpcAtivo
                    if !self.pedido_rpc_aberto && self.ferramentas_abertas.is_empty() =>
                {
                    let tokens = self.finalizar_para_ocioso();
                    return EfeitoEvento::ParadaConcluida {
                        emitir_turno_fim: true,
                        tokens,
                    };
                }
                ModoParada::AguardandoPassosComFerramentas
                    if self.ferramentas_abertas.is_empty() =>
                {
                    if !self.passo_modelo_ativo {
                        let tokens = self.finalizar_para_ocioso();
                        return EfeitoEvento::ParadaConcluida {
                            emitir_turno_fim: true,
                            tokens,
                        };
                    }
                    parada.silencio_desde = Some(agora);
                }
                _ => {}
            }
            return EfeitoEvento::Nenhum;
        }

        if self.ferramentas_abertas.is_empty()
            && let Some(bloq) = self.bloqueio_pendente.clone()
        {
            let tokens = self.finalizar_para_ocioso();
            return EfeitoEvento::FecharPorBloqueio {
                motivo_fim: bloq.motivo_fim,
                motivo_parada: bloq.motivo_parada,
                tokens,
            };
        }

        self.tentar_armar_sossego(agora);
        EfeitoEvento::Nenhum
    }

    fn tentar_armar_sossego(&mut self, agora: Instant) {
        if matches!(self.fase, FaseTurnoReal::AguardandoPassos)
            && !self.pedido_rpc_aberto
            && self.ferramentas_abertas.is_empty()
            && !self.passo_modelo_ativo
            && !self.permissao_ou_pergunta_pendente()
            && self.parada_em_curso.is_none()
        {
            self.fase = FaseTurnoReal::JanelaSossego;
            self.sossego_desde = Some(agora);
        }
    }

    fn finalizar_para_ocioso(&mut self) -> Value {
        let tokens = self.tokens.para_json();
        self.fase = FaseTurnoReal::Ocioso;
        self.pedido_rpc_aberto = false;
        self.prompt_rpc_concluido = false;
        self.turno_espontaneo = false;
        self.ferramentas_abertas.clear();
        self.passo_modelo_ativo = false;
        self.ultima_atividade_modelo = None;
        self.permissoes_pendentes = 0;
        self.perguntas_pendentes = 0;
        self.sossego_desde = None;
        self.bloqueio_pendente = None;
        self.parada_em_curso = None;
        self.tokens = TokensConsolidados::default();
        tokens
    }
}

/// Calcula o tempo decorrido a partir de um carimbo RFC 3339 UTC com proteção
/// contra relógio de parede recuado (`C12-04.1`, `C12-08.1`).
fn calcular_decorrido_seguro(utc_str: &str, agora_utc: OffsetDateTime) -> Duration {
    let Ok(dt) = OffsetDateTime::parse(utc_str, &Rfc3339) else {
        return Duration::ZERO;
    };
    let diff = agora_utc - dt;
    if diff.is_negative() {
        return Duration::ZERO;
    }
    Duration::from_secs(diff.whole_seconds().max(0) as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    fn cfg_curta() -> ConfigTurnoReal {
        ConfigTurnoReal {
            prazo_sossego_ms: 500,
            prazo_passo_sem_uso_ms: 1_000,
            prazo_comando_turno_s: 60,
            max_turnos_espontaneos_consecutivos: 3,
            prazo_parada_m74_ms: 5_000,
            permitir_prazos_curtos_teste: false,
        }
    }

    #[test]
    fn tc12_11_comando_em_fundo_multiplos_passos_e_guarda_sem_usage_update() {
        let mut m = MaquinaTurnoReal::nova(cfg_curta());
        let t0 = Instant::now();
        m.iniciar_turno_pedido();
        assert_eq!(m.fase(), FaseTurnoReal::RpcAtivo);

        // Ferramenta abre e RPC devolve end_turn cedo.
        assert_eq!(
            m.ao_ferramenta("c1", Some("rodando"), t0, "2026-12-01T00:00:00Z"),
            EfeitoEvento::Nenhum
        );
        let ef = m.ao_fim_rpc(
            true,
            "fim",
            &json!({"entrada": 10, "saida": 20, "total": 30}),
            t0,
        );
        assert_eq!(ef, EfeitoFimRpc::AguardandoPassos);
        assert!(m.em_turno_real());

        // Comando conclui após 3s → entra em JanelaSossego.
        let t1 = t0 + Duration::from_secs(3);
        assert_eq!(
            m.ao_ferramenta("c1", Some("concluida"), t1, "2026-12-01T00:00:03Z"),
            EfeitoEvento::Nenhum
        );
        assert_eq!(m.fase(), FaseTurnoReal::JanelaSossego);

        // Antes de vencer prazo_sossego_ms (500 ms), modelo emite 2º passo sem usage_update final.
        let t2 = t1 + Duration::from_millis(200);
        assert_eq!(m.ao_pedaco_modelo(t2), EfeitoEvento::Nenhum);
        assert_eq!(m.fase(), FaseTurnoReal::AguardandoPassos);

        // Após prazo_passo_sem_uso_ms (1000 ms), desarma passo_modelo_ativo e entra em JanelaSossego.
        let t3 = t2 + Duration::from_millis(1_000);
        assert!(m.avancar_tempo(t3, "2026-12-01T00:00:04Z").is_empty());
        assert_eq!(m.fase(), FaseTurnoReal::JanelaSossego);

        // Após prazo_sossego_ms (500 ms), fecha o turno consolidando tokens sem dupla contagem.
        let t4 = t3 + Duration::from_millis(500);
        let evs = m.avancar_tempo(t4, "2026-12-01T00:00:05Z");
        assert_eq!(
            evs,
            vec![EventoTemporizador::FecharTurnoFim {
                tokens: json!({"entrada": 10, "saida": 20, "total": 30})
            }]
        );
        assert_eq!(m.fase(), FaseTurnoReal::Ocioso);
    }

    #[test]
    fn tc12_12_parar_em_janela_sossego_nao_arma_m74_e_em_passos_desarma() {
        let mut m = MaquinaTurnoReal::nova(cfg_curta());
        let t0 = Instant::now();
        m.iniciar_turno_pedido();
        assert_eq!(
            m.ao_fim_rpc(true, "fim", &Value::Null, t0),
            EfeitoFimRpc::ArmarSossego
        );
        assert_eq!(m.fase(), FaseTurnoReal::JanelaSossego);
        assert_eq!(
            m.ao_sessao_parar(t0 + Duration::from_millis(100)),
            AcaoParada::CancelarImediatoSemM74 {
                tokens: Value::Null
            }
        );
        assert_eq!(m.fase(), FaseTurnoReal::Ocioso);

        // Em AguardandoPassos com ferramenta aberta, encerra assim que a ferramenta falha.
        m.iniciar_turno_pedido();
        m.ao_ferramenta("c2", Some("rodando"), t0, "2026-12-01T00:00:00Z");
        m.ao_fim_rpc(true, "fim", &Value::Null, t0);
        assert_eq!(
            m.ao_sessao_parar(t0 + Duration::from_millis(100)),
            AcaoParada::CancelarAguardandoPassos {
                tinha_ferramentas: true
            }
        );
        let ef = m.ao_ferramenta(
            "c2",
            Some("falhou"),
            t0 + Duration::from_millis(200),
            "2026-12-01T00:00:01Z",
        );
        assert_eq!(
            ef,
            EfeitoEvento::ParadaConcluida {
                emitir_turno_fim: true,
                tokens: Value::Null
            }
        );
    }

    #[test]
    fn parada_sem_ferramentas_com_pedaco_no_meio_conclui_pelo_silencio_e_nao_pelo_m74() {
        let mut m = MaquinaTurnoReal::nova(cfg_curta());
        let t0 = Instant::now();
        m.iniciar_turno_pedido();
        m.ao_pedaco_modelo(t0);
        m.ao_interacao_aberta(false, t0);
        assert_eq!(
            m.ao_fim_rpc(true, "fim", &Value::Null, t0),
            EfeitoFimRpc::AguardandoPassos
        );
        assert_eq!(
            m.ao_sessao_parar(t0 + Duration::from_millis(100)),
            AcaoParada::CancelarAguardandoPassos {
                tinha_ferramentas: false
            }
        );
        // Um pedaço e um plano chegam durante a parada: a janela de 500 ms recomeça.
        let t1 = t0 + Duration::from_millis(400);
        assert_eq!(m.ao_pedaco_modelo(t1), EfeitoEvento::Nenhum);
        let t2 = t1 + Duration::from_millis(100);
        assert_eq!(m.ao_plano(t2), EfeitoEvento::Nenhum);
        assert_eq!(m.proximo_prazo(), Some(t2 + Duration::from_millis(500)));
        assert!(
            m.avancar_tempo(t2 + Duration::from_millis(499), "2026-12-01T00:00:01Z")
                .is_empty()
        );
        assert_eq!(
            m.avancar_tempo(t2 + Duration::from_millis(500), "2026-12-01T00:00:01Z"),
            vec![EventoTemporizador::ParadaConcluida {
                emitir_turno_fim: true,
                tokens: Value::Null
            }]
        );
        assert_eq!(m.fase(), FaseTurnoReal::Ocioso);
    }

    #[test]
    fn tc12_13_promocao_segundo_plano_e_parada_em_ocioso() {
        let mut m = MaquinaTurnoReal::nova(cfg_curta());
        let t0 = Instant::now();
        m.iniciar_turno_pedido();
        m.ao_ferramenta("longo", Some("rodando"), t0, "2026-12-01T00:00:00Z");
        m.ao_fim_rpc(true, "fim", &Value::Null, t0);

        let t1 = t0 + Duration::from_secs(60);
        let evs = m.avancar_tempo(t1, "2026-12-01T00:01:00Z");
        assert_eq!(
            evs,
            vec![EventoTemporizador::PromoverSegundoPlano {
                chamada: "longo".into(),
                decorrido_s: 60,
                primeira_promocao: true,
            }]
        );
        assert_eq!(m.fase(), FaseTurnoReal::JanelaSossego);
        assert_eq!(m.ferramentas_em_segundo_plano_qtd(), 1);

        // Fecha o turno após sossego, mantendo segundo_plano_interno ativo.
        let t2 = t1 + Duration::from_millis(500);
        let evs = m.avancar_tempo(t2, "2026-12-01T00:01:01Z");
        assert!(matches!(
            evs.as_slice(),
            [EventoTemporizador::FecharTurnoFim { .. }]
        ));
        assert_eq!(m.fase(), FaseTurnoReal::Ocioso);
        assert!(m.tem_atividade_em_curso());

        // Parar em Ocioso cancela a promovida sem emitir turno.fim.
        assert_eq!(
            m.ao_sessao_parar(t2),
            AcaoParada::CancelarSegundoPlanoEmOcioso
        );
        assert_eq!(
            m.ao_ferramenta(
                "longo",
                Some("falhou"),
                t2 + Duration::from_millis(50),
                "2026-12-01T00:01:02Z"
            ),
            EfeitoEvento::ParadaConcluida {
                emitir_turno_fim: false,
                tokens: Value::Null,
            }
        );
        assert!(!m.tem_atividade_em_curso());
    }

    #[test]
    fn tc12_09_espontaneo_e_teto_anti_laco_e_replay_m37() {
        let mut m = MaquinaTurnoReal::nova(cfg_curta());
        let t0 = Instant::now();

        // Replay é descartado antes de abrir turno espontâneo.
        m.iniciar_replay();
        assert_eq!(m.ao_pedaco_modelo(t0), EfeitoEvento::IgnorarReplay);
        assert_eq!(m.fase(), FaseTurnoReal::Ocioso);
        m.encerrar_replay();

        // 3 turnos espontâneos consecutivos (teto = 3).
        let mut t = t0;
        for _ in 0..3 {
            assert_eq!(m.ao_pedaco_modelo(t), EfeitoEvento::AbrirTurnoEspontaneo);
            t += Duration::from_millis(1_000);
            let _ = m.avancar_tempo(t, "2026-12-01T00:00:01Z");
            t += Duration::from_millis(500);
            let evs = m.avancar_tempo(t, "2026-12-01T00:00:02Z");
            assert!(matches!(
                evs.as_slice(),
                [EventoTemporizador::FecharTurnoFim { .. }]
            ));
        }
        // 4º turno espontâneo bate no teto.
        assert_eq!(
            m.ao_pedaco_modelo(t),
            EfeitoEvento::TetoEspontaneosAtingido { teto: 3 }
        );
    }

    #[test]
    fn bf01_restaurar_persistido_com_interacao_pendente_impede_janela_sossego() {
        let t0 = Instant::now();
        let agora_utc = OffsetDateTime::now_utc();

        // Caso 1: adotado em AguardandoPassos sem ferramentas, mas com permissão pendente -> não entra em JanelaSossego.
        let est_ag = EstadoPersistidoTurno {
            fase_turno_real: FaseTurnoReal::AguardandoPassos,
            ferramentas_abertas: Vec::new(),
            ferramentas_em_segundo_plano: Vec::new(),
            turno_espontaneo: false,
            prompt_rpc_concluido: true,
        };
        let mut m1 = MaquinaTurnoReal::nova(cfg_curta());
        m1.restaurar_persistido(&est_ag, 1, 0, t0, agora_utc);
        assert_eq!(m1.fase(), FaseTurnoReal::AguardandoPassos);
        assert!(m1.permissao_ou_pergunta_pendente());
        assert!(
            m1.avancar_tempo(t0 + Duration::from_secs(5), "2026-12-01T00:00:05Z")
                .is_empty()
        );
        assert_eq!(m1.fase(), FaseTurnoReal::AguardandoPassos);

        // Quando a permissão fecha, arma JanelaSossego e conclui depois do prazo.
        let t1 = t0 + Duration::from_secs(5);
        m1.ao_interacao_encerrada(false, t1);
        assert_eq!(m1.fase(), FaseTurnoReal::JanelaSossego);
        let evs = m1.avancar_tempo(t1 + Duration::from_millis(500), "2026-12-01T00:00:06Z");
        assert!(matches!(
            evs.as_slice(),
            [EventoTemporizador::FecharTurnoFim { .. }]
        ));

        // Caso 2: estado salvo era JanelaSossego, mas há pergunta pendente restaurada -> sai para AguardandoPassos.
        let est_js = EstadoPersistidoTurno {
            fase_turno_real: FaseTurnoReal::JanelaSossego,
            ferramentas_abertas: Vec::new(),
            ferramentas_em_segundo_plano: Vec::new(),
            turno_espontaneo: false,
            prompt_rpc_concluido: true,
        };
        let mut m2 = MaquinaTurnoReal::nova(cfg_curta());
        m2.restaurar_persistido(&est_js, 0, 1, t0, agora_utc);
        assert_eq!(m2.fase(), FaseTurnoReal::AguardandoPassos);
        assert!(
            m2.avancar_tempo(t0 + Duration::from_secs(5), "2026-12-01T00:00:05Z")
                .is_empty()
        );
        m2.ao_interacao_encerrada(true, t1);
        assert_eq!(m2.fase(), FaseTurnoReal::JanelaSossego);
    }
}
