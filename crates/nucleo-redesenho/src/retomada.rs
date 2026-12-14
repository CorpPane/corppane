//! Módulo redesenhado `retomada -> eventos` sobre o núcleo Rust.
//!
//! Substitui `retomada.ts` (que lia retratos periódicos e escrevia na fila `envios`) por
//! retomada reativa alimentada pelos eventos do motor e entregue diretamente via
//! [`PortaMotorRetomada`], mantendo 100% de paridade com os 25 cenários de `retomada.test.ts`
//! + guarda antiduplicação em conversas com rate-limit ou trava de escopo ativa.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::cortar_chars;
use nucleo_arquivos_eventos::eventos::{OrigemEvento, ServicoEventos};
use nucleo_equipe::bastao::{
    CheckpointBastao, DecisaoTetoDelegado, PREFIXO_LIMITE_CONTA, PREFIXO_LIMITE_ERRO, PedidoBastao,
    ResultadoBastao, bastao_bloqueado, decidir_retomada_delegado, gravar_checkpoint_bastao,
    gravar_retomada_troca, ler_checkpoint_bastao, ler_limite_bruto, ler_retomada_troca,
    limite_de_conta, limite_de_erro, limite_eh_definitivo, limite_eh_erro_explicito,
    limite_superado, texto_da_retomada_delegado,
};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};

pub const SILENCIO_RETOMADA_MS: i64 = 30 * 60_000;
pub const ABANDONO_RETOMADA_MS: i64 = 90 * 60_000;
pub const ESPERA_QUEDA_MS: i64 = 2 * 60_000;
pub const JANELA_RETOMADA_MS: i64 = 24 * 3_600_000;
pub const COOLDOWN_RETOMADA_MS: i64 = 20 * 60_000;
pub const MAX_TENTATIVAS_AUTO: i64 = 2;
pub const MAX_POR_PASSO_PESSOA: usize = 1;
pub const MAX_ERROS_EVENTO_RAM: usize = 2_048;

pub type FutRetomada<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Detecta erro de conta/cota/rate-limit/autenticação que NÃO deve disparar retomada automática.
pub fn erro_de_conta(texto: &str) -> bool {
    let lower = texto.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const PADROES: &[&str] = &[
        "rate limit",
        "rate_limit",
        "ratelimit",
        "429",
        "too many requests",
        "usage limit",
        "hit your limit",
        "you've hit your limit",
        "overloaded",
        "529",
        "credit balance",
        "insufficient_quota",
        "quota exceeded",
        "quota",
        "billing",
        "unauthorized",
        "401",
        "invalid api key",
        "invalid_api_key",
        "authentication",
        "token expired",
        "sessao expirou",
        "sessão expirou",
        "faca login",
        "faça login",
        "login required",
        "limite de uso",
        "limite atingido",
        "atingiu o limite",
        "conta suspensa",
    ];
    PADROES.iter().any(|p| lower.contains(p))
}

/// Detecta falha transitória de transporte/processo elegível para retomada após `ESPERA_QUEDA_MS`.
pub fn erro_eh_transitorio(texto: &str) -> bool {
    let lower = texto.trim().to_ascii_lowercase();
    if lower.is_empty() || erro_de_conta(&lower) {
        return false;
    }
    const PADROES: &[&str] = &[
        "sigterm",
        "sigkill",
        "econnreset",
        "econnrefused",
        "etimedout",
        "ehostunreach",
        "enotfound",
        "socket hang up",
        "fetch failed",
        "timeout",
        "timed out",
        "502",
        "503",
        "504",
        "internal server error",
        "bad gateway",
        "service unavailable",
        "gateway timeout",
        "terminated",
        "reinici",
        "caiu",
        "desconect",
        "broken pipe",
        "unexpected eof",
        "network error",
        "connection closed",
        "aborted",
        "processo encerrado",
    ];
    PADROES.iter().any(|p| lower.contains(p))
}

/// Texto da retomada automática (100% P10-clean, objetivo e sem refazer trabalho pronto).
pub fn texto_da_retomada_auto(
    item_id: i64,
    pedido: &str,
    resumo: &str,
    tentativa: i64,
    max_tentativas: i64,
    motivo: &str,
) -> String {
    let motivo_legivel = match motivo {
        "caiu" => "o turno anterior caiu por erro transitório",
        "abandono" => "a conversa ficou parada sem encerrar nem abrir dúvida",
        "reserva" => {
            "o turno anterior parou por erro da conta; a conversa segue noutra conta ou modelo"
        }
        _ => "a conversa ficou sem sinal de progresso",
    };
    let mut corpo = format!(
        "[RETOMADA AUTOMÁTICA #{tentativa}/{max_tentativas} · item #{item_id}]\n\
         Retomando porque {motivo_legivel}. Confira o estado atual no workspace/banco, continue de onde parou sem refazer o que já foi concluído e atualize a situação ao terminar ou abrir dúvida."
    );
    let ped = cortar_chars(pedido.trim(), 600);
    if !ped.is_empty() {
        corpo.push_str(&format!("\n\nPedido original: {ped}"));
    }
    let res = cortar_chars(resumo.trim(), 400);
    if !res.is_empty() {
        corpo.push_str(&format!("\nÚltimo resumo registrado: {res}"));
    }
    corpo
}

/// Texto da retomada manual disparada pela pessoa.
pub fn texto_da_retomada_manual(
    item_id: i64,
    pedido: &str,
    resumo: &str,
    instrucao_extra: Option<&str>,
) -> String {
    let mut corpo = format!(
        "[RETOMADA MANUAL · item #{item_id}]\n\
         A pessoa pediu para retomar esta conversa. Verifique o que já foi feito e siga até concluir ou abrir dúvida."
    );
    if let Some(extra) = instrucao_extra.map(str::trim).filter(|s| !s.is_empty()) {
        corpo.push_str(&format!(
            "\n\nInstrução da pessoa: {}",
            cortar_chars(extra, 2_000)
        ));
    }
    let ped = cortar_chars(pedido.trim(), 600);
    if !ped.is_empty() {
        corpo.push_str(&format!("\n\nPedido original: {ped}"));
    }
    let res = cortar_chars(resumo.trim(), 400);
    if !res.is_empty() {
        corpo.push_str(&format!("\nÚltimo resumo registrado: {res}"));
    }
    corpo
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvioRetomadaMotor {
    pub email: String,
    /// Item da Caixa retomado. **`0` é sentinela "sem item"**: retomada de delegado (troca),
    /// que não tem item próprio. Consumidor não busca item com `0` (hoje o único,
    /// `MotorRetomadaLog` do servico, só registra no evento `retomada.despachada`).
    pub item_id: i64,
    pub conversa_id: i64,
    pub agente: String,
    pub sessao: String,
    pub cwd: String,
    pub texto: String,
    pub manual: bool,
    /// R-WIRE: identidade desta TENTATIVA (não do conteúdo), para o motor não duplicar a
    /// repetição da mesma tentativa (nó respondeu 202, passo repetido) e deixar passar a
    /// seguinte, mesmo com o mesmo texto. Vazia = sem chave (retomada manual: cada pedido da
    /// pessoa é uma tentativa nova).
    pub chave: String,
}

/// Porta direta para o motor (sem fila `envios` em disco).
pub trait PortaMotorRetomada: Send + Sync {
    fn enviar_retomada<'a>(
        &'a self,
        envio: EnvioRetomadaMotor,
    ) -> FutRetomada<'a, Result<(), String>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvisoSinoRetomada {
    pub email: String,
    pub titulo: String,
    pub detalhe: String,
    pub grave: bool,
    pub chave: String,
}

pub trait PortaSinoRetomada: Send + Sync {
    fn avisar(&self, aviso: AvisoSinoRetomada);
}

/// Fatia R: porta para a passagem de bastão da mãe quebrada (implementada pela equipe).
pub trait PortaBastaoRetomada: Send + Sync {
    fn continuar_mae<'a>(
        &'a self,
        email: String,
        conversa_id: i64,
        pedido: PedidoBastao,
        agora_ms: i64,
    ) -> FutRetomada<'a, Result<ResultadoBastao, Recusa>>;
}

/// R-res-3 (legado 957): reserva na queda por erro de conta sem volta. Implementada pelo
/// servidor com a **mesma escolha de conta** da troca no limite (fila de contas e reserva de
/// modelos da sessão, só do mesmo agente, por `agentes_contas_alcance`): ver
/// `docs/fatia-r-reserva.md` §4.3. Sem porta, a retomada vai direto ao bastão (R-res-2).
pub trait PortaReservaRetomada: Send + Sync {
    /// Há para onde a sessão seguir agora (outra conta do mesmo agente, ou outro modelo da
    /// reserva servido por conta da pessoa)? Mesma consulta da troca, sem aplicar.
    fn tem_saida<'a>(
        &'a self,
        email: String,
        conversa_id: i64,
        agente: String,
        sessao: String,
    ) -> FutRetomada<'a, bool>;

    /// Troca a sessão para a saída e só então manda `envio.texto` **na mesma sessão**, num
    /// passo só (sob a trava da sessão: o envio não sai na conta bloqueada). `erro` é o erro
    /// de conta que derrubou a conversa (a conta dele fica fora da escolha nesta parada).
    /// `Ok(true)`: trocou e mandou. `Ok(false)`: a saída sumiu, nada mudou. `Err`: falhou.
    fn trocar_e_enviar<'a>(
        &'a self,
        envio: EnvioRetomadaMotor,
        erro: String,
    ) -> FutRetomada<'a, Result<bool, String>>;
}

/// Porta para verificar trava de escopo ativa (evita duplicação quando há lock ativo).
pub trait PortaEscopoRetomada: Send + Sync {
    fn conversa_tem_trava_ativa(&self, email: &str, conversa_id: i64) -> bool;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum EventoMotorRetomada {
    TurnoIniciado {
        email: String,
        conversa_id: i64,
        agora_ms: i64,
    },
    TurnoConcluido {
        email: String,
        conversa_id: i64,
        agora_ms: i64,
    },
    TurnoFalhou {
        email: String,
        conversa_id: i64,
        erro: String,
        agora_ms: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistroRetomada {
    pub id: i64,
    pub email: String,
    pub item_id: i64,
    pub conversa_id: i64,
    pub motivo: String,
    pub estado: String,
    pub tentativas: i64,
    pub max_tentativas: i64,
    pub ultimo_erro: String,
    pub ultima_tentativa_em: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResultadoPassoRetomada {
    pub retomadas: usize,
    pub resolvidas: usize,
    pub esgotadas: usize,
    pub ignoradas: usize,
    /// Fatia R: passagens de bastão disparadas (mãe em erro definitivo com delegados vivos).
    #[serde(default)]
    pub bastoes: usize,
    /// Fatia R: delegados retomados por erro transitório (já contados em `retomadas`).
    #[serde(default)]
    pub delegados: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumoRetomada {
    pub ativas: usize,
    pub esgotadas: usize,
    pub resolvidas: usize,
    pub lista: Vec<RegistroRetomada>,
}

struct GuardaEmVoo {
    conjunto: Arc<Mutex<HashSet<i64>>>,
    conversa_id: i64,
}

impl Drop for GuardaEmVoo {
    fn drop(&mut self) {
        if let Ok(mut g) = self.conjunto.lock() {
            g.remove(&self.conversa_id);
        }
    }
}

/// A mãe parada por erro definitivo que pode passar o bastão, como o passo a leu.
#[derive(Clone, Copy)]
struct MaeQuebrada<'a> {
    email: &'a str,
    item_id: i64,
    conversa_id: i64,
    parou_em: Option<i64>,
    motivo: &'a str,
}

/// R-res-3: a conversa parada por erro de conta sem volta, como o passo a leu.
struct QuedaDeConta<'a> {
    email: &'a str,
    item_id: i64,
    conversa_id: i64,
    agente: &'a str,
    sessao: &'a str,
    cwd: &'a str,
    pedido: &'a str,
    resumo: &'a str,
    parou_em: Option<i64>,
    erro: &'a str,
}

pub struct ServicoRetomada {
    nucleo: SqlitePool,
    eventos: SqlitePool,
    /// Emissor oficial de eventos (`retomada.enviada`). Sem `com_emissor`, um próprio, sem ouvintes.
    emissor: Arc<ServicoEventos>,
    motor: Arc<dyn PortaMotorRetomada>,
    sino: Option<Arc<dyn PortaSinoRetomada>>,
    escopo: Option<Arc<dyn PortaEscopoRetomada>>,
    bastao: Option<Arc<dyn PortaBastaoRetomada>>,
    reserva: Option<Arc<dyn PortaReservaRetomada>>,
    /// Guarda RAII antiduplicação por `conversa_id` (nunca atravessa `.await`).
    em_voo: Arc<Mutex<HashSet<i64>>>,
    /// Último erro observado por evento do motor por `conversa_id` (sem retrato periódico).
    ultimos_erros_evento: Mutex<HashMap<i64, (String, i64)>>,
}

impl ServicoRetomada {
    pub fn novo(
        nucleo: SqlitePool,
        eventos: SqlitePool,
        motor: Arc<dyn PortaMotorRetomada>,
    ) -> Self {
        let emissor = Arc::new(ServicoEventos::novo(nucleo.clone(), eventos.clone()));
        Self {
            nucleo,
            eventos,
            emissor,
            motor,
            sino: None,
            escopo: None,
            bastao: None,
            reserva: None,
            em_voo: Arc::new(Mutex::new(HashSet::new())),
            ultimos_erros_evento: Mutex::new(HashMap::new()),
        }
    }

    /// Liga o emissor do serviço (com os ouvintes de rotina, gatilho e tela) no lugar do próprio.
    pub fn com_emissor(mut self, emissor: Arc<ServicoEventos>) -> Self {
        self.emissor = emissor;
        self
    }

    pub fn com_sino(mut self, sino: Arc<dyn PortaSinoRetomada>) -> Self {
        self.sino = Some(sino);
        self
    }

    pub fn com_escopo(mut self, escopo: Arc<dyn PortaEscopoRetomada>) -> Self {
        self.escopo = Some(escopo);
        self
    }

    pub fn com_bastao(mut self, bastao: Arc<dyn PortaBastaoRetomada>) -> Self {
        self.bastao = Some(bastao);
        self
    }

    /// R-res-3: liga a reserva na queda por erro de conta sem volta.
    pub fn com_reserva(mut self, reserva: Arc<dyn PortaReservaRetomada>) -> Self {
        self.reserva = Some(reserva);
        self
    }

    fn adquirir_em_voo(&self, conversa_id: i64) -> Option<GuardaEmVoo> {
        let mut g = self.em_voo.lock().ok()?;
        if !g.insert(conversa_id) {
            return None;
        }
        Some(GuardaEmVoo {
            conjunto: Arc::clone(&self.em_voo),
            conversa_id,
        })
    }

    async fn anotar(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) {
        let _ = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(cortar_chars(detalhe, 400))
        .bind(agora_ms)
        .execute(&self.eventos)
        .await;
    }

    async fn emitir_evento(
        &self,
        email: &str,
        conversa_id: i64,
        tipo: &str,
        dados: serde_json::Value,
        agora_ms: i64,
    ) {
        let _ = self
            .emissor
            .emitir(
                email,
                tipo,
                &dados,
                Some(conversa_id),
                OrigemEvento::App,
                agora_ms,
            )
            .await;
    }

    /// Reage diretamente aos eventos do motor (substitui a leitura de retratos periódicos).
    pub async fn ao_evento_motor(&self, evento: EventoMotorRetomada) -> Result<(), Recusa> {
        match evento {
            EventoMotorRetomada::TurnoIniciado {
                email,
                conversa_id,
                agora_ms,
            } => {
                if let Ok(mut g) = self.ultimos_erros_evento.lock() {
                    g.remove(&conversa_id);
                }
                let _ = sqlx::query(
                    "UPDATE conversas SET rodando = 1, rodando_desde = ?1, ultima_atividade = ?1, \
                     limite = CASE WHEN limite LIKE ?4 OR limite LIKE ?5 THEN '' ELSE limite END, \
                     atualizado_em = ?1 WHERE id = ?2 AND email = ?3",
                )
                .bind(agora_ms)
                .bind(conversa_id)
                .bind(&email)
                .bind(format!("{PREFIXO_LIMITE_ERRO}%"))
                // R-res-1: o turno começou, a conta serve de novo.
                .bind(format!("{PREFIXO_LIMITE_CONTA}%"))
                .execute(&self.nucleo)
                .await;
                Ok(())
            }
            EventoMotorRetomada::TurnoConcluido {
                email,
                conversa_id,
                agora_ms,
            } => {
                if let Ok(mut g) = self.ultimos_erros_evento.lock() {
                    g.remove(&conversa_id);
                }
                let _ = sqlx::query(
                    "UPDATE conversas SET rodando = 0, ultima_atividade = ?1, atualizado_em = ?1, \
                     limite = CASE WHEN limite LIKE ?4 OR limite LIKE ?5 THEN '' ELSE limite END \
                     WHERE id = ?2 AND email = ?3",
                )
                .bind(agora_ms)
                .bind(conversa_id)
                .bind(&email)
                .bind(format!("{PREFIXO_LIMITE_ERRO}%"))
                .bind(format!("{PREFIXO_LIMITE_CONTA}%"))
                .execute(&self.nucleo)
                .await;
                let _ = sqlx::query(
                    "UPDATE retomadas SET estado = 'resolvida', atualizado_em = ?1 \
                     WHERE conversa_id = ?2 AND email = ?3 AND estado = 'retomada'",
                )
                .bind(agora_ms)
                .bind(conversa_id)
                .bind(&email)
                .execute(&self.nucleo)
                .await;
                Ok(())
            }
            EventoMotorRetomada::TurnoFalhou {
                email,
                conversa_id,
                erro,
                agora_ms,
            } => {
                let eh_conta = erro_de_conta(&erro);
                if let Ok(mut g) = self.ultimos_erros_evento.lock() {
                    if !g.contains_key(&conversa_id) {
                        if g.len() >= MAX_ERROS_EVENTO_RAM {
                            g.retain(|_, (_, ts)| {
                                agora_ms.saturating_sub(*ts) < JANELA_RETOMADA_MS
                            });
                        }
                        while g.len() >= MAX_ERROS_EVENTO_RAM {
                            let mais_antigo = g
                                .iter()
                                .min_by_key(|(cid, (_, ts))| (*ts, **cid))
                                .map(|(&cid, _)| cid);
                            let Some(cid) = mais_antigo else {
                                break;
                            };
                            g.remove(&cid);
                        }
                    }
                    g.insert(conversa_id, (erro.clone(), agora_ms));
                }
                if eh_conta {
                    let _ = sqlx::query(
                        "UPDATE conversas SET rodando = 0, parou_em = ?1, limite = ?2, \
                         atualizado_em = ?1 WHERE id = ?3 AND email = ?4",
                    )
                    .bind(agora_ms)
                    // R-res-1: JSON `{tipo:"conta"}` com `definitivo`, classificado no texto inteiro.
                    .bind(limite_de_conta(&erro))
                    .bind(conversa_id)
                    .bind(&email)
                    .execute(&self.nucleo)
                    .await;
                } else {
                    // Fatia R: o erro explícito fica na conversa (sobrevive a reinício e a tela vê
                    // "mãe com erro"); não sobrescreve limite de conta já gravado.
                    let _ = sqlx::query(
                        "UPDATE conversas SET rodando = 0, parou_em = ?1, atualizado_em = ?1, \
                         limite = CASE WHEN limite = '' OR limite LIKE ?4 THEN ?5 ELSE limite END \
                         WHERE id = ?2 AND email = ?3",
                    )
                    .bind(agora_ms)
                    .bind(conversa_id)
                    .bind(&email)
                    .bind(format!("{PREFIXO_LIMITE_ERRO}%"))
                    .bind(limite_de_erro(&erro))
                    .execute(&self.nucleo)
                    .await;
                }
                Ok(())
            }
        }
    }

    async fn tem_duvida_ou_entrega_aberta(
        &self,
        email: &str,
        conversa_id: i64,
    ) -> Result<bool, Recusa> {
        let d_row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM duvidas WHERE email = ?1 AND conversa_id = ?2 AND estado = 'aberta'",
        )
        .bind(email)
        .bind(conversa_id)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao verificar dúvidas abertas: {e}")))?;
        let d_qtd: i64 = d_row.try_get("qtd").unwrap_or(0);
        if d_qtd > 0 {
            return Ok(true);
        }

        let e_row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM entregas WHERE email = ?1 AND conversa_id = ?2 AND estado = 'pronta'",
        )
        .bind(email)
        .bind(conversa_id)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao verificar entregas prontas: {e}")))?;
        let e_qtd: i64 = e_row.try_get("qtd").unwrap_or(0);
        Ok(e_qtd > 0)
    }

    /// Fatia R: a conversa tem delegado trabalhando, na fila ou com retorno guardado.
    async fn tem_delegacoes_vivas(&self, email: &str, conversa_id: i64) -> Result<bool, Recusa> {
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM trocas WHERE email = ?1 AND origem_conversa_id = ?2 \
             AND tipo IN ('subchat', 'repasse', 'consulta', 'mensagem', 'revisao') \
             AND estado IN ('aberta', 'enfileirada', 'entregue', 'abrindo', 'respondida')",
        )
        .bind(email)
        .bind(conversa_id)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao verificar delegações vivas: {e}")))?;
        Ok(qtd > 0)
    }

    fn tem_trava_de_escopo(&self, email: &str, conversa_id: i64, escopo_col: &str) -> bool {
        if let Some(porta) = &self.escopo
            && porta.conversa_tem_trava_ativa(email, conversa_id)
        {
            return true;
        }
        let limpo = escopo_col.trim();
        !limpo.is_empty() && limpo != "{}" && limpo != "[]"
    }

    /// Tamanho atual do cache RAM de últimos erros de evento (verificação de hard-cap).
    pub fn tamanho_cache_erros_evento(&self) -> usize {
        self.ultimos_erros_evento
            .lock()
            .map(|g| g.len())
            .unwrap_or(0)
    }

    /// Executa 1 passo de varredura reativa de retomadas (respeitando janela 24h, cooldown 20m,
    /// max 2 tentativas, max 1/passo/pessoa, guarda antiduplicação rate-limit e trava de escopo).
    pub async fn passo_agora(&self, agora_ms: i64) -> Result<ResultadoPassoRetomada, Recusa> {
        let mut res = ResultadoPassoRetomada::default();
        let corte_janela = agora_ms.saturating_sub(JANELA_RETOMADA_MS);

        // 1. Resolve retomadas abertas cujas conversas já concluíram, entraram em espera ou avançaram.
        let abertas = sqlx::query(
            "SELECT r.id, r.email, r.item_id, r.conversa_id, r.ultima_tentativa_em, \
                    c.situacao, c.estado AS conv_estado, c.ultima_atividade \
             FROM retomadas r \
             LEFT JOIN conversas c ON c.id = r.conversa_id AND c.email = r.email \
             WHERE r.estado = 'retomada'",
        )
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar retomadas abertas: {e}")))?;

        for row in abertas {
            let rid: i64 = row.try_get("id").unwrap_or(0);
            let conv_sit: String = row.try_get("situacao").unwrap_or_default();
            let conv_est: String = row.try_get("conv_estado").unwrap_or_default();
            let ult_at: Option<i64> = row.try_get("ultima_atividade").ok().flatten();
            let ult_tent: Option<i64> = row.try_get("ultima_tentativa_em").ok().flatten();

            let resolveu = conv_est != "ativa"
                // : `parou` (cancelamento ou recusa) também encerra: não se retoma sozinha.
                || matches!(conv_sit.as_str(), "concluida" | "esperando" | "parou")
                || (ult_at.is_some()
                    && ult_tent.is_some()
                    && ult_at.unwrap_or(0) > ult_tent.unwrap_or(0).saturating_add(30_000)
                    && conv_sit == "concluida");
            if resolveu {
                let upd = sqlx::query(
                    "UPDATE retomadas SET estado = 'resolvida', atualizado_em = ?1 \
                     WHERE id = ?2 AND estado = 'retomada'",
                )
                .bind(agora_ms)
                .bind(rid)
                .execute(&self.nucleo)
                .await;
                if upd.is_ok_and(|r| r.rows_affected() > 0) {
                    res.resolvidas += 1;
                }
            }
        }

        // 2. Avalia itens entregues dentro da janela de 24h com conversa ativa.
        let candidatos = sqlx::query(
            "SELECT i.id AS item_id, i.email, i.texto AS pedido, i.conversa_id, \
                    i.entregue_em, i.criado_em AS item_criado_em, \
                    c.agente, c.sessao, c.cwd, c.resumo, c.situacao, c.estado AS conv_estado, \
                    c.rodando, c.ultima_atividade, c.parou_em, c.atualizado_em AS conv_at, \
                    c.limite, c.escopo, c.ultima_resposta, c.pessoa_em \
             FROM itens i \
             JOIN conversas c ON c.id = i.conversa_id AND c.email = i.email \
             WHERE i.estado = 'entregue' \
               AND COALESCE(i.entregue_em, i.criado_em) >= ?1 \
               AND c.estado = 'ativa' \
             ORDER BY COALESCE(i.entregue_em, i.criado_em) ASC, i.id ASC",
        )
        .bind(corte_janela)
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| {
            Recusa::nova(
                500,
                format!("Falha ao buscar itens elegíveis para retomada: {e}"),
            )
        })?;

        let mut envios_por_pessoa: HashMap<String, usize> = HashMap::new();

        for row in candidatos {
            let item_id: i64 = row.try_get("item_id").unwrap_or(0);
            let email: String = row.try_get("email").unwrap_or_default();
            let pedido: String = row.try_get("pedido").unwrap_or_default();
            let conversa_id: i64 = row.try_get("conversa_id").unwrap_or(0);
            let agente: String = row.try_get("agente").unwrap_or_default();
            let sessao: Option<String> = row.try_get("sessao").ok().flatten();
            let cwd: String = row.try_get("cwd").unwrap_or_default();
            let resumo: String = row.try_get("resumo").unwrap_or_default();
            let situacao: String = row.try_get("situacao").unwrap_or_default();
            let rodando: i64 = row.try_get("rodando").unwrap_or(0);
            let ultima_atividade: Option<i64> = row.try_get("ultima_atividade").ok().flatten();
            let parou_em: Option<i64> = row.try_get("parou_em").ok().flatten();
            let conv_at: i64 = row.try_get("conv_at").unwrap_or(0);
            let limite: String = row.try_get("limite").unwrap_or_default();
            let escopo_col: String = row.try_get("escopo").unwrap_or_default();
            let ultima_resposta: String = row.try_get("ultima_resposta").unwrap_or_default();
            let pessoa_em: Option<i64> = row.try_get("pessoa_em").ok().flatten();

            let Some(sessao) = sessao.filter(|s| !s.trim().is_empty()) else {
                res.ignoradas += 1;
                continue;
            };
            if rodando != 0 || matches!(situacao.as_str(), "concluida" | "esperando" | "parou") {
                res.ignoradas += 1;
                continue;
            }
            // Fatia R: limite de erro explícito (`{"tipo":"erro"}`) não é limite de conta: a mãe
            // caiu e não está esperando em paz. Limite de conta/modelo que volta (uso, cota com
            // `volta`, texto cru antigo) continua bloqueando: quem cuida é a troca no limite.
            let lim_erro = limite_eh_erro_explicito(&limite, parou_em, pessoa_em);
            let definitivo = limite_eh_definitivo(&limite, parou_em, pessoa_em);
            if !limite.trim().is_empty() && lim_erro.is_none() && !definitivo {
                res.ignoradas += 1;
                continue;
            }
            // Fatia R: erro definitivo (contexto estourado, sessão sumida, crédito, conta) não se
            // retoma na mesma sessão: com delegados vivos, passa o bastão; sem eles, é da pessoa.
            // R-res-2 (legado 957): inclui o erro de conta sem volta (`{"tipo":"conta",
            // "definitivo":true}`: cobrança, assinatura, chave), que antes deixava a mãe parada
            // para sempre. O bastão não cancela nenhum filho (`continuar_mae_quebrada`).
            if definitivo {
                let lido = ler_limite_bruto(&limite);
                let de_conta = lido.as_ref().is_some_and(|l| l.tipo == "conta");
                let motivo = lido.map(|l| l.texto).unwrap_or_default();
                // R-res-3 (legado 957, primeira passada): erro de conta sem volta tenta uma vez
                // a reserva na mesma sessão; persistindo (ou sem saída), segue para o bastão.
                if de_conta
                    && self
                        .tentar_reserva(
                            &QuedaDeConta {
                                email: &email,
                                item_id,
                                conversa_id,
                                agente: &agente,
                                sessao: &sessao,
                                cwd: &cwd,
                                pedido: &pedido,
                                resumo: &resumo,
                                parou_em,
                                erro: &motivo,
                            },
                            agora_ms,
                            &mut envios_por_pessoa,
                            &mut res,
                        )
                        .await?
                {
                    continue;
                }
                self.talvez_passar_bastao(
                    &MaeQuebrada {
                        email: &email,
                        item_id,
                        conversa_id,
                        parou_em,
                        motivo: &motivo,
                    },
                    agora_ms,
                    &mut res,
                )
                .await?;
                continue;
            }
            if self.tem_trava_de_escopo(&email, conversa_id, &escopo_col) {
                res.ignoradas += 1;
                continue;
            }
            if self
                .tem_duvida_ou_entrega_aberta(&email, conversa_id)
                .await?
            {
                res.ignoradas += 1;
                continue;
            }

            let erro_ram = self
                .ultimos_erros_evento
                .lock()
                .ok()
                .and_then(|g| g.get(&conversa_id).map(|(e, _)| e.clone()))
                .unwrap_or_default();
            // Fatia R: o erro gravado em `limite` vale como o da RAM (reinício não apaga).
            let erro_ev = if erro_ram.trim().is_empty() {
                lim_erro
                    .as_ref()
                    .map(|l| l.texto.clone())
                    .unwrap_or_default()
            } else {
                erro_ram
            };
            let erro_explicito = !erro_ev.trim().is_empty() || lim_erro.is_some();
            if erro_de_conta(&erro_ev) || erro_de_conta(&ultima_resposta) {
                res.ignoradas += 1;
                continue;
            }

            // Verifica retomada existente para o item OU outra retomada ativa na mesma conversa (antiduplicação).
            let existente = self.obter_por_item(item_id).await?;
            if let Some(ref reg) = existente {
                if reg.estado == "esgotada" || reg.estado == "resolvida" {
                    res.ignoradas += 1;
                    continue;
                }
                if let Some(ult) = reg.ultima_tentativa_em
                    && agora_ms.saturating_sub(ult) < COOLDOWN_RETOMADA_MS
                {
                    res.ignoradas += 1;
                    continue;
                }
            } else {
                let ativa_na_conv = self
                    .conversa_tem_retomada_ativa(&email, conversa_id)
                    .await?;
                if ativa_na_conv {
                    res.ignoradas += 1;
                    continue;
                }
            }

            // Classifica motivo de disparo.
            let ref_atividade = ultima_atividade.unwrap_or(conv_at);
            let silencio_ms = agora_ms.saturating_sub(ref_atividade);
            let motivo = if let Some(p_em) = parou_em
                && agora_ms.saturating_sub(p_em) >= ESPERA_QUEDA_MS
                && (erro_eh_transitorio(&erro_ev)
                    || erro_eh_transitorio(&ultima_resposta)
                    || ultima_resposta.trim().is_empty())
            {
                Some("caiu")
            } else if silencio_ms >= ABANDONO_RETOMADA_MS {
                Some("abandono")
            } else if silencio_ms >= SILENCIO_RETOMADA_MS {
                Some("sem_sinal")
            } else {
                None
            };

            let Some(motivo) = motivo else {
                res.ignoradas += 1;
                continue;
            };
            // Fatia R: mãe esperando colegas em paz (sem erro explícito) não é acordada por
            // silêncio; com erro explícito ("caiu") retoma mesmo com trocas ativas.
            if motivo != "caiu"
                && !erro_explicito
                && self.tem_delegacoes_vivas(&email, conversa_id).await?
            {
                res.ignoradas += 1;
                continue;
            }

            // Verifica se já esgotou o teto de tentativas automáticas.
            let tentativas_atuais = existente.as_ref().map(|r| r.tentativas).unwrap_or(0);
            let max_tent = existente
                .as_ref()
                .map(|r| r.max_tentativas)
                .unwrap_or(MAX_TENTATIVAS_AUTO);
            if tentativas_atuais >= max_tent {
                if let Some(reg) = existente {
                    let upd = sqlx::query(
                        "UPDATE retomadas SET estado = 'esgotada', atualizado_em = ?1 \
                         WHERE id = ?2 AND estado = 'retomada'",
                    )
                    .bind(agora_ms)
                    .bind(reg.id)
                    .execute(&self.nucleo)
                    .await;
                    if upd.is_ok_and(|r| r.rows_affected() > 0) {
                        res.esgotadas += 1;
                        if let Some(sino) = &self.sino {
                            sino.avisar(AvisoSinoRetomada {
                                email: email.clone(),
                                titulo: format!("Item #{item_id} não respondeu após {max_tent} retomadas"),
                                detalhe: format!(
                                    "Conversa #{conversa_id} ficou parada ({motivo}). Abra para retomar manualmente."
                                ),
                                grave: true,
                                chave: format!("retomada-esgotada-{item_id}"),
                            });
                        }
                        self.anotar(
                            &email,
                            "sistema",
                            "retomada-esgotada",
                            &item_id.to_string(),
                            &format!("conversa #{conversa_id} ({motivo})"),
                            agora_ms,
                        )
                        .await;
                    }
                }
                continue;
            }

            // Respeita teto MAX_POR_PASSO_PESSOA (1 por pessoa por passo).
            let ja_enviou = envios_por_pessoa.get(&email).copied().unwrap_or(0);
            if ja_enviou >= MAX_POR_PASSO_PESSOA {
                res.ignoradas += 1;
                continue;
            }

            let Some(_guarda) = self.adquirir_em_voo(conversa_id) else {
                res.ignoradas += 1;
                continue;
            };

            // CAS otimista antes do envio ao motor para fechar corrida TOCTOU entre passos/manual.
            let cas = sqlx::query(
                "UPDATE conversas \
                 SET rodando = 1, rodando_desde = ?1, atualizado_em = ?1 \
                 WHERE id = ?2 AND email = ?3 AND estado = 'ativa' AND rodando = 0 \
                   AND (limite = '' OR limite LIKE ?4)",
            )
            .bind(agora_ms)
            .bind(conversa_id)
            .bind(&email)
            .bind(format!("{PREFIXO_LIMITE_ERRO}%"))
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha no CAS de retomada automática: {e}")))?;
            if cas.rows_affected() == 0 {
                res.ignoradas += 1;
                continue;
            }

            let proxima_tent = tentativas_atuais + 1;
            let texto =
                texto_da_retomada_auto(item_id, &pedido, &resumo, proxima_tent, max_tent, motivo);

            let envio = self
                .motor
                .enviar_retomada(EnvioRetomadaMotor {
                    email: email.clone(),
                    item_id,
                    conversa_id,
                    agente,
                    sessao,
                    cwd,
                    texto,
                    manual: false,
                    // O registro e o número da tentativa (gravado só depois do envio aceito) e
                    // a queda que a motivou: repetir esta tentativa leva a mesma chave.
                    chave: format!(
                        "auto-{item_id}-r{}-t{proxima_tent}-p{}",
                        existente.as_ref().map_or(0, |r| r.id),
                        parou_em.unwrap_or(0)
                    ),
                })
                .await;

            match envio {
                Ok(()) => {
                    self.gravar_tentativa(
                        &email,
                        item_id,
                        conversa_id,
                        motivo,
                        proxima_tent,
                        max_tent,
                        "",
                        agora_ms,
                    )
                    .await?;
                    *envios_por_pessoa.entry(email.clone()).or_insert(0) += 1;
                    res.retomadas += 1;
                    self.anotar(
                        &email,
                        "sistema",
                        "retomada-auto",
                        &item_id.to_string(),
                        &format!("tentativa {proxima_tent}/{max_tent} ({motivo})"),
                        agora_ms,
                    )
                    .await;
                    self.emitir_evento(
                        &email,
                        conversa_id,
                        "retomada.enviada",
                        json!({
                            "item_id": item_id,
                            "conversa_id": conversa_id,
                            "motivo": motivo,
                            "tentativa": proxima_tent,
                            "max_tentativas": max_tent,
                        }),
                        agora_ms,
                    )
                    .await;
                }
                Err(err) => {
                    if erro_de_conta(&err) {
                        let _ = sqlx::query(
                            "UPDATE conversas SET rodando = 0, limite = ?1, atualizado_em = ?2 \
                             WHERE id = ?3 AND email = ?4",
                        )
                        .bind(limite_de_conta(&err))
                        .bind(agora_ms)
                        .bind(conversa_id)
                        .bind(&email)
                        .execute(&self.nucleo)
                        .await;
                    } else {
                        let _ = sqlx::query(
                            "UPDATE conversas SET rodando = 0, atualizado_em = ?1 \
                             WHERE id = ?2 AND email = ?3",
                        )
                        .bind(agora_ms)
                        .bind(conversa_id)
                        .bind(&email)
                        .execute(&self.nucleo)
                        .await;
                    }
                    let _ = self
                        .gravar_tentativa(
                            &email,
                            item_id,
                            conversa_id,
                            motivo,
                            proxima_tent,
                            max_tent,
                            &err,
                            agora_ms,
                        )
                        .await;
                }
            }
        }

        // 3. Fatia R: delegados que caíram por erro transitório retomam com teto anti-laço.
        self.passo_delegados(agora_ms, &mut envios_por_pessoa, &mut res)
            .await?;

        Ok(res)
    }

    /// Fatia R: mãe em erro definitivo. Com delegados vivos (trabalhando, na fila ou com retorno
    /// guardado) e porta de bastão ligada, abre a sucessora; o cooldown e o teto da retomada do
    /// item valem para a tentativa (não tenta a cada tique).
    #[allow(clippy::too_many_arguments)]
    /// R-res-3: a tentativa única de reserva na queda por erro de conta sem volta. `Ok(true)`:
    /// tratada aqui (mandou, falhou e conta como tentativa, ou espera); `Ok(false)`: segue para
    /// o bastão (sem porta, sem saída, a saída sumiu, ou a tentativa do item já foi feita e o
    /// erro persistiu).
    async fn tentar_reserva(
        &self,
        q: &QuedaDeConta<'_>,
        agora_ms: i64,
        envios_por_pessoa: &mut HashMap<String, usize>,
        res: &mut ResultadoPassoRetomada,
    ) -> Result<bool, Recusa> {
        let Some(porta) = self.reserva.clone() else {
            return Ok(false);
        };
        if q.parou_em
            .is_none_or(|p| agora_ms.saturating_sub(p) < ESPERA_QUEDA_MS)
        {
            res.ignoradas += 1;
            return Ok(true);
        }
        // Uma vez por item (legado `!ret?.tentativas`): já tentou e caiu de novo, é bastão.
        let existente = self.obter_por_item(q.item_id).await?;
        if existente
            .as_ref()
            .is_some_and(|r| r.tentativas > 0 || r.estado == "esgotada")
        {
            return Ok(false);
        }
        if envios_por_pessoa.get(q.email).copied().unwrap_or(0) >= MAX_POR_PASSO_PESSOA {
            res.ignoradas += 1;
            return Ok(true);
        }
        if !porta
            .tem_saida(
                q.email.to_owned(),
                q.conversa_id,
                q.agente.to_owned(),
                q.sessao.to_owned(),
            )
            .await
        {
            return Ok(false);
        }
        let Some(guarda) = self.adquirir_em_voo(q.conversa_id) else {
            res.ignoradas += 1;
            return Ok(true);
        };
        // CAS: só a conversa ainda parada pelo erro de conta (nenhum outro passo ou a pessoa
        // mexeu). O limite fica até o turno começar (TurnoIniciado limpa, R-res-1).
        let cas = sqlx::query(
            "UPDATE conversas SET rodando = 1, rodando_desde = ?1, atualizado_em = ?1 \
             WHERE id = ?2 AND email = ?3 AND estado = 'ativa' AND rodando = 0 \
               AND limite LIKE ?4",
        )
        .bind(agora_ms)
        .bind(q.conversa_id)
        .bind(q.email)
        .bind(format!("{PREFIXO_LIMITE_CONTA}%"))
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha no CAS da reserva na queda: {e}")))?;
        if cas.rows_affected() == 0 {
            res.ignoradas += 1;
            return Ok(true);
        }
        let max_tent = MAX_TENTATIVAS_AUTO;
        let envio = EnvioRetomadaMotor {
            email: q.email.to_owned(),
            item_id: q.item_id,
            conversa_id: q.conversa_id,
            agente: q.agente.to_owned(),
            sessao: q.sessao.to_owned(),
            cwd: q.cwd.to_owned(),
            texto: texto_da_retomada_auto(q.item_id, q.pedido, q.resumo, 1, max_tent, "reserva"),
            manual: false,
            chave: format!("reserva-{}-p{}", q.item_id, q.parou_em.unwrap_or(0)),
        };
        let voltar_parada = || {
            sqlx::query(
                "UPDATE conversas SET rodando = 0, atualizado_em = ?1 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms)
            .bind(q.conversa_id)
            .bind(q.email)
            .execute(&self.nucleo)
        };
        match porta.trocar_e_enviar(envio, q.erro.to_owned()).await {
            Ok(true) => {
                self.gravar_tentativa(
                    q.email,
                    q.item_id,
                    q.conversa_id,
                    "reserva",
                    1,
                    max_tent,
                    "",
                    agora_ms,
                )
                .await?;
                *envios_por_pessoa.entry(q.email.to_owned()).or_insert(0) += 1;
                res.retomadas += 1;
                self.anotar(
                    q.email,
                    "sistema",
                    "retomada-reserva",
                    &q.item_id.to_string(),
                    &format!(
                        "conversa #{} seguiu noutra conta ou modelo ({})",
                        q.conversa_id,
                        cortar_chars(q.erro.trim(), 160)
                    ),
                    agora_ms,
                )
                .await;
                self.emitir_evento(
                    q.email,
                    q.conversa_id,
                    "retomada.enviada",
                    json!({
                        "item_id": q.item_id,
                        "conversa_id": q.conversa_id,
                        "motivo": "reserva",
                        "tentativa": 1,
                        "max_tentativas": max_tent,
                    }),
                    agora_ms,
                )
                .await;
                Ok(true)
            }
            Ok(false) => {
                let _ = voltar_parada().await;
                // Solta a guarda antes: o bastão logo a seguir precisa dela.
                drop(guarda);
                Ok(false)
            }
            Err(err) => {
                let _ = voltar_parada().await;
                // Conta como a tentativa do item: persistindo, o próximo passo é o bastão.
                self.gravar_tentativa(
                    q.email,
                    q.item_id,
                    q.conversa_id,
                    "reserva",
                    1,
                    max_tent,
                    &err,
                    agora_ms,
                )
                .await?;
                Ok(true)
            }
        }
    }

    async fn talvez_passar_bastao(
        &self,
        m: &MaeQuebrada<'_>,
        agora_ms: i64,
        res: &mut ResultadoPassoRetomada,
    ) -> Result<(), Recusa> {
        let MaeQuebrada {
            email,
            item_id,
            conversa_id,
            parou_em,
            motivo,
        } = *m;
        let Some(porta) = self.bastao.clone() else {
            res.ignoradas += 1;
            return Ok(());
        };
        if parou_em.is_none_or(|p| agora_ms.saturating_sub(p) < ESPERA_QUEDA_MS)
            || !self.tem_delegacoes_vivas(email, conversa_id).await?
        {
            res.ignoradas += 1;
            return Ok(());
        }
        // Mãe já substituída (marca gravada pela equipe ou por um passo anterior daqui): o
        // passo não a escolhe de novo, mesmo que a porta não a tenha arquivado.
        let cp_antiga = self.checkpoint_da_conversa(email, conversa_id).await?;
        if ler_checkpoint_bastao(&cp_antiga).is_some_and(|c| c.substituida_por_id.is_some()) {
            res.ignoradas += 1;
            return Ok(());
        }
        let existente = self.obter_por_item(item_id).await?;
        if let Some(ref reg) = existente
            && (reg.estado == "esgotada"
                || reg.tentativas >= reg.max_tentativas
                || reg
                    .ultima_tentativa_em
                    .is_some_and(|u| agora_ms.saturating_sub(u) < COOLDOWN_RETOMADA_MS))
        {
            res.ignoradas += 1;
            return Ok(());
        }
        let Some(_guarda) = self.adquirir_em_voo(conversa_id) else {
            res.ignoradas += 1;
            return Ok(());
        };
        let motivo_txt = if motivo.trim().is_empty() {
            "erro definitivo na conversa mãe".to_owned()
        } else {
            cortar_chars(motivo.trim(), 220)
        };
        let pedido = PedidoBastao {
            motivo: motivo_txt.clone(),
            item_id: Some(item_id),
            ..PedidoBastao::default()
        };
        match porta
            .continuar_mae(email.to_owned(), conversa_id, pedido, agora_ms)
            .await
        {
            Ok(r) => {
                res.bastoes += 1;
                // Marca a antiga como substituída (só se a porta ainda não marcou). Não grava em
                // `retomadas`: o registro é único por item e o item segue na sucessora, onde um
                // `resolvida` bloquearia a auto-retomada dela.
                if r.sucessora_id != conversa_id {
                    self.marcar_substituida(
                        email,
                        conversa_id,
                        r.sucessora_id,
                        &motivo_txt,
                        agora_ms,
                    )
                    .await?;
                }
                self.anotar(
                    email,
                    "sistema",
                    "retomada-bastao",
                    &item_id.to_string(),
                    &format!(
                        "conversa #{conversa_id} → #{} ({} retornos)",
                        r.sucessora_id,
                        r.retornos_entregues.len()
                    ),
                    agora_ms,
                )
                .await;
            }
            Err(e) if bastao_bloqueado(&e.mensagem) => {
                //  (legado): a sucessora caiu de novo pelo mesmo erro (ou o
                // pedido já esgotou): não abre outra; esgota, avisa e espera o clique.
                sqlx::query(
                    "INSERT INTO retomadas (email, item_id, conversa_id, motivo, estado, \
                     tentativas, max_tentativas, ultimo_erro, ultima_tentativa_em, criado_em, \
                     atualizado_em) VALUES (?1, ?2, ?3, 'bastao', 'esgotada', 1, 1, ?4, ?5, ?5, ?5) \
                     ON CONFLICT(item_id) DO UPDATE SET conversa_id = excluded.conversa_id, \
                     estado = 'esgotada', ultimo_erro = excluded.ultimo_erro, \
                     atualizado_em = excluded.atualizado_em WHERE retomadas.email = excluded.email",
                )
                .bind(email)
                .bind(item_id)
                .bind(conversa_id)
                .bind(cortar_chars(&e.mensagem, 300))
                .bind(agora_ms)
                .execute(&self.nucleo)
                .await
                .map_err(|e| Recusa::nova(500, format!("Falha ao esgotar a retomada: {e}")))?;
                res.esgotadas += 1;
                if let Some(sino) = &self.sino {
                    sino.avisar(AvisoSinoRetomada {
                        email: email.to_owned(),
                        titulo: format!(
                            "Pedido #{item_id} precisa de ação após passagem de bastão"
                        ),
                        detalhe: format!(
                            "{} Abra para continuar em conversa nova.",
                            cortar_chars(&e.mensagem, 200)
                        ),
                        grave: true,
                        chave: format!("retomada-esgotada-{item_id}"),
                    });
                }
                self.anotar(
                    email,
                    "sistema",
                    "retomada-bastao-esgotada",
                    &item_id.to_string(),
                    &format!("conversa #{conversa_id}"),
                    agora_ms,
                )
                .await;
            }
            Err(e) => {
                let prox = existente.as_ref().map_or(1, |r| r.tentativas + 1);
                let max = existente
                    .as_ref()
                    .map_or(MAX_TENTATIVAS_AUTO, |r| r.max_tentativas);
                self.gravar_tentativa(
                    email,
                    item_id,
                    conversa_id,
                    "bastao",
                    prox,
                    max,
                    &e.mensagem,
                    agora_ms,
                )
                .await?;
                res.ignoradas += 1;
            }
        }
        Ok(())
    }

    async fn checkpoint_da_conversa(
        &self,
        email: &str,
        conversa_id: i64,
    ) -> Result<String, Recusa> {
        let cp: Option<String> = sqlx::query_scalar(
            "SELECT ultimo_checkpoint FROM conversas WHERE id = ?1 AND email = ?2",
        )
        .bind(conversa_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao ler checkpoint da conversa: {e}")))?;
        Ok(cp.unwrap_or_default())
    }

    /// Grava `substituidaPorId` na antiga com compare-and-swap sobre o checkpoint lido; se a
    /// equipe já gravou (ou outro passo), não mexe.
    async fn marcar_substituida(
        &self,
        email: &str,
        antiga_id: i64,
        sucessora_id: i64,
        motivo: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let cp = self.checkpoint_da_conversa(email, antiga_id).await?;
        if ler_checkpoint_bastao(&cp).is_some_and(|c| c.substituida_por_id.is_some()) {
            return Ok(());
        }
        let novo = gravar_checkpoint_bastao(
            &cp,
            &CheckpointBastao {
                substituida_por_id: Some(sucessora_id),
                em: Some(agora_ms),
                motivo: Some(motivo.to_owned()),
                ..CheckpointBastao::default()
            },
        );
        sqlx::query(
            "UPDATE conversas SET ultimo_checkpoint = ?1 \
             WHERE id = ?2 AND email = ?3 AND ultimo_checkpoint = ?4",
        )
        .bind(novo)
        .bind(antiga_id)
        .bind(email)
        .bind(&cp)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao marcar a mãe substituída: {e}")))?;
        Ok(())
    }

    /// Fatia R: delegado (destino de troca em andamento) que parou por erro transitório retoma
    /// sozinho, com o teto anti-laço guardado na própria troca (`fila_dados.retomada`): até
    /// 3 tentativas a cada 6 h, 6 no total, 10 min entre elas; esgotado, avisa e para.
    async fn passo_delegados(
        &self,
        agora_ms: i64,
        envios_por_pessoa: &mut HashMap<String, usize>,
        res: &mut ResultadoPassoRetomada,
    ) -> Result<(), Recusa> {
        let rows = sqlx::query(
            "SELECT t.id AS troca_id, t.email, t.tipo, t.assunto, t.fila_dados, \
                    c.id AS conversa_id, c.agente, c.sessao, c.cwd, c.situacao, c.parou_em, \
                    c.pessoa_em, c.limite, c.ultima_resposta \
             FROM trocas t \
             JOIN conversas c ON c.id = t.destino_conversa_id AND c.email = t.email \
             WHERE t.estado = 'entregue' AND t.tipo IN ('subchat', 'repasse', 'consulta') \
               AND t.criado_em >= ?1 AND c.estado = 'ativa' AND c.rodando = 0 \
               AND c.parou_em IS NOT NULL \
             ORDER BY t.id ASC LIMIT 60",
        )
        .bind(agora_ms.saturating_sub(JANELA_RETOMADA_MS))
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao buscar delegados parados: {e}")))?;

        let mut vistas: HashSet<i64> = HashSet::new();
        for row in rows {
            let troca_id: i64 = row.try_get("troca_id").unwrap_or(0);
            let email: String = row.try_get("email").unwrap_or_default();
            let tipo: String = row.try_get("tipo").unwrap_or_default();
            let assunto: String = row.try_get("assunto").unwrap_or_default();
            let fila_dados: String = row.try_get("fila_dados").unwrap_or_default();
            let conversa_id: i64 = row.try_get("conversa_id").unwrap_or(0);
            let agente: String = row.try_get("agente").unwrap_or_default();
            let sessao: Option<String> = row.try_get("sessao").ok().flatten();
            let cwd: String = row.try_get("cwd").unwrap_or_default();
            let situacao: String = row.try_get("situacao").unwrap_or_default();
            let parou_em: Option<i64> = row.try_get("parou_em").ok().flatten();
            let pessoa_em: Option<i64> = row.try_get("pessoa_em").ok().flatten();
            let limite: String = row.try_get("limite").unwrap_or_default();
            let ultima_resposta: String = row.try_get("ultima_resposta").unwrap_or_default();

            if !vistas.insert(conversa_id) {
                continue;
            }
            let Some(sessao) = sessao.filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            if matches!(
                situacao.as_str(),
                "concluida" | "esperando" | "parada" | "parou"
            ) || limite_superado(parou_em, pessoa_em)
                || parou_em.is_none_or(|p| agora_ms.saturating_sub(p) < ESPERA_QUEDA_MS)
            {
                continue;
            }
            let lim_erro = limite_eh_erro_explicito(&limite, parou_em, pessoa_em);
            if (!limite.trim().is_empty() && lim_erro.is_none())
                || limite_eh_definitivo(&limite, parou_em, pessoa_em)
            {
                continue;
            }
            let erro_ram = self
                .ultimos_erros_evento
                .lock()
                .ok()
                .and_then(|g| g.get(&conversa_id).map(|(e, _)| e.clone()))
                .unwrap_or_default();
            let erro = if erro_ram.trim().is_empty() {
                lim_erro
                    .as_ref()
                    .map(|l| l.texto.clone())
                    .unwrap_or_default()
            } else {
                erro_ram
            };
            let interrompido = lim_erro.as_ref().is_some_and(|l| l.tipo == "interrompido");
            if erro_de_conta(&erro)
                || erro_de_conta(&ultima_resposta)
                || !(interrompido || erro_eh_transitorio(&erro))
            {
                continue;
            }
            if self
                .escopo
                .as_ref()
                .is_some_and(|p| p.conversa_tem_trava_ativa(&email, conversa_id))
                || self
                    .tem_duvida_ou_entrega_aberta(&email, conversa_id)
                    .await?
            {
                res.ignoradas += 1;
                continue;
            }

            match decidir_retomada_delegado(
                ler_retomada_troca(&fila_dados).as_ref(),
                agora_ms,
                &erro,
            ) {
                DecisaoTetoDelegado::Esperar => {
                    res.ignoradas += 1;
                }
                DecisaoTetoDelegado::Esgotar { meta } => {
                    let upd = sqlx::query(
                        "UPDATE trocas SET fila_dados = ?1, atualizado_em = ?2 \
                         WHERE id = ?3 AND estado = 'entregue'",
                    )
                    .bind(gravar_retomada_troca(&fila_dados, &meta))
                    .bind(agora_ms)
                    .bind(troca_id)
                    .execute(&self.nucleo)
                    .await
                    .map_err(|e| Recusa::nova(500, format!("Falha ao esgotar delegado: {e}")))?;
                    if upd.rows_affected() > 0 {
                        res.esgotadas += 1;
                        if let Some(sino) = &self.sino {
                            sino.avisar(AvisoSinoRetomada {
                                email: email.clone(),
                                titulo: format!(
                                    "Delegado da troca #{troca_id} parou de novo depois de {} retomadas",
                                    meta.total
                                ),
                                detalhe: format!(
                                    "Conversa #{conversa_id} segue parada ({}). Abra para continuar à mão.",
                                    cortar_chars(&erro, 120)
                                ),
                                grave: false,
                                chave: format!("retomada-delegado-esgotada-{troca_id}"),
                            });
                        }
                        self.anotar(
                            &email,
                            "sistema",
                            "retomada-delegado-esgotada",
                            &troca_id.to_string(),
                            &format!("conversa #{conversa_id}"),
                            agora_ms,
                        )
                        .await;
                    }
                }
                DecisaoTetoDelegado::Retomar { tentativa, meta } => {
                    if envios_por_pessoa.get(&email).copied().unwrap_or(0) >= MAX_POR_PASSO_PESSOA {
                        res.ignoradas += 1;
                        continue;
                    }
                    let Some(_guarda) = self.adquirir_em_voo(conversa_id) else {
                        res.ignoradas += 1;
                        continue;
                    };
                    let cas = sqlx::query(
                        "UPDATE conversas SET rodando = 1, rodando_desde = ?1, atualizado_em = ?1 \
                         WHERE id = ?2 AND email = ?3 AND estado = 'ativa' AND rodando = 0 \
                           AND (limite = '' OR limite LIKE ?4)",
                    )
                    .bind(agora_ms)
                    .bind(conversa_id)
                    .bind(&email)
                    .bind(format!("{PREFIXO_LIMITE_ERRO}%"))
                    .execute(&self.nucleo)
                    .await
                    .map_err(|e| Recusa::nova(500, format!("Falha no CAS do delegado: {e}")))?;
                    if cas.rows_affected() == 0 {
                        res.ignoradas += 1;
                        continue;
                    }
                    // O contador é gravado ANTES do envio: queda no meio não zera o teto.
                    sqlx::query(
                        "UPDATE trocas SET fila_dados = ?1, atualizado_em = ?2 \
                         WHERE id = ?3 AND estado = 'entregue'",
                    )
                    .bind(gravar_retomada_troca(&fila_dados, &meta))
                    .bind(agora_ms)
                    .bind(troca_id)
                    .execute(&self.nucleo)
                    .await
                    .map_err(|e| Recusa::nova(500, format!("Falha ao contar retomada: {e}")))?;
                    let texto =
                        texto_da_retomada_delegado(troca_id, &tipo, &assunto, tentativa, &erro);
                    let envio = self
                        .motor
                        .enviar_retomada(EnvioRetomadaMotor {
                            email: email.clone(),
                            // Delegado não tem item da Caixa: 0 marca retomada de troca.
                            item_id: 0,
                            conversa_id,
                            agente,
                            sessao,
                            cwd,
                            texto,
                            manual: false,
                            // Tentativa contada em `fila_dados.retomada` antes do envio.
                            chave: format!("delegado-{troca_id}-t{tentativa}"),
                        })
                        .await;
                    match envio {
                        Ok(()) => {
                            *envios_por_pessoa.entry(email.clone()).or_insert(0) += 1;
                            res.retomadas += 1;
                            res.delegados += 1;
                            self.anotar(
                                &email,
                                "sistema",
                                "retomada-delegado",
                                &troca_id.to_string(),
                                &format!(
                                    "conversa #{conversa_id} · tentativa {tentativa}/{}",
                                    nucleo_equipe::bastao::TETO_RETOMADA_DELEGADO
                                ),
                                agora_ms,
                            )
                            .await;
                        }
                        Err(err) => {
                            let _ = sqlx::query(
                                "UPDATE conversas SET rodando = 0, atualizado_em = ?1 \
                                 WHERE id = ?2 AND email = ?3",
                            )
                            .bind(agora_ms)
                            .bind(conversa_id)
                            .bind(&email)
                            .execute(&self.nucleo)
                            .await;
                            self.anotar(
                                &email,
                                "sistema",
                                "retomada-delegado-falhou",
                                &troca_id.to_string(),
                                &cortar_chars(&err, 200),
                                agora_ms,
                            )
                            .await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Fatia R (`novaConversa: true`): a pessoa pede para continuar o item numa conversa nova.
    /// Passa o bastão pela porta da equipe (migra delegados, retornos, dúvidas, entregas e
    /// agendados); não é aprovação humana de deploy, gasto ou envio externo.
    pub async fn retomar_em_nova_conversa(
        &self,
        email: &str,
        item_id: i64,
        instrucao_extra: Option<&str>,
        agora_ms: i64,
    ) -> Result<ResultadoBastao, Recusa> {
        let porta = self.bastao.clone().ok_or_else(|| {
            Recusa::nova(
                503,
                "Continuar em conversa nova não está ligado neste ambiente.",
            )
        })?;
        let conversa_id: Option<i64> =
            sqlx::query_scalar("SELECT conversa_id FROM itens WHERE id = ?1 AND email = ?2")
                .bind(item_id)
                .bind(email)
                .fetch_optional(&self.nucleo)
                .await
                .map_err(|e| Recusa::nova(500, format!("Falha ao ler item: {e}")))?
                .ok_or_else(|| Recusa::nova(404, "Item não encontrado."))?;
        let conversa_id =
            conversa_id.ok_or_else(|| Recusa::nova(409, "Este item ainda não tem conversa."))?;
        let Some(_guarda) = self.adquirir_em_voo(conversa_id) else {
            return Err(Recusa::nova(
                409,
                "Já existe uma retomada em andamento nesta conversa.",
            ));
        };
        //  (legado, achado 4): a mãe que está rodando agora não é arquivada nem
        // substituída; o limite velho sai (ela está viva). Volta com sucessora = a própria
        // conversa, que a rota devolve como `modo: "ja_rodando"`.
        let rodando = sqlx::query(
            "UPDATE conversas SET limite = '', atualizado_em = ?1 \
             WHERE id = ?2 AND email = ?3 AND estado = 'ativa' AND rodando <> 0",
        )
        .bind(agora_ms)
        .bind(conversa_id)
        .bind(email)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao conferir a conversa: {e}")))?
        .rows_affected()
            > 0;
        if rodando {
            self.anotar(
                email,
                "tela",
                "retomada-nova-conversa-ja-rodando",
                &item_id.to_string(),
                &format!("conversa #{conversa_id}"),
                agora_ms,
            )
            .await;
            return Ok(ResultadoBastao {
                sucessora_id: conversa_id,
                recuperada_de_id: conversa_id,
                ja_substituida: false,
                retornos_entregues: Vec::new(),
                delegados_ativos: 0,
            });
        }
        let pedido = PedidoBastao {
            motivo: "a pessoa pediu para continuar em conversa nova".to_owned(),
            solicitada_pela_pessoa: true,
            texto_extra: instrucao_extra.unwrap_or("").to_owned(),
            item_id: Some(item_id),
        };
        let r = porta
            .continuar_mae(email.to_owned(), conversa_id, pedido, agora_ms)
            .await?;
        self.anotar(
            email,
            "tela",
            "retomada-nova-conversa",
            &item_id.to_string(),
            &format!("conversa #{} → #{}", r.recuperada_de_id, r.sucessora_id),
            agora_ms,
        )
        .await;
        Ok(r)
    }

    /// Retomada manual acionada pela pessoa (valida posse por `email`, antiduplicação e escopo).
    pub async fn retomar_manual(
        &self,
        email: &str,
        item_id: i64,
        instrucao_extra: Option<&str>,
        agora_ms: i64,
    ) -> Result<RegistroRetomada, Recusa> {
        let row = sqlx::query(
            "SELECT i.id AS item_id, i.texto AS pedido, i.conversa_id, \
                    c.agente, c.sessao, c.cwd, c.resumo, c.estado AS conv_estado, \
                    c.rodando, c.escopo \
             FROM itens i \
             JOIN conversas c ON c.id = i.conversa_id \
             WHERE i.id = ?1 AND i.email = ?2 AND c.email = ?2 LIMIT 1",
        )
        .bind(item_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| {
            Recusa::nova(
                500,
                format!("Falha ao consultar item para retomada manual: {e}"),
            )
        })?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Item ou conversa não encontrada."));
        };
        let conv_estado: String = row.try_get("conv_estado").unwrap_or_default();
        if conv_estado != "ativa" {
            return Err(Recusa::nova(409, "A conversa deste item não está ativa."));
        }
        let rodando: i64 = row.try_get("rodando").unwrap_or(0);
        if rodando != 0 {
            return Err(Recusa::nova(
                409,
                "A conversa já está rodando neste momento.",
            ));
        }
        let conversa_id: i64 = row.try_get("conversa_id").unwrap_or(0);
        let escopo_col: String = row.try_get("escopo").unwrap_or_default();
        if self.tem_trava_de_escopo(email, conversa_id, &escopo_col) {
            return Err(Recusa::nova(
                409,
                "A conversa possui uma trava de escopo ativa; aguarde ou libere antes de retomar.",
            ));
        }
        let sessao: String = row
            .try_get::<Option<String>, _>("sessao")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Recusa::nova(409, "Conversa sem sessão ativa no motor."))?;

        let Some(_guarda) = self.adquirir_em_voo(conversa_id) else {
            return Err(Recusa::nova(
                409,
                "Já existe uma retomada em andamento para esta conversa.",
            ));
        };

        // CAS otimista antes do envio ao motor (evita duplo disparo concorrente).
        let cas = sqlx::query(
            "UPDATE conversas \
             SET rodando = 1, rodando_desde = ?1, atualizado_em = ?1 \
             WHERE id = ?2 AND email = ?3 AND estado = 'ativa' AND rodando = 0",
        )
        .bind(agora_ms)
        .bind(conversa_id)
        .bind(email)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha no CAS de retomada manual: {e}")))?;
        if cas.rows_affected() == 0 {
            return Err(Recusa::nova(
                409,
                "A conversa já está rodando ou não está ativa neste momento.",
            ));
        }

        let pedido: String = row.try_get("pedido").unwrap_or_default();
        let resumo: String = row.try_get("resumo").unwrap_or_default();
        let agente: String = row.try_get("agente").unwrap_or_default();
        let cwd: String = row.try_get("cwd").unwrap_or_default();
        let texto = texto_da_retomada_manual(item_id, &pedido, &resumo, instrucao_extra);

        if let Err(err) = self
            .motor
            .enviar_retomada(EnvioRetomadaMotor {
                email: email.to_string(),
                item_id,
                conversa_id,
                agente,
                sessao,
                cwd,
                texto,
                manual: true,
                chave: String::new(),
            })
            .await
        {
            let _ = sqlx::query(
                "UPDATE conversas SET rodando = 0, atualizado_em = ?1 \
                 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms)
            .bind(conversa_id)
            .bind(email)
            .execute(&self.nucleo)
            .await;
            return Err(Recusa::nova(
                502,
                format!("Falha ao enviar retomada manual: {err}"),
            ));
        }

        let anterior = self.obter_por_item(item_id).await?;
        let prox = anterior.as_ref().map(|r| r.tentativas + 1).unwrap_or(1);
        let max_t = anterior
            .as_ref()
            .map(|r| r.max_tentativas)
            .unwrap_or(MAX_TENTATIVAS_AUTO);

        self.gravar_tentativa(
            email,
            item_id,
            conversa_id,
            "manual",
            prox,
            max_t,
            "",
            agora_ms,
        )
        .await?;
        let _ = sqlx::query(
            "UPDATE conversas SET limite = '', atualizado_em = ?1 \
             WHERE id = ?2 AND email = ?3",
        )
        .bind(agora_ms)
        .bind(conversa_id)
        .bind(email)
        .execute(&self.nucleo)
        .await;

        self.anotar(
            email,
            "tela",
            "retomada-manual",
            &item_id.to_string(),
            &format!("conversa #{conversa_id}"),
            agora_ms,
        )
        .await;

        self.obter_por_item(item_id)
            .await?
            .ok_or_else(|| Recusa::nova(500, "Falha ao reler registro de retomada manual."))
    }

    pub async fn resumo(&self, email: &str) -> Result<ResumoRetomada, Recusa> {
        let rows = sqlx::query(
            "SELECT id, email, item_id, conversa_id, motivo, estado, tentativas, max_tentativas, \
                    ultimo_erro, ultima_tentativa_em, criado_em, atualizado_em \
             FROM retomadas \
             WHERE email = ?1 \
             ORDER BY atualizado_em DESC, id DESC \
             LIMIT 100",
        )
        .bind(email)
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar resumo de retomadas: {e}")))?;

        let mut lista = Vec::with_capacity(rows.len());
        let mut ativas = 0usize;
        let mut esgotadas = 0usize;
        let mut resolvidas = 0usize;
        for row in rows {
            let reg = mapear_retomada(&row)?;
            match reg.estado.as_str() {
                "retomada" => ativas += 1,
                "esgotada" => esgotadas += 1,
                "resolvida" => resolvidas += 1,
                _ => {}
            }
            lista.push(reg);
        }
        Ok(ResumoRetomada {
            ativas,
            esgotadas,
            resolvidas,
            lista,
        })
    }

    async fn obter_por_item(&self, item_id: i64) -> Result<Option<RegistroRetomada>, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, item_id, conversa_id, motivo, estado, tentativas, max_tentativas, \
                    ultimo_erro, ultima_tentativa_em, criado_em, atualizado_em \
             FROM retomadas WHERE item_id = ?1 LIMIT 1",
        )
        .bind(item_id)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao buscar retomada do item: {e}")))?;
        row.as_ref().map(mapear_retomada).transpose()
    }

    async fn conversa_tem_retomada_ativa(
        &self,
        email: &str,
        conversa_id: i64,
    ) -> Result<bool, Recusa> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM retomadas \
             WHERE email = ?1 AND conversa_id = ?2 AND estado = 'retomada'",
        )
        .bind(email)
        .bind(conversa_id)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| {
            Recusa::nova(
                500,
                format!("Falha ao checar retomada ativa da conversa: {e}"),
            )
        })?;
        let qtd: i64 = row.try_get("qtd").unwrap_or(0);
        Ok(qtd > 0)
    }

    #[allow(clippy::too_many_arguments)]
    async fn gravar_tentativa(
        &self,
        email: &str,
        item_id: i64,
        conversa_id: i64,
        motivo: &str,
        tentativas: i64,
        max_tentativas: i64,
        ultimo_erro: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO retomadas \
             (email, item_id, conversa_id, motivo, estado, tentativas, max_tentativas, \
              ultimo_erro, ultima_tentativa_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, 'retomada', ?5, ?6, ?7, ?8, ?8, ?8) \
             ON CONFLICT(item_id) DO UPDATE SET \
             motivo = excluded.motivo, \
             estado = 'retomada', \
             tentativas = excluded.tentativas, \
             max_tentativas = excluded.max_tentativas, \
             ultimo_erro = excluded.ultimo_erro, \
             ultima_tentativa_em = excluded.ultima_tentativa_em, \
             atualizado_em = excluded.atualizado_em",
        )
        .bind(email)
        .bind(item_id)
        .bind(conversa_id)
        .bind(motivo)
        .bind(tentativas)
        .bind(max_tentativas)
        .bind(cortar_chars(ultimo_erro, 400))
        .bind(agora_ms)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao gravar tentativa de retomada: {e}")))?;
        Ok(())
    }
}

fn mapear_retomada(row: &sqlx::sqlite::SqliteRow) -> Result<RegistroRetomada, Recusa> {
    Ok(RegistroRetomada {
        id: row
            .try_get("id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo retomada.id: {e}")))?,
        email: row
            .try_get("email")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo retomada.email: {e}")))?,
        item_id: row
            .try_get("item_id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo retomada.item_id: {e}")))?,
        conversa_id: row
            .try_get("conversa_id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo retomada.conversa_id: {e}")))?,
        motivo: row.try_get("motivo").unwrap_or_default(),
        estado: row.try_get("estado").unwrap_or_default(),
        tentativas: row.try_get("tentativas").unwrap_or(0),
        max_tentativas: row.try_get("max_tentativas").unwrap_or(MAX_TENTATIVAS_AUTO),
        ultimo_erro: row.try_get("ultimo_erro").unwrap_or_default(),
        ultima_tentativa_em: row.try_get("ultima_tentativa_em").ok().flatten(),
        criado_em: row.try_get("criado_em").unwrap_or(0),
        atualizado_em: row.try_get("atualizado_em").unwrap_or(0),
    })
}
