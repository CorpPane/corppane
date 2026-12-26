//! : ninguém fica esperando resposta calado.
//!
//! - P2: o sub chat que termina o turno (ou se declara, por `orq_atualizar`) `esperando` com a
//!   espera dirigida à mãe acorda a mãe na hora com uma PERGUNTA: uma troca própria
//!   (`mensagem`, filha → mãe, `entregue`, marca `pergunta` em `fila_dados`), com
//!   `de_conversa.tipo = "pergunta"`. A troca original (mãe → filha) nunca fecha por isso. A mãe
//!   responde pela própria troca da pergunta: o que ela manda à filha (`orq_mandar`, com ou sem
//!   `final`) ou a resposta final do turno dela volta à filha como `resposta_pergunta`, sem
//!   troca nova. Uma pergunta pendente por par; a mesma espera não repete.
//! - P1: toda troca `entregue` que espera resposta tem prazo (`prazo_resposta_min` em
//!   `empresa_config`, padrão 20 min, de 5 a 240). Vencido: o destino que pode responder
//!   (ocioso ou esperando; nunca em erro, limite, parado ou arquivado) recebe **um** lembrete
//!   estruturado (`de_conversa.tipo = "lembrete"`), cujo texto é do servidor e só leva o assunto
//!   saneado; a origem recebe **um** "sem resposta" (`tipo = "sem_resposta"`) com o estado real
//!   do destino (`de_conversa.estado`). Destino trabalhando: adia para o próximo passo. Depois
//!   de mais um prazo sem resposta, a varredura devolve **um** sino por troca (o servidor o
//!   emite e o retira quando a troca fecha). Nada disso é troca nova: não conta no freio, não
//!   pede resposta e não vira anel; o lembrete ainda respeita os tetos do freio por par e por
//!   origem (com o freio estourado, só a origem é avisada).
//! - P4: [`esperas_por_sessao`] dá, por sessão de quem espera, as esperas abertas (trocas
//!   `entregue`): de quem, desde quando, se já houve lembrete e o estado de quem deve a resposta
//!   (também a filha em erro). A árvore (`sessao.equipe`) e o `orq` das sessões mostram isso.

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::recusa::Recusa;
use serde_json::{Map, Value, json};
use sqlx::Row;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use super::{PessoaEquipe, ServicoEquipe};
use crate::bastao::{VidaConversa, ler_vida, motivo_inviavel};
use crate::trocas::{EntradaMandar, PedidoEnviarConversa, RemetenteConversa, Troca, linha_troca};

/// Chave da marca de pergunta em `trocas.fila_dados`.
const MARCA_PERGUNTA: &str = "pergunta";

fn objeto(fila_dados: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(fila_dados.trim()) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// A marca da pergunta da filha (`fila_dados` da troca nova): a chave do episódio
/// `esperando` (não repete) e quando saiu; `retida` quando a mãe não podia receber.
pub fn marca_pergunta(chave: &str, agora_ms: i64, retida: bool) -> String {
    json!({ "pergunta": { "chave": chave, "em": agora_ms, "retida": retida } }).to_string()
}

/// A troca é uma PERGUNTA da filha à mãe (marca em `fila_dados`)?
pub fn eh_pergunta(fila_dados: &str) -> bool {
    fila_dados.contains("\"pergunta\"")
        && objeto(fila_dados)
            .get(MARCA_PERGUNTA)
            .is_some_and(Value::is_object)
}

/// Minúsculo e sem acento (o bastante para achar "mãe" e "@slug" num texto curto).
fn simples(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            outro => outro,
        })
        .collect()
}

/// A espera declarada é pela mãe? Vale "mãe"/"mae" como palavra, "quem abriu", `#<id da mãe>`,
/// "conversa <id da mãe>" e `@<slug do funcionário da mãe>`.
pub fn espera_para_mae(espera: &str, mae_id: i64, slug_mae: Option<&str>) -> bool {
    let t = simples(espera.trim());
    if t.is_empty() {
        return false;
    }
    let palavras: Vec<&str> = t
        .split(|c: char| !(c.is_alphanumeric() || c == '#' || c == '@' || c == '-' || c == '_'))
        .filter(|p| !p.is_empty())
        .collect();
    let id = mae_id.to_string();
    let hash = format!("#{id}");
    if palavras
        .iter()
        .any(|p| matches!(*p, "mae" | "maes") || *p == hash)
    {
        return true;
    }
    if t.contains("quem abriu") || t.contains("quem me abriu") {
        return true;
    }
    if palavras
        .windows(2)
        .any(|w| w[0] == "conversa" && w[1] == id)
    {
        return true;
    }
    slug_mae
        .map(|s| format!("@{}", simples(s.trim().trim_start_matches('@'))))
        .filter(|s| s.len() > 1)
        .is_some_and(|s| palavras.iter().any(|p| *p == s))
}

/// O que aconteceu com a espera da filha pela mãe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerguntaDaFilha {
    /// A conversa não é sub chat esperando a mãe (declarado pelo agente).
    NaoEspera,
    /// A pergunta está com a mãe (troca `entregue`); `nova` = saiu agora.
    Pendente { troca: i64, nova: bool },
    /// Esperava a mãe, mas a pergunta não saiu (freio, área, envio): o motivo.
    NaoSaiu(String),
}

impl ServicoEquipe {
    /// A PERGUNTA pendente da conversa `de` (filha), opcionalmente só para `para` (mãe):
    /// troca `entregue` com a marca.
    pub(super) async fn pergunta_pendente(
        &self,
        email: &str,
        de: i64,
        para: Option<i64>,
    ) -> Result<Option<Troca>, Recusa> {
        let rows = sqlx::query(
            "SELECT * FROM trocas WHERE email = ? AND origem_conversa_id = ? \
             AND (? IS NULL OR destino_conversa_id = ?) AND estado = 'entregue' \
             AND tipo = 'mensagem' AND fila_dados LIKE '%\"pergunta\"%' ORDER BY id DESC",
        )
        .bind(email)
        .bind(de)
        .bind(para)
        .bind(para)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        for r in &rows {
            let tr = linha_troca(r)?;
            if eh_pergunta(&tr.fila_dados) {
                return Ok(Some(tr));
            }
        }
        Ok(None)
    }

    ///  P2: se a conversa `filha_id` está `esperando` (pelo agente) com a espera dirigida à
    /// mãe, a mãe recebe a PERGUNTA agora (uma por episódio `esperando` e uma pendente por par).
    /// O texto é a resposta final do turno (`texto_final`) ou, sem ela, a espera e o resumo
    /// declarados. Mãe que não pode receber (arquivada, sem sessão, erro definitivo): a
    /// pergunta fica guardada na troca, e o prazo de resposta (P1) avisa a filha com o estado.
    pub async fn pergunta_da_filha(
        &self,
        email: &str,
        filha_id: i64,
        texto_final: Option<&str>,
        agora_ms: i64,
    ) -> Result<PerguntaDaFilha, Recusa> {
        let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
        let Some(row) = sqlx::query(
            "SELECT c.situacao, c.situacao_de, c.situacao_em, c.espera, c.resumo, c.mae_id, \
             (SELECT f.slug FROM conversas m JOIN funcionarios f ON f.id = m.funcionario_id \
              WHERE m.id = c.mae_id AND m.email = c.email) AS slug_mae \
             FROM conversas c WHERE c.id = ? AND c.email = ?",
        )
        .bind(filha_id)
        .bind(email)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(e)?
        else {
            return Ok(PerguntaDaFilha::NaoEspera);
        };
        let situacao: String = row.try_get("situacao").map_err(e)?;
        let situacao_de: String = row.try_get("situacao_de").map_err(e)?;
        let situacao_em: Option<i64> = row.try_get("situacao_em").map_err(e)?;
        let espera: String = row.try_get("espera").map_err(e)?;
        let resumo: String = row.try_get("resumo").map_err(e)?;
        let mae_id: Option<i64> = row.try_get("mae_id").map_err(e)?;
        let slug_mae: Option<String> = row.try_get("slug_mae").map_err(e)?;
        let Some(mae_id) = mae_id else {
            return Ok(PerguntaDaFilha::NaoEspera);
        };
        if situacao != "esperando"
            || situacao_de != "agente"
            || !espera_para_mae(&espera, mae_id, slug_mae.as_deref())
        {
            return Ok(PerguntaDaFilha::NaoEspera);
        }
        if let Some(tr) = self.pergunta_pendente(email, filha_id, None).await? {
            return Ok(PerguntaDaFilha::Pendente {
                troca: tr.id,
                nova: false,
            });
        }
        // Neste episódio `esperando` a filha já falou com a mãe (a pergunta saiu e pode até já
        // ter sido respondida e fechada, o que limpa a marca): não pergunta de novo.
        let desde = situacao_em.unwrap_or(agora_ms);
        let ja: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM trocas WHERE email = ? AND origem_conversa_id = ? AND criado_em >= ? \
             AND (destino_conversa_id = ? OR fila_dados LIKE '%\"pergunta\"%') \
             ORDER BY id DESC LIMIT 1",
        )
        .bind(email)
        .bind(filha_id)
        .bind(desde)
        .bind(mae_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(e)?;
        if let Some(troca) = ja {
            return Ok(PerguntaDaFilha::Pendente { troca, nova: false });
        }
        let chave = format!("esperando-{desde}");
        let texto = texto_final
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if resumo.trim().is_empty() {
                    espera.trim().to_owned()
                } else {
                    format!("{}\n\n{}", espera.trim(), resumo.trim())
                }
            });
        let texto = cortar_chars(&texto, 19_000, true);
        let assunto = cortar_chars(espera.trim(), 160, true);
        let filha = self.conversa_do_chat(email, filha_id).await?;

        // Mãe que não pode receber agora: a pergunta fica guardada (o prazo avisa a filha).
        if let Some(mae) = ler_vida(&self.pool_nucleo, email, mae_id).await?
            && mae.estado != "nascendo"
            && motivo_inviavel(&mae).is_some()
        {
            // Guardada também passa pelos tetos por par e por origem (sem a recusa de ciclo,
            // como no caminho do `mandar_com`).
            if let Err(err) = self
                .exigir_freio_conversas(email, filha.id, Some(mae_id), None, false, agora_ms)
                .await
            {
                return Ok(PerguntaDaFilha::NaoSaiu(err.mensagem));
            }
            let tid: i64 = sqlx::query_scalar(
                "INSERT INTO trocas (email, tipo, origem_conversa_id, origem_funcionario_id, \
                 destino_funcionario_id, destino_conversa_id, assunto, mensagem, estado, \
                 fila_dados, criado_em, atualizado_em) \
                 VALUES (?, 'mensagem', ?, ?, \
                 coalesce((SELECT funcionario_id FROM conversas WHERE id = ? AND email = ?), 0), \
                 ?, ?, ?, 'entregue', ?, ?, ?) RETURNING id",
            )
            .bind(email)
            .bind(filha.id)
            .bind(filha.funcionario_id)
            .bind(mae_id)
            .bind(email)
            .bind(mae_id)
            .bind(&assunto)
            .bind(&texto)
            .bind(marca_pergunta(&chave, agora_ms, true))
            .bind(agora_ms)
            .bind(agora_ms)
            .fetch_one(&self.pool_nucleo)
            .await
            .map_err(e)?;
            return Ok(PerguntaDaFilha::Pendente {
                troca: tid,
                nova: true,
            });
        }

        let p = PessoaEquipe {
            email: email.to_owned(),
            nome: String::new(),
            via: "servidor".to_owned(),
        };
        let entrada = EntradaMandar {
            conversa: Some(mae_id),
            para: None,
            mensagem: texto,
            assunto,
            espera_resposta: true,
            final_resposta: false,
        };
        match self
            .mandar_com(&p, &filha, &entrada, Some(&chave), agora_ms)
            .await
        {
            Ok(r) => Ok(match r.troca {
                Some(troca) => PerguntaDaFilha::Pendente { troca, nova: true },
                None => PerguntaDaFilha::NaoSaiu("a pergunta não gerou troca".to_owned()),
            }),
            Err(err) => Ok(PerguntaDaFilha::NaoSaiu(err.mensagem)),
        }
    }
}

/// Prazo de resposta padrão (min) e a faixa aceita em `empresa_config.prazo_resposta_min`.
pub const PRAZO_RESPOSTA_PADRAO_MIN: i64 = 20;
const PRAZO_RESPOSTA_FAIXA_MIN: (i64, i64) = (5, 240);
/// Trocas vencidas olhadas por varredura (as mais antigas primeiro).
const LOTE_ESPERAS: i64 = 100;
/// Idade máxima de uma troca considerada em `cobrar_esperas` (24 h): evita disparar acúmulo antigo
/// em rajada ao mesmo tempo em que cobre esperas recentes cuja filha parou/concluiu sem responder.
pub const MAX_IDADE_COBRANCA_MS: i64 = 24 * 60 * 60 * 1000;
/// Idade máxima de uma troca para manter o sino `espera-troca-*` ativo antes da limpeza periódica (7 dias).
pub const MAX_IDADE_ESPERA_MS: i64 = 7 * 86_400_000;
/// Limite de ID abaixo do qual a conversa precisa ter sessão viva no núcleo (`servico_sessoes`)
/// para não ser tratada como legada na cobrança de esperas.
const LIMITE_CONVERSA_LEGADA_ID: i64 = 10_000;

/// O prazo em minutos a partir do valor gravado (texto ou JSON); fora da faixa, o padrão
/// ajustado à faixa.
pub fn prazo_resposta_min(valor: Option<&str>) -> i64 {
    valor
        .map(|v| v.trim().trim_matches('"'))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(PRAZO_RESPOSTA_PADRAO_MIN)
        .clamp(PRAZO_RESPOSTA_FAIXA_MIN.0, PRAZO_RESPOSTA_FAIXA_MIN.1)
}

/// O assunto que vai no lembrete e no "sem resposta": sem controle, direção nem sinais de
/// marca (`<>[]`), espaços juntados, até 160 caracteres; vazio vira "(sem assunto)".
pub fn assunto_saneado(bruto: &str) -> String {
    let limpo: String = bruto
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '<' | '>' | '[' | ']' | '«' | '»')
                || matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let junto: String = limpo
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect();
    if junto.is_empty() {
        "(sem assunto)".to_owned()
    } else {
        junto
    }
}

/// Como está quem deve a resposta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoDestino {
    Trabalhando,
    Esperando,
    Ociosa,
    Parado,
    Limite,
    Erro,
    Arquivada,
}

impl EstadoDestino {
    pub fn rotulo(self) -> &'static str {
        match self {
            Self::Trabalhando => "trabalhando",
            Self::Esperando => "esperando",
            Self::Ociosa => "ociosa",
            Self::Parado => "parado",
            Self::Limite => "limite",
            Self::Erro => "erro",
            Self::Arquivada => "arquivada",
        }
    }

    /// Pode receber lembrete (o lembrete nunca acorda conversa em erro, limite ou parada).
    pub fn pode_lembrar(self) -> bool {
        matches!(self, Self::Esperando | Self::Ociosa)
    }

    fn legivel(self) -> &'static str {
        match self {
            Self::Trabalhando => "trabalhando",
            Self::Esperando => "esperando (ela também espera algo)",
            Self::Ociosa => "parada sem turno aberto",
            Self::Parado => "parada (alguém a parou)",
            Self::Limite => "no limite (tokens, passos ou conta)",
            Self::Erro => "em erro",
            Self::Arquivada => "arquivada",
        }
    }
}

/// O estado de quem deve a resposta, pela vida da conversa e pelo `rodando`.
pub fn estado_do_destino(v: &VidaConversa, rodando: bool) -> EstadoDestino {
    if v.estado == "arquivada" {
        return EstadoDestino::Arquivada;
    }
    if motivo_inviavel(v).is_some() || v.situacao == "erro" {
        return EstadoDestino::Erro;
    }
    if !v.limite.trim().is_empty() || v.situacao == "limite" {
        return EstadoDestino::Limite;
    }
    if matches!(v.situacao.as_str(), "parou" | "parada") {
        return EstadoDestino::Parado;
    }
    if rodando {
        return EstadoDestino::Trabalhando;
    }
    if v.situacao == "esperando" {
        EstadoDestino::Esperando
    } else {
        EstadoDestino::Ociosa
    }
}

/// A marca do prazo vencido em `trocas.fila_dados.cobranca`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cobranca {
    /// Quando o prazo venceu e os avisos saíram (ou foram decididos).
    pub vencida_em: i64,
    /// O destino recebeu o lembrete.
    pub lembrete: bool,
    /// O estado do destino no vencimento.
    pub estado_destino: String,
    /// Quando o sino à pessoa saiu (um por troca).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sino_em: Option<i64>,
}

/// A marca do prazo de uma troca, se já venceu.
pub fn ler_cobranca(fila_dados: &str) -> Option<Cobranca> {
    if !fila_dados.contains("\"cobranca\"") {
        return None;
    }
    objeto(fila_dados)
        .get("cobranca")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
}

/// `fila_dados` com a marca do prazo (as outras chaves ficam).
pub fn com_cobranca(fila_dados: &str, c: &Cobranca) -> String {
    let mut base = objeto(fila_dados);
    base.insert(
        "cobranca".to_owned(),
        serde_json::to_value(c).unwrap_or(Value::Null),
    );
    Value::Object(base).to_string()
}

/// `HH:MM` (UTC) de um instante em ms.
fn hora_utc(ms: i64) -> String {
    let min = ms.div_euclid(60_000).rem_euclid(1440);
    format!("{:02}:{:02}", min / 60, min % 60)
}

/// Um sino a dar à pessoa: a troca segue sem resposta um prazo depois dos avisos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinoEspera {
    pub email: String,
    pub troca: i64,
    /// Quem espera.
    pub origem: i64,
    /// Quem deve a resposta.
    pub destino: i64,
    /// Desde quando (criação da troca).
    pub desde_ms: i64,
    pub assunto: String,
    pub estado_destino: String,
}

/// O que a varredura de prazos fez.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CobrancaEsperas {
    /// Trocas que venceram nesta varredura (avisos decididos).
    pub vencidas: usize,
    pub lembretes: usize,
    pub sem_resposta: usize,
    /// Sinos a emitir agora (um por troca, uma vez).
    pub sinos: Vec<SinoEspera>,
}

impl ServicoEquipe {
    /// O prazo de resposta vigente, em ms.
    pub async fn prazo_resposta_ms(&self) -> Result<i64, Recusa> {
        let v: Option<String> = sqlx::query_scalar(
            "SELECT valor FROM empresa_config WHERE chave = 'prazo_resposta_min'",
        )
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        Ok(prazo_resposta_min(v.as_deref()) * 60_000)
    }

    /// Troca de `fila_dados` só se ninguém mexeu e a troca segue `entregue` (a posse do aviso).
    async fn tomar_fila_dados(
        &self,
        tr: &Troca,
        novo: &str,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        let n = sqlx::query(
            "UPDATE trocas SET fila_dados = ?, atualizado_em = ? \
             WHERE id = ? AND email = ? AND estado = 'entregue' AND fila_dados = ?",
        )
        .bind(novo)
        .bind(agora_ms)
        .bind(tr.id)
        .bind(&tr.email)
        .bind(&tr.fila_dados)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?
        .rows_affected();
        Ok(n == 1)
    }

    /// Manda um aviso do servidor a uma conversa viva (pela sessão dela).
    async fn avisar_conversa(
        &self,
        email: &str,
        para: i64,
        texto: String,
        de: RemetenteConversa,
    ) -> Result<(), Recusa> {
        let desp = self
            .despachante
            .as_ref()
            .filter(|d| d.disponivel())
            .ok_or_else(|| Recusa::indisponivel("Despachante de conversas indisponível."))?;
        let c = self.conversa_do_chat(email, para).await?;
        let sessao = c
            .sessao
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Recusa::nao_encontrado("Conversa sem sessão ativa."))?;
        desp.enviar_conversa(PedidoEnviarConversa {
            email: email.to_owned(),
            conversa_id: c.id,
            agente: c.agente.clone(),
            sessao,
            texto,
            cwd: c.cwd.clone(),
            de: Some(de),
        })
        .await
        .map(|_| ())
    }

    ///  P1: a varredura dos prazos de resposta (no passo do servidor, trava própria).
    /// Varre todos os donos de propósito: cada troca é lida, tomada (compare-and-swap em
    /// `fila_dados`) e avisada só com o `email` dela.
    pub async fn cobrar_esperas(&self, agora_ms: i64) -> Result<CobrancaEsperas, Recusa> {
        let mut res = CobrancaEsperas::default();
        let Ok(_trava) = self.trava_esperas.try_lock() else {
            return Ok(res);
        };
        if !self.despachante.as_ref().is_some_and(|d| d.disponivel()) {
            return Ok(res);
        }
        let prazo = self.prazo_resposta_ms().await?;
        let corte_vencido = agora_ms.saturating_sub(prazo);
        let corte_max_idade = agora_ms.saturating_sub(MAX_IDADE_COBRANCA_MS);
        // Filtra na query (antes do LIMIT 100) para evitar starvation por trocas que já emitiram
        // `sinoEm`, trocas velhas (>24 h) ou com origem já concluída/arquivada/parada/legada.
        // Não filtra `cd.situacao`/`cd.estado`: quando o destino parou, arquivou ou concluiu sem
        // responder, `estado_do_destino` ainda precisa avisar a origem com `[SEM RESPOSTA]` e sino.
        let rows = sqlx::query(
            "SELECT t.* \
               FROM trocas t \
               JOIN conversas co ON co.id = t.origem_conversa_id AND co.email = t.email \
               JOIN conversas cd ON cd.id = t.destino_conversa_id AND cd.email = t.email \
              WHERE t.estado = 'entregue' \
                AND t.tipo IN ('subchat', 'consulta', 'repasse', 'mensagem') \
                AND t.origem_conversa_id IS NOT NULL \
                AND t.destino_conversa_id IS NOT NULL \
                AND t.criado_em <= ?1 \
                AND t.criado_em >= ?2 \
                AND instr(t.fila_dados, '\"sinoEm\"') = 0 \
                AND co.estado = 'ativa' \
                AND co.situacao NOT IN ('concluida', 'parada', 'parou') \
                AND ( \
                    co.id >= ?3 \
                    OR EXISTS (SELECT 1 FROM servico_sessoes ss WHERE ss.sessao_id = co.sessao) \
                ) \
                AND ( \
                    cd.id >= ?3 \
                    OR cd.sessao IS NULL \
                    OR trim(cd.sessao) = '' \
                    OR EXISTS (SELECT 1 FROM servico_sessoes ss WHERE ss.sessao_id = cd.sessao) \
                ) \
              ORDER BY t.id ASC \
              LIMIT ?4",
        )
        .bind(corte_vencido)
        .bind(corte_max_idade)
        .bind(LIMITE_CONVERSA_LEGADA_ID)
        .bind(LOTE_ESPERAS)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        for r in &rows {
            let tr = linha_troca(r)?;
            let (Some(origem), Some(destino)) = (tr.origem_conversa_id, tr.destino_conversa_id)
            else {
                continue;
            };
            match ler_cobranca(&tr.fila_dados) {
                None => {
                    self.vencer(&tr, origem, destino, agora_ms, &mut res)
                        .await?
                }
                Some(c)
                    if c.sino_em.is_none() && agora_ms.saturating_sub(c.vencida_em) >= prazo =>
                {
                    let marcada = Cobranca {
                        sino_em: Some(agora_ms),
                        ..c.clone()
                    };
                    if self
                        .tomar_fila_dados(&tr, &com_cobranca(&tr.fila_dados, &marcada), agora_ms)
                        .await?
                    {
                        res.sinos.push(SinoEspera {
                            email: tr.email.clone(),
                            troca: tr.id,
                            origem,
                            destino,
                            desde_ms: tr.criado_em,
                            assunto: assunto_saneado(&tr.assunto),
                            estado_destino: c.estado_destino,
                        });
                    }
                }
                Some(_) => {}
            }
        }
        Ok(res)
    }

    /// O vencimento de uma troca: decide pelo estado do destino, toma a troca e avisa.
    async fn vencer(
        &self,
        tr: &Troca,
        origem: i64,
        destino: i64,
        agora_ms: i64,
        res: &mut CobrancaEsperas,
    ) -> Result<(), Recusa> {
        let email = tr.email.as_str();
        let Some(vida_orig) = ler_vida(&self.pool_nucleo, email, origem).await? else {
            return Ok(());
        };
        if vida_orig.estado != "ativa"
            || matches!(
                vida_orig.situacao.as_str(),
                "concluida" | "parada" | "parou"
            )
        {
            return Ok(());
        }
        let Some(vida) = ler_vida(&self.pool_nucleo, email, destino).await? else {
            return Ok(());
        };
        let rodando: i64 =
            sqlx::query_scalar("SELECT rodando FROM conversas WHERE id = ? AND email = ?")
                .bind(destino)
                .bind(email)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                .unwrap_or(0);
        let estado = estado_do_destino(&vida, rodando > 0);
        if estado == EstadoDestino::Trabalhando {
            // Ocupado: a resposta pode estar saindo agora; volta no próximo passo.
            return Ok(());
        }
        let pode = estado.pode_lembrar();
        let lembrar = pode
            && self
                .exigir_freio_conversas(email, origem, Some(destino), None, false, agora_ms)
                .await
                .is_ok();
        let marca = Cobranca {
            vencida_em: agora_ms,
            lembrete: lembrar,
            estado_destino: estado.rotulo().to_owned(),
            sino_em: None,
        };
        if !self
            .tomar_fila_dados(tr, &com_cobranca(&tr.fila_dados, &marca), agora_ms)
            .await?
        {
            return Ok(());
        }
        res.vencidas += 1;
        let assunto = assunto_saneado(&tr.assunto);
        let minutos = agora_ms.saturating_sub(tr.criado_em) / 60_000;
        if lembrar {
            let texto = format!(
                "[LEMBRETE · troca #{} · conversa #{origem}]\n\nA conversa #{origem} espera a tua resposta a «{assunto}» desde {} UTC (há {minutos} min). Responde com orq_mandar (final: true) para a conversa #{origem}, ou na tua resposta final do turno, que volta sozinha pra lá. Este lembrete não se repete.",
                tr.id,
                hora_utc(tr.criado_em)
            );
            let de = RemetenteConversa {
                conversa_id: Some(origem),
                troca: Some(tr.id),
                tipo: Some("lembrete".to_owned()),
                espera_resposta: Some(false),
                assunto: Some(assunto.clone()),
                ..RemetenteConversa::default()
            };
            match self.avisar_conversa(email, destino, texto, de).await {
                Ok(()) => res.lembretes += 1,
                Err(e) => {
                    self.anotar(
                        email,
                        "servidor",
                        "espera-lembrete-falhou",
                        &tr.id.to_string(),
                        &cortar_chars(&e.mensagem, 200, true),
                        agora_ms,
                    )
                    .await?;
                }
            }
        }
        // A origem sabe na hora, com o estado real (quem espera e está viva).
        let origem_viva = ler_vida(&self.pool_nucleo, email, origem)
            .await?
            .is_some_and(|v| motivo_inviavel(&v).is_none());
        if origem_viva {
            let depois = if lembrar {
                "Mandei um lembrete a ela, uma vez."
            } else if pode {
                "As duas já trocaram mensagens demais na janela do freio: nenhum lembrete foi mandado."
            } else {
                "Ela não pode responder agora: nenhum lembrete foi mandado."
            };
            let texto = format!(
                "[SEM RESPOSTA · troca #{} · conversa #{destino}]\n\nA conversa #{destino} ainda não respondeu a «{assunto}» (há {minutos} min). Estado dela agora: {}. {depois} Decide se segue sem a resposta, pergunta à pessoa (orq_perguntar) ou pede a outra conversa. Este aviso não se repete.",
                tr.id,
                estado.legivel()
            );
            let de = RemetenteConversa {
                conversa_id: Some(destino),
                troca: Some(tr.id),
                tipo: Some("sem_resposta".to_owned()),
                espera_resposta: Some(false),
                assunto: Some(assunto.clone()),
                estado: Some(estado.rotulo().to_owned()),
                ..RemetenteConversa::default()
            };
            match self.avisar_conversa(email, origem, texto, de).await {
                Ok(()) => res.sem_resposta += 1,
                Err(e) => {
                    self.anotar(
                        email,
                        "servidor",
                        "espera-sem-resposta-falhou",
                        &tr.id.to_string(),
                        &cortar_chars(&e.mensagem, 200, true),
                        agora_ms,
                    )
                    .await?;
                }
            }
        }
        self.anotar(
            email,
            "servidor",
            "espera-vencida",
            &tr.id.to_string(),
            &format!(
                "#{origem} espera #{destino} há {minutos} min; destino {}; lembrete: {}",
                estado.rotulo(),
                if lembrar { "sim" } else { "não" }
            ),
            agora_ms,
        )
        .await?;
        Ok(())
    }
}

///  P4: uma espera aberta de uma conversa: de quem ela espera resposta e desde quando.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsperaResposta {
    /// A conversa que deve a resposta.
    pub conversa: i64,
    pub troca: i64,
    /// `resposta` (a troca pediu resposta) ou `pergunta` (a filha perguntou à mãe).
    pub tipo: String,
    /// Desde quando (criação da troca, ms).
    pub desde_ms: i64,
    /// Quando o prazo venceu e o lembrete saiu, se saiu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lembrete_em_ms: Option<i64>,
    /// O estado de quem deve a resposta agora: `trabalhando`, `esperando`, `ociosa`, `parado`,
    /// `limite`, `erro` ou `arquivada`.
    pub estado: String,
}

///  P4: as esperas abertas de cada sessão, pela sessão de quem espera (a conversa de
/// origem da troca `entregue`). Sessão sem espera fica fora do mapa. O chamador já filtrou as
/// sessões que a pessoa vê.
pub async fn esperas_por_sessao(
    pool: &SqlitePool,
    sessoes: &[String],
) -> Result<HashMap<String, Vec<EsperaResposta>>, Recusa> {
    let mut out: HashMap<String, Vec<EsperaResposta>> = HashMap::new();
    if sessoes.is_empty() {
        return Ok(out);
    }
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    let rows = sqlx::query(
        "SELECT c.sessao AS quem, t.id, t.criado_em, t.fila_dados, \
         d.id AS d_id, d.email AS d_email, d.estado AS d_estado, d.situacao AS d_situacao, \
         d.sessao AS d_sessao, d.limite AS d_limite, d.parou_em AS d_parou_em, \
         d.pessoa_em AS d_pessoa_em, d.ultimo_checkpoint AS d_ckpt, d.mae_id AS d_mae, \
         d.rodando AS d_rodando \
         FROM trocas t \
         JOIN conversas c ON c.id = t.origem_conversa_id AND c.email = t.email \
         JOIN conversas d ON d.id = t.destino_conversa_id AND d.email = t.email \
         WHERE t.estado = 'entregue' AND t.tipo IN ('subchat', 'consulta', 'repasse', 'mensagem') \
         AND c.sessao IN (SELECT value FROM json_each(?)) ORDER BY t.id ASC LIMIT 500",
    )
    .bind(serde_json::to_string(sessoes).unwrap_or_else(|_| "[]".to_owned()))
    .fetch_all(pool)
    .await
    .map_err(e)?;
    for r in &rows {
        let quem: Option<String> = r.try_get("quem").map_err(e)?;
        let Some(quem) = quem else {
            continue;
        };
        let vida = VidaConversa {
            id: r.try_get("d_id").map_err(e)?,
            email: r.try_get("d_email").map_err(e)?,
            estado: r.try_get("d_estado").map_err(e)?,
            situacao: r.try_get("d_situacao").map_err(e)?,
            sessao: r.try_get("d_sessao").map_err(e)?,
            limite: r.try_get("d_limite").map_err(e)?,
            parou_em: r.try_get("d_parou_em").map_err(e)?,
            pessoa_em: r.try_get("d_pessoa_em").map_err(e)?,
            ultimo_checkpoint: r.try_get("d_ckpt").map_err(e)?,
            mae_id: r.try_get("d_mae").map_err(e)?,
        };
        let rodando: Option<i64> = r.try_get("d_rodando").map_err(e)?;
        let fila: String = r.try_get("fila_dados").map_err(e)?;
        out.entry(quem).or_default().push(EsperaResposta {
            conversa: vida.id,
            troca: r.try_get("id").map_err(e)?,
            tipo: if eh_pergunta(&fila) {
                "pergunta"
            } else {
                "resposta"
            }
            .to_owned(),
            desde_ms: r.try_get("criado_em").map_err(e)?,
            lembrete_em_ms: ler_cobranca(&fila)
                .filter(|c| c.lembrete)
                .map(|c| c.vencida_em),
            estado: estado_do_destino(&vida, rodando.unwrap_or(0) > 0)
                .rotulo()
                .to_owned(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn espera_pela_mae_por_palavra_numero_e_slug() {
        assert!(espera_para_mae("Aguardo a mãe decidir o formato", 7, None));
        assert!(espera_para_mae("resposta da MAE", 7, None));
        assert!(espera_para_mae("esperando #7 responder", 7, None));
        assert!(espera_para_mae("a conversa 7 precisa dizer", 7, None));
        assert!(espera_para_mae("quem abriu precisa escolher", 7, None));
        assert!(espera_para_mae("o ok de @Ana-Dev", 7, Some("ana-dev")));
        assert!(!espera_para_mae("", 7, None));
        assert!(!espera_para_mae("aprovação da pessoa", 7, None));
        assert!(!espera_para_mae("esperando #70", 7, None));
        assert!(!espera_para_mae("o ok de @bia", 7, Some("ana-dev")));
        assert!(!espera_para_mae("maestro do deploy", 7, None));
    }

    #[test]
    fn marca_de_pergunta_le_e_sobrevive_ao_bastao() {
        let m = marca_pergunta("esperando-1", 10, false);
        assert!(eh_pergunta(&m));
        let com_bastao = crate::bastao::gravar_tentativa_bastao(&m, 20, "");
        assert!(eh_pergunta(&com_bastao), "{com_bastao}");
        assert!(!eh_pergunta(""));
        assert!(!eh_pergunta("{\"bastao\":{}}"));
        assert!(!eh_pergunta("{\"pergunta\":1}"));
    }

    #[test]
    fn prazo_padrao_e_faixa() {
        assert_eq!(prazo_resposta_min(None), 20);
        assert_eq!(prazo_resposta_min(Some("30")), 30);
        assert_eq!(prazo_resposta_min(Some("\"45\"")), 45);
        assert_eq!(prazo_resposta_min(Some("1")), 5);
        assert_eq!(prazo_resposta_min(Some("9999")), 240);
        assert_eq!(prazo_resposta_min(Some("x")), 20);
    }

    #[test]
    fn assunto_saneado_sem_marca_nem_controle() {
        assert_eq!(
            assunto_saneado("  Estado\nda [fatia] <R>\u{202e} «x» "),
            "Estado da fatia R x"
        );
        assert_eq!(assunto_saneado(""), "(sem assunto)");
        assert_eq!(assunto_saneado(&"a".repeat(300)).chars().count(), 160);
    }

    fn vida(estado: &str, situacao: &str, limite: &str) -> VidaConversa {
        VidaConversa {
            id: 1,
            email: "a@b.c".to_owned(),
            estado: estado.to_owned(),
            situacao: situacao.to_owned(),
            sessao: Some("s-1".to_owned()),
            limite: limite.to_owned(),
            parou_em: None,
            pessoa_em: None,
            ultimo_checkpoint: String::new(),
            mae_id: None,
        }
    }

    #[test]
    fn estado_do_destino_e_quem_pode_ser_lembrado() {
        let e = |v: &VidaConversa, r| estado_do_destino(v, r);
        assert_eq!(
            e(&vida("ativa", "concluida", ""), false),
            EstadoDestino::Ociosa
        );
        assert_eq!(
            e(&vida("ativa", "esperando", ""), false),
            EstadoDestino::Esperando
        );
        assert_eq!(
            e(&vida("ativa", "trabalhando", ""), true),
            EstadoDestino::Trabalhando
        );
        assert_eq!(e(&vida("ativa", "parou", ""), false), EstadoDestino::Parado);
        assert_eq!(
            e(&vida("ativa", "limite", ""), false),
            EstadoDestino::Limite
        );
        assert_eq!(
            e(&vida("arquivada", "concluida", ""), false),
            EstadoDestino::Arquivada
        );
        let mut sem_sessao = vida("ativa", "concluida", "");
        sem_sessao.sessao = None;
        assert_eq!(e(&sem_sessao, false), EstadoDestino::Erro);
        // Em erro, limite ou parado, mesmo "rodando", não se lembra ninguém.
        assert_eq!(e(&vida("ativa", "parou", ""), true), EstadoDestino::Parado);
        assert!(EstadoDestino::Ociosa.pode_lembrar());
        assert!(EstadoDestino::Esperando.pode_lembrar());
        for x in [
            EstadoDestino::Trabalhando,
            EstadoDestino::Parado,
            EstadoDestino::Limite,
            EstadoDestino::Erro,
            EstadoDestino::Arquivada,
        ] {
            assert!(!x.pode_lembrar(), "{x:?}");
        }
    }

    #[test]
    fn cobranca_le_grava_e_preserva_as_outras_marcas() {
        let base = marca_pergunta("esperando-1", 10, false);
        let c = Cobranca {
            vencida_em: 50,
            lembrete: true,
            estado_destino: "ociosa".to_owned(),
            sino_em: None,
        };
        let f = com_cobranca(&base, &c);
        assert!(eh_pergunta(&f), "{f}");
        assert_eq!(ler_cobranca(&f), Some(c));
        assert_eq!(ler_cobranca(&base), None);
        assert_eq!(ler_cobranca(""), None);
        assert_eq!(hora_utc(0), "00:00");
        assert_eq!(hora_utc((13 * 60 + 5) * 60_000), "13:05");
    }
}
