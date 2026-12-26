//! Pipeline "Concluídas para conferir" + guarda de aprovação (`R17`) + detecção de turno sem resumo
//! (porte integral de `conclusao.ts` e regras de `sem-resumo` sobre o split `nucleo.db` + `eventos.db`,
//! sem depender da tabela aposentada `envios` e 100% `try_get`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::Recusa;
use nucleo_mcp::pedido::{espera_eh_colega, extrair_pedido, extrair_pendencia_aprovacao};
use nucleo_subir::release::{SLUG_RELEASE, eh_inicio_da_subida};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

pub const ACAO_AVISO_CONCLUIDA: &str = "aviso-concluida";
pub const ACAO_ESPERANDO_APROVACAO: &str = "esperando-aprovacao";
pub const ACAO_TURNO_SEM_RESUMO: &str = "turno-sem-resumo";
pub const CONFERIR_JANELA_MS: i64 = 7 * 86_400_000;
pub const JANELA_AUTO_CONCLUIR_FALAR_MS: i64 = 24 * 3_600_000;

const TROCA_ESPERA_JANELA_MS: i64 = 6 * 3_600_000;
const ENTREGA_PRONTA_RECENTE_MS: i64 = 15 * 60_000;

pub type FutConclusao<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

fn col_req<'r, T>(row: &'r sqlx::sqlite::SqliteRow, nome: &str) -> Result<T, Recusa>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get::<T, _>(nome)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler coluna '{nome}': {e}")))
}

fn limpar_texto(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn corta(s: &str, max_chars: usize) -> String {
    cortar_chars(s, max_chars, true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvisoSino {
    pub email: String,
    pub texto: String,
    pub detalhe: String,
    pub grave: bool,
    pub caminho: String,
    pub chave: String,
}

/// Porta limpa para emissão de sino (notificação para a pessoa).
pub trait PortaSino: Send + Sync {
    fn avisar<'a>(&'a self, aviso: AvisoSino) -> FutConclusao<'a, ()>;
}

/// Implementação nula (útil quando notificações não estão plugadas).
pub struct SinoNulo;

impl PortaSino for SinoNulo {
    fn avisar<'a>(&'a self, _aviso: AvisoSino) -> FutConclusao<'a, ()> {
        Box::pin(async {})
    }
}

/// Projeção de uma linha de `conversas` usada pelo pipeline de conclusão e conferência.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConversaConclusao {
    pub id: i64,
    pub email: String,
    pub agente: String,
    pub titulo: String,
    pub area: String,
    pub resumo: String,
    pub situacao: String,
    pub situacao_em: Option<i64>,
    pub situacao_de: String,
    pub estado: String,
    pub orquestrada: bool,
    pub inicio: String,
    pub espera: String,
    pub pessoa_em: Option<i64>,
    pub parou_em: Option<i64>,
    pub visto_em: Option<i64>,
    pub pede_subir: String,
    pub limite: String,
    pub rodando: i64,
    pub funcionario_id: Option<i64>,
    pub mae_id: Option<i64>,
    pub resumo_em: Option<i64>,
    pub sem_resumo_em: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MotivoPendencia {
    Texto,
    EntregaPronta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendenciaAtualizar {
    pub espera: String,
    pub motivo: MotivoPendencia,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrigemConclusao {
    Atualizar,
    TurnoFim,
}

#[derive(Debug, Clone)]
pub struct OpcoesConclusao {
    pub via: String,
    pub origem: OrigemConclusao,
    pub resumo: Option<String>,
    pub texto_final: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ContextoConferir<'a> {
    pub email_pessoa: &'a str,
    pub aviso_concluida_em: &'a HashMap<i64, i64>,
    pub eh_release: bool,
    pub espera_por_ti: bool,
    pub na_subida: bool,
    pub com_duvida: bool,
    pub indo: bool,
}

/// Decide se uma conversa está pendente de conferência pela pessoa (aba Dúvidas › "Concluídas para conferir").
/// Retorna o timestamp do aviso de conclusão (`conferir_em`) ou `None`.
pub fn calcular_conferir_em(c: &ConversaConclusao, ctx: &ContextoConferir<'_>) -> Option<i64> {
    if c.estado != "ativa" || c.email != ctx.email_pessoa || !c.orquestrada {
        return None;
    }
    if ctx.eh_release {
        return None;
    }
    let aviso_em = *ctx.aviso_concluida_em.get(&c.id)?;
    if aviso_em <= 0 {
        return None;
    }
    if c.visto_em.unwrap_or(0) >= aviso_em {
        return None;
    }
    if c.situacao == "esperando" || c.situacao == "parada" {
        return None;
    }
    if c.situacao == "concluida" && c.situacao_de == "pessoa" {
        return None;
    }
    if c.situacao == "trabalhando" {
        let parou = c.parou_em.unwrap_or(0);
        if c.situacao_de != "app"
            || parou <= 0
            || parou < aviso_em - 5_000
            || c.situacao_em.unwrap_or(0) > parou
        {
            return None;
        }
    }
    if let Some(pes_em) = c.pessoa_em
        && pes_em > aviso_em + 2_000
    {
        return None;
    }
    if ctx.espera_por_ti || ctx.na_subida || ctx.com_duvida || ctx.indo {
        return None;
    }
    Some(aviso_em)
}

async fn carregar_slugs_e_func(
    nucleo: &SqlitePool,
    funcionario_id: Option<i64>,
) -> Result<(HashSet<String>, String), Recusa> {
    let rows = sqlx::query("SELECT id, slug FROM funcionarios")
        .fetch_all(nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler funcionários: {e}")))?;
    let mut slugs = HashSet::with_capacity(rows.len());
    let mut proprio = String::new();
    for r in rows {
        let id: i64 = col_req(&r, "id")?;
        let slug: String = col_req(&r, "slug")?;
        if funcionario_id == Some(id) {
            proprio = slug.clone();
        }
        slugs.insert(slug.to_ascii_lowercase());
    }
    Ok((slugs, proprio))
}

struct EntregaResumo {
    produto: String,
    estado: String,
    fim_em: Option<i64>,
    atualizado_em: i64,
    mandada_em: Option<i64>,
}

struct ContextoConversaInterno {
    tem_ult_item: bool,
    tem_ult_troca_dest: bool,
    duv_aberta: bool,
    entrega_aberta: Option<EntregaResumo>,
    troca_orig_aberta: bool,
    ult_troca_orig_fim: i64,
    agendado_aberto: bool,
    envio_agendado_nao_pessoa_recente: bool,
    envio_entrega_recente: bool,
    tem_gatilho_pessoa: bool,
    rotina_ou_app_sem_pessoa_depois: bool,
    base_pessoa: i64,
    ativada_por_colega: bool,
    ts_gatilho: i64,
    entrega_no_ar_neste_pedido: bool,
}

async fn carregar_contexto_conversa(
    nucleo: &SqlitePool,
    conv: &ConversaConclusao,
    t: i64,
    incluir_agendado: bool,
) -> Result<ContextoConversaInterno, Recusa> {
    // 1. Último item relevante (entregue / entregando / decidido)
    let ult_item_row = sqlx::query(
        "SELECT origem, autoridade, criado_em, decidido_em, entregue_em \
         FROM itens \
         WHERE email = ? AND conversa_id = ? AND estado IN ('entregue', 'entregando', 'decidido') \
         ORDER BY coalesce(entregue_em, decidido_em, criado_em) DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar último item: {e}")))?;

    let (tem_ult_item, ts_item, item_eh_pessoa) = if let Some(r) = ult_item_row {
        let origem: String = col_req(&r, "origem")?;
        let autoridade: String = col_req(&r, "autoridade")?;
        let criado_em: i64 = col_req(&r, "criado_em")?;
        let decidido_em: Option<i64> = col_req(&r, "decidido_em")?;
        let entregue_em: Option<i64> = col_req(&r, "entregue_em")?;
        let ts = entregue_em.or(decidido_em).unwrap_or(criado_em);
        (true, ts, origem == "manual" && autoridade == "pessoa")
    } else {
        (false, 0, false)
    };

    // 2. Sinais equivalentes a `ultEnvio` sem a tabela aposentada `envios`:
    //    - último agendado disparado na conversa (`ultimo_em`)
    //    - última dúvida entregue respondida pela pessoa (`resposta_via = 'tela'`)
    //    - última entrega mandada na conversa (`mandada_em`)
    let ult_ag_row = sqlx::query(
        "SELECT origem, repetir, evento, ultimo_em \
         FROM agendados \
         WHERE email = ? AND conversa_id = ? AND ultimo_em IS NOT NULL \
         ORDER BY ultimo_em DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar agendado recente: {e}")))?;

    let mut envio_agendado_eh_pessoa = false;
    let mut envio_agendado_ts = 0i64;
    let mut envio_agendado_nao_pessoa_recente = false;
    if let Some(r) = ult_ag_row {
        let origem: String = col_req(&r, "origem")?;
        let repetir: i64 = col_req(&r, "repetir")?;
        let evento: String = col_req(&r, "evento")?;
        let ultimo_em: i64 = col_req(&r, "ultimo_em")?;
        envio_agendado_ts = ultimo_em;
        envio_agendado_eh_pessoa = origem == "pessoa" && repetir == 0 && evento.is_empty();
        if ultimo_em > ts_item && !envio_agendado_eh_pessoa {
            envio_agendado_nao_pessoa_recente = true;
        }
    }

    let ult_duv_pessoa_ts: i64 = sqlx::query(
        "SELECT coalesce(entregue_em, respondida_em, 0) AS ts \
         FROM duvidas \
         WHERE email = ? AND conversa_id = ? AND estado = 'entregue' AND resposta_via = 'tela' \
         ORDER BY ts DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar dúvida entregue: {e}")))?
    .map(|r| col_req::<i64>(&r, "ts"))
    .transpose()?
    .unwrap_or(0);

    // 3. Última troca interna chegando nesta conversa
    let ult_troca_dest_ts: Option<i64> = sqlx::query(
        "SELECT criado_em FROM trocas \
         WHERE email = ? AND destino_conversa_id = ? \
           AND tipo IN ('subchat', 'consulta', 'repasse', 'mensagem', 'revisao') \
         ORDER BY criado_em DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar troca destino: {e}")))?
    .map(|r| col_req::<i64>(&r, "criado_em"))
    .transpose()?;
    let tem_ult_troca_dest = ult_troca_dest_ts.is_some();
    let ts_troca_dest = ult_troca_dest_ts.unwrap_or(0);

    // 4. Dúvida aberta ou respondida
    let duv_aberta = sqlx::query(
        "SELECT id FROM duvidas \
         WHERE conversa_id = ? AND estado IN ('aberta', 'respondida') LIMIT 1",
    )
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar dúvida aberta: {e}")))?
    .is_some();

    // 5. Entregas recentes da conversa
    let ent_rows = sqlx::query(
        "SELECT produto, estado, fim_em, atualizado_em, mandada_em \
         FROM entregas WHERE conversa_id = ? ORDER BY id DESC LIMIT 12",
    )
    .bind(conv.id)
    .fetch_all(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar entregas: {e}")))?;

    let mut ents = Vec::with_capacity(ent_rows.len());
    for r in ent_rows {
        ents.push(EntregaResumo {
            produto: col_req(&r, "produto")?,
            estado: col_req(&r, "estado")?,
            fim_em: col_req(&r, "fim_em")?,
            atualizado_em: col_req(&r, "atualizado_em")?,
            mandada_em: col_req(&r, "mandada_em")?,
        });
    }

    let ult_mandada_em = ents.iter().filter_map(|e| e.mandada_em).max().unwrap_or(0);
    let envio_entrega_recente = ult_mandada_em > ts_item && ult_mandada_em > envio_agendado_ts;

    // 6. Troca originada aberta nas últimas 6 h
    let troca_orig_aberta = sqlx::query(
        "SELECT id FROM trocas \
         WHERE email = ? AND origem_conversa_id = ? \
           AND estado IN ('aberta', 'enfileirada', 'entregue') \
           AND tipo IN ('subchat', 'consulta', 'repasse', 'mensagem', 'revisao') \
           AND criado_em >= ? LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .bind(t - TROCA_ESPERA_JANELA_MS)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar troca aberta: {e}")))?
    .is_some();

    // 7. Último retorno de troca originada
    let ult_troca_orig_fim: i64 = sqlx::query(
        "SELECT coalesce(fim_em, atualizado_em) AS ts FROM trocas \
         WHERE email = ? AND origem_conversa_id = ? AND estado IN ('respondida', 'devolvida') \
         ORDER BY ts DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar retorno de troca: {e}")))?
    .map(|r| col_req::<i64>(&r, "ts"))
    .transpose()?
    .unwrap_or(0);

    // 8. Agendado aberto (somente para turno_fim)
    let agendado_aberto = if incluir_agendado {
        sqlx::query(
            "SELECT id FROM agendados \
             WHERE email = ? AND conversa_id = ? AND estado IN ('agendado', 'armado', 'mandando') \
             LIMIT 1",
        )
        .bind(&conv.email)
        .bind(conv.id)
        .fetch_optional(nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar agendado aberto: {e}")))?
        .is_some()
    } else {
        false
    };

    let tem_gatilho_pessoa = item_eh_pessoa || (envio_agendado_ts > 0 && envio_agendado_eh_pessoa);
    let rotina_ou_app_sem_pessoa_depois = tem_ult_item
        && !item_eh_pessoa
        && !(envio_agendado_eh_pessoa && envio_agendado_ts > ts_item);
    let base_pessoa = (if item_eh_pessoa { ts_item } else { 0 })
        .max(if envio_agendado_eh_pessoa {
            envio_agendado_ts
        } else {
            0
        })
        .max(ult_duv_pessoa_ts);
    let ativada_por_colega = ts_troca_dest > base_pessoa;
    let ts_gatilho = base_pessoa.max(conv.pessoa_em.unwrap_or(0));
    let entrega_no_ar_neste_pedido = ents
        .iter()
        .any(|e| e.estado == "no_ar" && e.fim_em.unwrap_or(e.atualizado_em) >= base_pessoa);
    let entrega_aberta = ents.into_iter().find(|e| {
        matches!(
            e.estado.as_str(),
            "pronta" | "aprovada" | "subindo" | "falhou"
        )
    });

    Ok(ContextoConversaInterno {
        tem_ult_item,
        tem_ult_troca_dest,
        duv_aberta,
        entrega_aberta,
        troca_orig_aberta,
        ult_troca_orig_fim,
        agendado_aberto,
        envio_agendado_nao_pessoa_recente,
        envio_entrega_recente,
        tem_gatilho_pessoa,
        rotina_ou_app_sem_pessoa_depois,
        base_pessoa,
        ativada_por_colega,
        ts_gatilho,
        entrega_no_ar_neste_pedido,
    })
}

async fn anotar_registro(
    eventos: &SqlitePool,
    email: &str,
    via: &str,
    acao: &str,
    alvo: &str,
    detalhe: &str,
    t: i64,
) -> Result<(), Recusa> {
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(email)
    .bind(via)
    .bind(acao)
    .bind(alvo)
    .bind(corta(detalhe, 300))
    .bind(t)
    .execute(eventos)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao anotar registro: {e}")))?;
    Ok(())
}

/// Avalia se `atualizar(situacao="concluida")` deve ser mantida em `esperando` (`situacao_de = 'app'`)
/// por entrega `pronta` recente (`<= 15 min`) ou pendência de aprovação de subida/agendamento/publicação (`R17`).
pub async fn pendencia_para_esperar_no_atualizar(
    nucleo: &SqlitePool,
    conv: &ConversaConclusao,
    resumo: &str,
    espera: &str,
    t: i64,
) -> Result<Option<PendenciaAtualizar>, Recusa> {
    if !conv.orquestrada || conv.estado != "ativa" {
        return Ok(None);
    }
    if eh_inicio_da_subida(&conv.inicio, None) {
        return Ok(None);
    }
    let (slugs, proprio) = carregar_slugs_e_func(nucleo, conv.funcionario_id).await?;
    if proprio == SLUG_RELEASE {
        return Ok(None);
    }

    let ctx = carregar_contexto_conversa(nucleo, conv, t, false).await?;
    if ctx.duv_aberta || ctx.troca_orig_aberta {
        return Ok(None);
    }

    if let Some(ent) = ctx.entrega_aberta {
        if ent.estado == "pronta" && t - ent.atualizado_em <= ENTREGA_PRONTA_RECENTE_MS {
            return Ok(Some(PendenciaAtualizar {
                espera: corta(
                    &format!("Aprovar a subida na aba Subir ({})", ent.produto),
                    300,
                ),
                motivo: MotivoPendencia::EntregaPronta,
            }));
        }
        return Ok(None);
    }

    let conversa_manual_direta = !ctx.tem_ult_item
        && !ctx.tem_ult_troca_dest
        && conv.mae_id.is_none()
        && !ctx.envio_agendado_nao_pessoa_recente;
    let eh_da_pessoa = conversa_manual_direta
        || (ctx.tem_gatilho_pessoa
            && !ctx.rotina_ou_app_sem_pessoa_depois
            && !ctx.envio_agendado_nao_pessoa_recente
            && !ctx.ativada_por_colega
            && !ctx.envio_entrega_recente);
    if !eh_da_pessoa {
        return Ok(None);
    }
    if ctx.base_pessoa > 0 && ctx.entrega_no_ar_neste_pedido {
        return Ok(None);
    }

    let pend = extrair_pendencia_aprovacao(resumo, Some(&slugs))
        .or_else(|| extrair_pendencia_aprovacao(espera, Some(&slugs)));
    let Some(pend) = pend else {
        return Ok(None);
    };
    if espera_eh_colega(&pend, Some(&slugs)) {
        return Ok(None);
    }
    Ok(Some(PendenciaAtualizar {
        espera: corta(&pend, 300),
        motivo: MotivoPendencia::Texto,
    }))
}

fn texto_pede_subir(bruto: &str) -> String {
    let t = bruto.trim();
    if t.is_empty() {
        return String::new();
    }
    serde_json::from_str::<serde_json::Value>(t)
        .ok()
        .and_then(|v| {
            v.get("texto")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| t.to_owned())
}

/// No `turno_fim`, se o texto final deixar explícita uma pendência de aprovação da pessoa para subir,
/// agendar ou publicar, rebaixa a conversa para `situacao = 'esperando'` (`situacao_de = 'app'`).
///
/// Para conversas filhas (`mae_id.is_some()`), cobre também pendência de ok humano por dúvida
/// aberta, entrega `pronta` ou `pede_subir` não vazio, impedindo que a filha fique presa em
/// `'trabalhando'` ou seja auto-concluída.
pub async fn rebaixar_pendencia_no_turno_fim(
    nucleo: &SqlitePool,
    eventos: &SqlitePool,
    conv: &ConversaConclusao,
    texto_final: &str,
    t: i64,
) -> Result<bool, Recusa> {
    if !conv.orquestrada || conv.estado != "ativa" {
        return Ok(false);
    }
    if conv.situacao_de == "pessoa" {
        return Ok(false);
    }
    if eh_inicio_da_subida(&conv.inicio, None) {
        return Ok(false);
    }
    if !conv.limite.is_empty() || conv.rodando > 0 {
        return Ok(false);
    }
    if matches!(conv.situacao.as_str(), "parada" | "parou" | "esperando") {
        return Ok(false);
    }

    let (slugs, proprio) = carregar_slugs_e_func(nucleo, conv.funcionario_id).await?;
    if proprio == SLUG_RELEASE {
        return Ok(false);
    }

    if conv.mae_id.is_some() {
        let ctx = carregar_contexto_conversa(nucleo, conv, t, true).await?;

        // 1) Dúvida aberta aguardando resposta da pessoa.
        let tem_duvida_aberta = sqlx::query(
            "SELECT id FROM duvidas WHERE conversa_id = ? AND estado = 'aberta' LIMIT 1",
        )
        .bind(conv.id)
        .fetch_optional(nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar dúvida aberta: {e}")))?
        .is_some();

        let pend_filha = if tem_duvida_aberta {
            // Leitura oportunista de `pergunta` (esquemas mínimos de teste podem não ter a coluna).
            let perg: Option<String> = sqlx::query_scalar(
                "SELECT pergunta FROM duvidas WHERE conversa_id = ? AND estado = 'aberta' \
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(conv.id)
            .fetch_optional(nucleo)
            .await
            .ok()
            .flatten()
            .map(|s: String| limpar_texto(&s))
            .filter(|s| !s.is_empty());
            Some(perg.unwrap_or_else(|| "Aguardando resposta à dúvida aberta.".to_owned()))
        } else if let Some(ent) = ctx.entrega_aberta.as_ref().filter(|e| e.estado == "pronta") {
            // 2) Entrega declarada pronta na aba Subir aguardando aprovação da pessoa.
            Some(format!("Aprovar a subida na aba Subir ({})", ent.produto))
        } else {
            // 3) `pede_subir` preenchido aguardando aprovação humana.
            let ps_txt = texto_pede_subir(&conv.pede_subir);
            if !ps_txt.is_empty() && !espera_eh_colega(&ps_txt, Some(&slugs)) {
                Some(ps_txt)
            } else if !ctx.troca_orig_aberta
                && !ctx.agendado_aberto
                && !(ctx.base_pessoa > 0 && ctx.entrega_no_ar_neste_pedido)
            {
                // 4) Pendência explícita de aprovação humana no texto final (ou resumo recente).
                let inicio_turno = ctx
                    .ts_gatilho
                    .max(ctx.ult_troca_orig_fim)
                    .max(conv.pessoa_em.unwrap_or(0));
                let resumo_recente =
                    (conv.resumo_em.unwrap_or(0) >= inicio_turno).then_some(conv.resumo.as_str());
                extrair_pendencia_aprovacao(texto_final, Some(&slugs))
                    .or_else(|| {
                        resumo_recente.and_then(|r| extrair_pendencia_aprovacao(r, Some(&slugs)))
                    })
                    .filter(|p| !espera_eh_colega(p, Some(&slugs)))
            } else {
                None
            }
        };

        let Some(pend) = pend_filha else {
            return Ok(false);
        };
        let espera = corta(&pend, 300);
        sqlx::query(
            "UPDATE conversas SET situacao = 'esperando', situacao_em = ?, situacao_de = 'app', \
             espera = ?, atualizado_em = ? WHERE id = ?",
        )
        .bind(t)
        .bind(&espera)
        .bind(t)
        .bind(conv.id)
        .execute(nucleo)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!("Falha ao rebaixar filha para esperando: {e}"))
        })?;

        anotar_registro(
            eventos,
            &conv.email,
            "servidor",
            ACAO_ESPERANDO_APROVACAO,
            &conv.id.to_string(),
            &corta(&espera, 280),
            t,
        )
        .await?;
        return Ok(true);
    }

    let Some(pend) = extrair_pendencia_aprovacao(texto_final, Some(&slugs)) else {
        return Ok(false);
    };
    if espera_eh_colega(&pend, Some(&slugs)) {
        return Ok(false);
    }

    let ctx = carregar_contexto_conversa(nucleo, conv, t, true).await?;
    if ctx.duv_aberta
        || ctx.troca_orig_aberta
        || ctx.agendado_aberto
        || ctx.entrega_aberta.is_some()
    {
        return Ok(false);
    }
    if ctx.envio_agendado_nao_pessoa_recente || ctx.envio_entrega_recente {
        return Ok(false);
    }
    let conversa_manual_direta = !ctx.tem_ult_item
        && !ctx.tem_ult_troca_dest
        && conv.mae_id.is_none()
        && !ctx.envio_agendado_nao_pessoa_recente;
    let eh_da_pessoa = conversa_manual_direta
        || (ctx.tem_gatilho_pessoa
            && !ctx.rotina_ou_app_sem_pessoa_depois
            && !ctx.ativada_por_colega);
    if !eh_da_pessoa {
        return Ok(false);
    }
    if ctx.base_pessoa > 0 && ctx.entrega_no_ar_neste_pedido {
        return Ok(false);
    }

    let inicio_turno = ctx
        .ts_gatilho
        .max(ctx.ult_troca_orig_fim)
        .max(conv.pessoa_em.unwrap_or(0));
    if conv.situacao == "trabalhando"
        && conv.situacao_de == "agente"
        && conv.resumo_em.unwrap_or(0) >= inicio_turno
    {
        return Ok(false);
    }

    let espera = corta(&pend, 300);
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?, situacao_de = 'app', \
         espera = ?, atualizado_em = ? WHERE id = ?",
    )
    .bind(t)
    .bind(&espera)
    .bind(t)
    .bind(conv.id)
    .execute(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao rebaixar conversa para esperando: {e}")))?;

    anotar_registro(
        eventos,
        &conv.email,
        "servidor",
        ACAO_ESPERANDO_APROVACAO,
        &conv.id.to_string(),
        &corta(&espera, 280),
        t,
    )
    .await?;
    Ok(true)
}

///  (opção a): fim do turno de um pedido que a pessoa digitou direto na sessão (o turno
/// começou com `origem: pessoa`, `pessoa_em` gravado no `turno.inicio`). Mesmo portão do aviso
/// de conclusão para o **estado**, sem sino nem "Concluídas para conferir" (a pessoa está
/// olhando): conversa orquestrada e ativa, sem limite nem turno rodando, texto final com fala
/// (≥ 20 caracteres) sem pedido nem pendência de aprovação, sem dúvida, troca originada
/// (delegado), agendado ou entrega abertos, e sem `atualizar` do agente neste turno dizendo
/// outra coisa. Grava `concluida` (`situacao_de = 'app'`); devolve se gravou.
pub async fn concluir_pedido_da_sessao(
    nucleo: &SqlitePool,
    conv: &ConversaConclusao,
    texto_final: &str,
    t: i64,
) -> Result<bool, Recusa> {
    if !conv.orquestrada || conv.estado != "ativa" {
        return Ok(false);
    }
    if eh_inicio_da_subida(&conv.inicio, None) {
        return Ok(false);
    }
    if !conv.limite.is_empty() || conv.rodando > 0 {
        return Ok(false);
    }
    if matches!(
        conv.situacao.as_str(),
        "parada" | "parou" | "esperando" | "concluida"
    ) {
        return Ok(false);
    }
    let (slugs, proprio) = carregar_slugs_e_func(nucleo, conv.funcionario_id).await?;
    if proprio == SLUG_RELEASE {
        return Ok(false);
    }
    if limpar_texto(texto_final).chars().count() < 20 || !conv.pede_subir.is_empty() {
        return Ok(false);
    }
    if extrair_pedido(texto_final).is_some()
        || extrair_pendencia_aprovacao(texto_final, Some(&slugs)).is_some()
    {
        return Ok(false);
    }
    let ctx = carregar_contexto_conversa(nucleo, conv, t, true).await?;
    if ctx.duv_aberta
        || ctx.troca_orig_aberta
        || ctx.agendado_aberto
        || ctx.entrega_aberta.is_some()
    {
        return Ok(false);
    }
    let inicio_turno = conv.pessoa_em.unwrap_or(0).max(ctx.ult_troca_orig_fim);
    if conv.resumo_em.unwrap_or(0) >= inicio_turno
        && (conv.situacao_de == "agente"
            || extrair_pendencia_aprovacao(&conv.resumo, Some(&slugs)).is_some())
    {
        return Ok(false);
    }
    let r = sqlx::query(
        "UPDATE conversas SET situacao = 'concluida', situacao_em = ?, situacao_de = 'app', \
         espera = '', escopo = '', atualizado_em = ? \
         WHERE id = ? AND email = ? AND situacao NOT IN ('concluida', 'parada', 'parou', 'esperando')",
    )
    .bind(t)
    .bind(t)
    .bind(conv.id)
    .bind(&conv.email)
    .execute(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao concluir pedido da sessão: {e}")))?;
    Ok(r.rows_affected() > 0)
}

/// P1 (orquestração principal→filhas) + auto-conclusão de conversas `orq_falar`:
/// auto-conclui ao fim do turno (soltando `escopo` e sem tocar o sino da pessoa):
/// - uma conversa filha (`mae_id.is_some()`), ou
/// - uma conversa aberta via `orq_falar` (sem `mae_id`, sem mensagem humana) cuja troca já foi
///   `devolvida` e que não possui outra troca de entrada em aberto.
///
/// Só conclui quando terminou sem dúvidas abertas, sem entregas pendentes, sem subfilhas abertas,
/// sem agendados abertos e sem pedido/pendência de aprovação no texto final.
///
/// Conversa raiz da pessoa que apenas recebeu uma troca de colega (ou que ainda tem troca de
/// entrada em aberto) nunca conclui sozinha por aqui (achado 9).
///
/// `travada` (4 cobranças da principal sem avanço) não segura a conclusão: a filha que termina
/// o turno limpa devolve, e é o retorno entregue que libera a principal para falar com ela de
/// novo (achado 7). Sem isto a filha marcada `travada` ficava com o retorno preso.
pub async fn auto_concluir_filha_sem_pendencias(
    nucleo: &SqlitePool,
    conv: &ConversaConclusao,
    texto_final: &str,
    t: i64,
) -> Result<bool, Recusa> {
    let eh_filha = conv.mae_id.is_some();
    if !eh_filha && conv.pessoa_em.is_some() {
        return Ok(false);
    }
    if !conv.orquestrada || conv.estado != "ativa" {
        return Ok(false);
    }
    if eh_inicio_da_subida(&conv.inicio, None) {
        return Ok(false);
    }
    if !conv.limite.is_empty() || conv.rodando > 0 {
        return Ok(false);
    }
    if matches!(
        conv.situacao.as_str(),
        "parada" | "parou" | "esperando" | "concluida"
    ) {
        return Ok(false);
    }
    let (slugs, proprio) = carregar_slugs_e_func(nucleo, conv.funcionario_id).await?;
    if proprio == SLUG_RELEASE {
        return Ok(false);
    }
    if limpar_texto(texto_final).is_empty() || !conv.pede_subir.is_empty() {
        return Ok(false);
    }
    if extrair_pedido(texto_final).is_some()
        || extrair_pendencia_aprovacao(texto_final, Some(&slugs)).is_some()
    {
        return Ok(false);
    }

    let ctx = carregar_contexto_conversa(nucleo, conv, t, true).await?;
    if !eh_filha {
        // Sem `mae_id`: só auto-conclui se nasceu de `orq_falar` (sem gatilho humano) e todas
        // as trocas de entrada já foram devolvidas (ao menos uma `devolvida`, nenhuma aberta).
        if ctx.tem_gatilho_pessoa || ctx.base_pessoa > 0 {
            return Ok(false);
        }
        let tem_falar_devolvida = sqlx::query(
            "SELECT id FROM trocas \
              WHERE email = ? AND destino_conversa_id = ? \
                AND tipo IN ('consulta', 'repasse', 'aviso', 'revisao') \
                AND estado = 'devolvida' \
              LIMIT 1",
        )
        .bind(&conv.email)
        .bind(conv.id)
        .fetch_optional(nucleo)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!("Falha ao verificar troca devolvida de falar: {e}"))
        })?
        .is_some();
        if !tem_falar_devolvida {
            return Ok(false);
        }
        let tem_troca_dest_aberta = sqlx::query(
            "SELECT id FROM trocas \
              WHERE email = ? AND destino_conversa_id = ? \
                AND estado IN ('aberta', 'enfileirada', 'abrindo', 'entregue', 'respondida') \
              LIMIT 1",
        )
        .bind(&conv.email)
        .bind(conv.id)
        .fetch_optional(nucleo)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!("Falha ao verificar troca aberta de destino: {e}"))
        })?
        .is_some();
        if tem_troca_dest_aberta {
            return Ok(false);
        }
    } else {
        // Filha com troca `tipo = 'mensagem'` ainda `entregue` após `reter_voltas_do_turno`
        // (ex.: origem perdida após reinício) ainda deve resposta e cai no prazo P1 — não
        // auto-conclui. (`entregar_retorno_apos_auto_conclusao` só cobre subchat/consulta/repasse.)
        let tem_mensagem_pendente = sqlx::query(
            "SELECT id FROM trocas \
              WHERE email = ? AND destino_conversa_id = ? \
                AND tipo = 'mensagem' AND estado = 'entregue' \
                AND origem_conversa_id IS NOT NULL \
              LIMIT 1",
        )
        .bind(&conv.email)
        .bind(conv.id)
        .fetch_optional(nucleo)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "Falha ao verificar mensagem pendente na filha: {e}"
            ))
        })?
        .is_some();
        if tem_mensagem_pendente {
            return Ok(false);
        }
    }
    if ctx.duv_aberta
        || ctx.troca_orig_aberta
        || ctx.agendado_aberto
        || ctx.entrega_aberta.is_some()
    {
        return Ok(false);
    }

    // Subfilha ativa (filha direta ainda aberta/trabalhando/esperando/travada) bloqueia auto-conclusão.
    let subfilha_aberta = sqlx::query(
        "SELECT id FROM conversas \
         WHERE email = ? AND mae_id = ? AND estado = 'ativa' \
           AND situacao NOT IN ('concluida', 'parada', 'parou') \
         LIMIT 1",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_optional(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao verificar subfilhas abertas: {e}")))?
    .is_some();
    if subfilha_aberta {
        return Ok(false);
    }

    let inicio_turno = ctx
        .ts_gatilho
        .max(ctx.ult_troca_orig_fim)
        .max(conv.pessoa_em.unwrap_or(0));
    if conv.resumo_em.unwrap_or(0) >= inicio_turno
        && extrair_pendencia_aprovacao(&conv.resumo, Some(&slugs)).is_some()
    {
        return Ok(false);
    }

    let r = sqlx::query(
        "UPDATE conversas SET situacao = 'concluida', situacao_em = ?, situacao_de = 'app', \
         espera = '', escopo = '', atualizado_em = ? \
         WHERE id = ? AND email = ? \
           AND situacao NOT IN ('concluida', 'parada', 'parou', 'esperando')",
    )
    .bind(t)
    .bind(t)
    .bind(conv.id)
    .bind(&conv.email)
    .execute(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao auto-concluir conversa filha: {e}")))?;
    Ok(r.rows_affected() > 0)
}

/// Auto-conclui em varredura periódica conversas abertas via `orq_falar` (sem `mae_id` e sem
/// mensagem humana) cuja troca já foi `devolvida`, sem pendências (dúvida, entrega, agendado,
/// subfilha ou troca em aberto) e paradas há mais de 24 h (`JANELA_AUTO_CONCLUIR_FALAR_MS`),
/// soltando `escopo`.
pub async fn auto_concluir_conversas_falar_ociosas(
    nucleo: &SqlitePool,
    agora_ms: i64,
) -> Result<Vec<i64>, Recusa> {
    let corte = agora_ms.saturating_sub(JANELA_AUTO_CONCLUIR_FALAR_MS);
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT c.id \
           FROM conversas c \
          WHERE c.estado = 'ativa' \
            AND c.orquestrada != 0 \
            AND c.mae_id IS NULL \
            AND c.pessoa_em IS NULL \
            AND c.rodando = 0 \
            AND c.limite = '' \
            AND c.pede_subir = '' \
            AND c.situacao NOT IN ('concluida', 'parada', 'parou', 'esperando') \
            AND COALESCE(c.ultima_atividade, c.atualizado_em, c.criado_em) <= ?1 \
            AND EXISTS ( \
                SELECT 1 FROM trocas t \
                 WHERE t.email = c.email AND t.destino_conversa_id = c.id \
                   AND t.tipo IN ('consulta', 'repasse', 'aviso', 'revisao') \
                   AND t.estado = 'devolvida' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM trocas t \
                 WHERE t.email = c.email AND t.destino_conversa_id = c.id \
                   AND t.estado IN ('aberta', 'enfileirada', 'abrindo', 'entregue', 'respondida') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM trocas t \
                 WHERE t.email = c.email AND t.origem_conversa_id = c.id \
                   AND t.estado IN ('aberta', 'enfileirada', 'abrindo', 'entregue') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM itens i \
                 WHERE i.email = c.email AND i.conversa_id = c.id \
                   AND i.origem = 'manual' AND i.autoridade = 'pessoa' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM duvidas d \
                 WHERE d.conversa_id = c.id AND d.estado IN ('aberta', 'respondida') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM entregas e \
                 WHERE e.conversa_id = c.id AND e.estado IN ('pronta', 'aprovada', 'subindo', 'falhou') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM agendados a \
                 WHERE a.email = c.email AND a.conversa_id = c.id \
                   AND a.estado IN ('agendado', 'armado', 'mandando') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM conversas f \
                 WHERE f.email = c.email AND f.mae_id = c.id AND f.estado = 'ativa' \
                   AND f.situacao NOT IN ('concluida', 'parada', 'parou') \
            ) \
          ORDER BY c.id ASC \
          LIMIT 200",
    )
    .bind(corte)
    .fetch_all(nucleo)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!(
            "Falha ao listar conversas orq_falar ociosas para auto-conclusão: {e}"
        ))
    })?;

    let mut concluidas = Vec::with_capacity(ids.len());
    for cid in ids {
        let r = sqlx::query(
            "UPDATE conversas SET situacao = 'concluida', situacao_em = ?1, situacao_de = 'app', \
             espera = '', escopo = '', atualizado_em = ?1 \
             WHERE id = ?2 AND estado = 'ativa' AND rodando = 0 \
               AND situacao NOT IN ('concluida', 'parada', 'parou', 'esperando')",
        )
        .bind(agora_ms)
        .bind(cid)
        .execute(nucleo)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "Falha ao auto-concluir conversa orq_falar {cid}: {e}"
            ))
        })?;
        if r.rows_affected() == 1 {
            concluidas.push(cid);
        }
    }
    Ok(concluidas)
}

/// Avalia se a conclusão desta conversa deve avisar a pessoa no sino não-grave (`/por-ti/entregaveis`) e
/// colocá-la em "Por ti › Entregáveis". Idempotente por gatilho e sensível a rebaixamento
/// posterior `esperando-aprovacao`.
pub async fn notificar_conclusao_se_elegivel(
    nucleo: &SqlitePool,
    eventos: &SqlitePool,
    sino: &dyn PortaSino,
    conv: &ConversaConclusao,
    op: &OpcoesConclusao,
    t: i64,
) -> Result<bool, Recusa> {
    if !conv.orquestrada || conv.estado != "ativa" {
        return Ok(false);
    }
    if conv.situacao_de == "pessoa" {
        return Ok(false);
    }
    if eh_inicio_da_subida(&conv.inicio, None) {
        return Ok(false);
    }

    let (slugs, proprio) = carregar_slugs_e_func(nucleo, conv.funcionario_id).await?;
    if proprio == SLUG_RELEASE {
        return Ok(false);
    }

    let texto_final_cru = op.texto_final.as_deref().unwrap_or("");
    let texto_final_limpo = limpar_texto(texto_final_cru);

    if op.origem == OrigemConclusao::Atualizar {
        let res_ref = op.resumo.as_deref().unwrap_or(&conv.resumo);
        if extrair_pendencia_aprovacao(res_ref, Some(&slugs)).is_some() {
            return Ok(false);
        }
    } else {
        if !conv.limite.is_empty() || conv.rodando > 0 {
            return Ok(false);
        }
        // : `parou` aqui é `turno.fim` atrasado ou fora de ordem (o turno novo passa por
        // `turno.inicio`, que volta a `trabalhando`): não conclui nem toca o sino, como em
        // `concluir_pedido_da_sessao`.
        if matches!(conv.situacao.as_str(), "parada" | "parou" | "esperando") {
            return Ok(false);
        }
        if texto_final_limpo.chars().count() < 20 {
            return Ok(false);
        }
        if !conv.pede_subir.is_empty() {
            return Ok(false);
        }
        if extrair_pedido(texto_final_cru).is_some() {
            return Ok(false);
        }
        if extrair_pendencia_aprovacao(texto_final_cru, Some(&slugs)).is_some() {
            return Ok(false);
        }
    }

    let ctx =
        carregar_contexto_conversa(nucleo, conv, t, op.origem == OrigemConclusao::TurnoFim).await?;
    if ctx.duv_aberta || ctx.troca_orig_aberta || ctx.entrega_aberta.is_some() {
        return Ok(false);
    }
    if op.origem == OrigemConclusao::TurnoFim && ctx.agendado_aberto {
        return Ok(false);
    }
    if ctx.envio_agendado_nao_pessoa_recente || ctx.envio_entrega_recente {
        return Ok(false);
    }
    if !ctx.tem_gatilho_pessoa || ctx.rotina_ou_app_sem_pessoa_depois || ctx.ativada_por_colega {
        return Ok(false);
    }
    if ctx.ts_gatilho <= 0 || ctx.entrega_no_ar_neste_pedido {
        return Ok(false);
    }

    if op.origem == OrigemConclusao::TurnoFim {
        let inicio_turno = ctx.ts_gatilho.max(ctx.ult_troca_orig_fim);
        if conv.resumo_em.unwrap_or(0) >= inicio_turno
            && extrair_pendencia_aprovacao(&conv.resumo, Some(&slugs)).is_some()
        {
            return Ok(false);
        }
        if conv.situacao_de == "agente"
            && conv.resumo_em.unwrap_or(0) >= inicio_turno
            && conv.situacao != "concluida"
        {
            return Ok(false);
        }
    }

    // Idempotência em eventos.db (`registro`)
    let alvo_str = conv.id.to_string();
    let ult_aviso = sqlx::query(
        "SELECT id, em FROM registro \
         WHERE email = ? AND acao = ? AND alvo = ? AND em >= ? \
         ORDER BY em DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(ACAO_AVISO_CONCLUIDA)
    .bind(&alvo_str)
    .bind(ctx.ts_gatilho)
    .fetch_optional(eventos)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar aviso-concluida: {e}")))?;

    let ult_espera = sqlx::query(
        "SELECT id, em FROM registro \
         WHERE email = ? AND acao = ? AND alvo = ? AND em >= ? \
         ORDER BY em DESC, id DESC LIMIT 1",
    )
    .bind(&conv.email)
    .bind(ACAO_ESPERANDO_APROVACAO)
    .bind(&alvo_str)
    .bind(ctx.ts_gatilho)
    .fetch_optional(eventos)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao consultar esperando-aprovacao: {e}")))?;

    let ult_aviso_em = ult_aviso
        .as_ref()
        .map(|r| col_req::<i64>(r, "em"))
        .transpose()?;
    let ult_espera_pair = match ult_espera {
        Some(r) => Some((col_req::<i64>(&r, "id")?, col_req::<i64>(&r, "em")?)),
        None => None,
    };

    if let Some(av_em) = ult_aviso_em
        && ult_espera_pair.is_none_or(|(_, esp_em)| esp_em < av_em)
    {
        return Ok(false);
    }

    let titulo_conv = {
        let t1 = limpar_texto(&conv.titulo);
        if !t1.is_empty() {
            t1
        } else {
            let t2 = limpar_texto(&conv.area);
            if !t2.is_empty() {
                t2
            } else {
                format!("Conversa #{}", conv.id)
            }
        }
    };

    let detalhe_bruto = [
        op.resumo.as_deref().map(limpar_texto).unwrap_or_default(),
        limpar_texto(&conv.resumo),
        texto_final_limpo,
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_else(|| "Resposta pronta para conferir.".to_owned());
    let detalhe_reg = corta(&detalhe_bruto, 600);
    let detalhe_sino = corta(&detalhe_bruto, 280);

    let chave_sufixo = match ult_espera_pair {
        Some((esp_id, _)) => format!("{}-{esp_id}", ctx.ts_gatilho),
        None => ctx.ts_gatilho.to_string(),
    };

    anotar_registro(
        eventos,
        &conv.email,
        &op.via,
        ACAO_AVISO_CONCLUIDA,
        &alvo_str,
        &detalhe_reg,
        t,
    )
    .await?;

    sino.avisar(AvisoSino {
        email: conv.email.clone(),
        texto: format!("Concluído: {}", corta(&titulo_conv, 96)),
        detalhe: detalhe_sino,
        grave: false,
        caminho: "/por-ti/entregaveis".to_owned(),
        chave: format!("concluida-{}-{chave_sufixo}", conv.id),
    })
    .await;

    Ok(true)
}

/// Avalia se o fim de turno (`turno_fim`, nunca `limite`) deixou a conversa "sem resumo"
/// (paridade com `sem-resumo.test.ts`):
/// - Só julga se houve entrega de mensagem do app (item entregue, dúvida entregue ou agendado
///   disparado) posterior ao último `resumo_em` (ou sem `resumo_em`).
/// - Ignora conversas sem mensagem do app e turnos encerrados por `limite`.
/// - Idempotente quando `sem_resumo_em` já está preenchido para o turno atual.
pub async fn avaliar_turno_sem_resumo(
    nucleo: &SqlitePool,
    eventos: &SqlitePool,
    conv: &ConversaConclusao,
    evento: &str,
    t: i64,
) -> Result<bool, Recusa> {
    if evento == "limite" || !conv.limite.is_empty() {
        return Ok(false);
    }
    if conv.estado != "ativa" || !conv.orquestrada {
        return Ok(false);
    }
    if conv.sem_resumo_em.is_some() {
        return Ok(false);
    }

    // Último envio do app para esta conversa: item entregue, dúvida entregue ou agendado mandado
    let ts_item: i64 = sqlx::query(
        "SELECT coalesce(max(entregue_em), 0) AS ts FROM itens \
         WHERE email = ? AND conversa_id = ? AND estado = 'entregue'",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_one(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler último item entregue: {e}")))
    .and_then(|r| col_req(&r, "ts"))?;

    let ts_duv: i64 = sqlx::query(
        "SELECT coalesce(max(entregue_em), 0) AS ts FROM duvidas \
         WHERE email = ? AND conversa_id = ? AND estado = 'entregue'",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_one(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler última dúvida entregue: {e}")))
    .and_then(|r| col_req(&r, "ts"))?;

    let ts_ag: i64 = sqlx::query(
        "SELECT coalesce(max(ultimo_em), 0) AS ts FROM agendados \
         WHERE email = ? AND conversa_id = ? AND ultimo_em IS NOT NULL",
    )
    .bind(&conv.email)
    .bind(conv.id)
    .fetch_one(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler último agendado: {e}")))
    .and_then(|r| col_req(&r, "ts"))?;

    let ultimo_envio_app = ts_item.max(ts_duv).max(ts_ag);
    if ultimo_envio_app <= 0 {
        return Ok(false);
    }
    if conv.resumo_em.unwrap_or(0) >= ultimo_envio_app {
        return Ok(false);
    }

    let res = sqlx::query(
        "UPDATE conversas SET sem_resumo_em = ?, atualizado_em = ? \
         WHERE id = ? AND sem_resumo_em IS NULL",
    )
    .bind(t)
    .bind(t)
    .bind(conv.id)
    .execute(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao marcar sem_resumo_em: {e}")))?;
    if res.rows_affected() == 0 {
        return Ok(false);
    }

    anotar_registro(
        eventos,
        &conv.email,
        "servidor",
        ACAO_TURNO_SEM_RESUMO,
        &conv.id.to_string(),
        &conv.agente,
        t,
    )
    .await?;
    Ok(true)
}
