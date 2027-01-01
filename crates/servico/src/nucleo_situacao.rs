//! : a situação da conversa do Orquestrador (`conversas.situacao`) chega à tela da sessão.
//!
//! - **Leitura** ([`orq_das_sessoes`]): os campos `orq` e `funcionario` de `GET /api/v1/sessoes` e de
//!   `GET /api/v1/sessoes/{id}`, ligado por `conversas.sessao`, numa consulta só para a página
//!   inteira, com o e-mail do dono (o mesmo filtro de dono e área da rota, que já escolheu as
//!   sessões).
//! - **Evento** ([`EmissorSituacao`]): `sessao.situacao` no `/api/v1/fluxo`, com público
//!   [`crate::Publico::Sessao`] (só quem vê a sessão: dono, nó e área, como o fluxo). Sai na
//!   hora no fim do `atualizar` (com a situação final gravada, inclusive a `concluida` que virou
//!   `esperando` por aprovação pendente) e, para os outros pontos que mudam `situacao` (sete
//!   crates do domínio), na varredura do passo periódico que já existe (sem tarefa nova):
//!   linhas com `situacao_em` recente, deduplicadas em memória por `(situacao_em, situacao)`.
//! - **Sino da conclusão** ([`SinoC6`]): a porta `PortaSino` da `regras` grava no sino
//!   central (C6), como o aviso de segurança da M1.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use nucleo_agenda::c6::avisos::GravidadeAviso;
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{NovoAvisoC6, RepositorioC6};
use nucleo_arquivos_eventos::texto::{cortar_chars, sem_acento_minusculo};
use nucleo_equipe::bastao::{PREFIXO_LIMITE_ERRO, limite_de_erro};
use nucleo_equipe::empresa::AparenciaFuncionario;
use nucleo_fundacao::Recusa;
use nucleo_mcp::pedido::espera_eh_colega;
use nucleo_redesenho::desktop::ComputadorFora;
use nucleo_redesenho::retomada::EventoMotorRetomada;
use nucleo_regras::conclusao::{AvisoSino, FutConclusao, PortaSino};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::sessoes_lote::FonteSessoes;
use crate::{Srv, travar, util};

/// Nome do evento no fluxo.
pub const EVENTO_SITUACAO: &str = "sessao.situacao";
/// Teto do `resumo` no evento e no `orq`: o mesmo que o `atualizar` aceita.
pub const RESUMO_MAX: usize = 600;
/// Janela da varredura do passo: folgada perante o intervalo do passo (15 s) mais os prazos
/// dos drenos dentro dele (30 s cada), para uma mudança não escapar entre duas varreduras.
pub const JANELA_VARREDURA_MS: i64 = 5 * 60 * 1000;
/// Teto de linhas por varredura (as mais antigas primeiro; o resto, na seguinte).
const MAX_POR_VARREDURA: i64 = 500;
/// Tela do portal com os computadores e o botão Reconectar.
const ROTA_COMPUTADORES: &str = "/conexoes/computadores";

/// Origem conhecida de uma sessão/conversa (contrato aditivo com a tela).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrigemSessao {
    pub tipo: String,
    pub id: String,
    pub titulo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

const COLUNAS: &str = "c.id, c.email, c.sessao, c.situacao, c.estado, c.resumo, c.espera, \
    c.pede_subir, c.situacao_em, \
    EXISTS (SELECT 1 FROM duvidas d WHERE d.email = c.email AND d.conversa_id = c.id AND d.estado = 'aberta') AS tem_duvida_aberta, \
    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado = 'pronta') AS tem_entrega_pronta, \
    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('aprovada', 'subindo')) AS tem_entrega_em_andamento, \
    (EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('no_ar', 'retirada')) \
     AND NOT EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('pronta', 'aprovada', 'subindo', 'falhou')) \
     AND COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0) > COALESCE(c.situacao_em, 0) \
     AND COALESCE(c.parou_em, 0) <= COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0)) AS entrega_encerrada_pos_situacao, \
    (c.pessoa_em IS NOT NULL AND c.situacao_em IS NOT NULL AND c.pessoa_em > c.situacao_em + 2000) AS pessoa_respondeu_pos_situacao";

struct Linha {
    id: i64,
    email: String,
    sessao: String,
    situacao: String,
    estado: String,
    resumo: String,
    espera: String,
    pede_subir: String,
    situacao_em: Option<i64>,
    tem_duvida_aberta: bool,
    tem_entrega_pronta: bool,
    tem_entrega_em_andamento: bool,
    entrega_encerrada_pos_situacao: bool,
    pessoa_respondeu_pos_situacao: bool,
}

fn texto(r: &sqlx::sqlite::SqliteRow, c: &str) -> String {
    r.try_get::<Option<String>, _>(c)
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub(crate) fn texto_pede_subir(bruto: &str) -> String {
    let t = bruto.trim();
    if t.is_empty() {
        return String::new();
    }
    serde_json::from_str::<Value>(t)
        .ok()
        .and_then(|v| {
            v.get("texto")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| t.to_owned())
}

/// Detecta textos de `espera` que representam apenas um agendamento, janela futura ou
/// monitoramento automático (sem ação pendente da pessoa), evitando falsos positivos em
/// "Esperando teu ok · Aprovação".
fn espera_sem_acao_humana(espera: &str) -> bool {
    let t = espera.trim();
    if t.is_empty() {
        return false;
    }
    let norm = sem_acento_minusculo(t);
    if norm.contains("nada depende do")
        || norm.contains("nada depende da")
        || norm.contains("nao depende do")
        || norm.contains("nao depende da")
        || norm.contains("sem acao humana")
    {
        return true;
    }
    let pede_humano = [
        "confirmar",
        "entrar em",
        "clicar",
        "aprovar",
        "aprovacao",
        "responder",
        "escolher",
        "ativar",
        "fornecer",
        "teu ok",
        "seu ok",
        "duvida #",
        "fazer login",
        "entrar no",
        "entrar na",
    ]
    .iter()
    .any(|p| norm.contains(p));
    if pede_humano {
        return false;
    }
    norm.starts_with("agendado #")
        || norm.starts_with("agendada #")
        || norm.starts_with("lembrete #")
        || norm.starts_with("aguardar janela")
        || norm.starts_with("aguardando janela")
        || norm.contains("(agendado #")
        || norm.contains("(lembrete #")
        || norm.contains("confiro as ")
}

/// Contexto adicional de entregas e resposta humana usado por [`classificar_esperando_ok_com_estado`]
/// para rebaixar conversas cuja subida já está em andamento, já foi ao ar ou já recebeu resposta da pessoa.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ContextoEsperaOk {
    pub tem_entrega_em_andamento: bool,
    pub entrega_encerrada_pos_situacao: bool,
    pub pessoa_respondeu_pos_situacao: bool,
}

fn espera_cita_subida(norm: &str) -> bool {
    norm.contains("subir")
        || norm.contains("suba")
        || norm.contains("subida")
        || norm.contains("deploy")
        || norm.contains("entrega")
}

pub(crate) fn classificar_esperando_ok(
    estado: &str,
    situacao: &str,
    espera: &str,
    pede_subir: &str,
    tem_duvida_aberta: bool,
    tem_entrega_pronta: bool,
    slugs: &HashSet<String>,
) -> (bool, Option<&'static str>) {
    let (esp, mot, _) = classificar_esperando_ok_com_estado(
        estado,
        situacao,
        espera,
        pede_subir,
        tem_duvida_aberta,
        tem_entrega_pronta,
        ContextoEsperaOk::default(),
        slugs,
    );
    (esp, mot)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn classificar_esperando_ok_com_estado(
    estado: &str,
    situacao: &str,
    espera: &str,
    pede_subir: &str,
    tem_duvida_aberta: bool,
    tem_entrega_pronta: bool,
    ctx: ContextoEsperaOk,
    slugs: &HashSet<String>,
) -> (bool, Option<&'static str>, Option<&'static str>) {
    if estado != "ativa" {
        return (false, None, None);
    }
    if tem_entrega_pronta {
        return (true, Some("subir"), None);
    }
    // Leo: com dúvida aberta, o que falta é a resposta dela (não uma "aprovação" sem
    // nada para aprovar na sessão); a tela mostra "Esperando ok · Dúvida" e leva à pergunta.
    if tem_duvida_aberta {
        return (true, Some("duvida"), None);
    }
    let pede_subir_txt = texto_pede_subir(pede_subir);
    let tem_pede_subir =
        !pede_subir_txt.is_empty() && !espera_eh_colega(&pede_subir_txt, Some(slugs));
    let esperando_humano = situacao == "esperando"
        && !espera_eh_colega(espera, Some(slugs))
        && !espera_sem_acao_humana(espera);
    let esperando_ok = esperando_humano || tem_pede_subir;
    if !esperando_ok {
        return (false, None, None);
    }
    let norm = sem_acento_minusculo(&format!("{espera} {pede_subir_txt}"));
    let cita_subida = tem_pede_subir || espera_cita_subida(&norm);
    // Regra S04 (`subiu_virtual`) + entrega já aprovada/subindo: sem dúvida nem entrega pronta,
    // a conversa não espera mais ok da pessoa.
    if cita_subida && ctx.entrega_encerrada_pos_situacao {
        return (false, None, Some("concluida"));
    }
    if cita_subida && ctx.tem_entrega_em_andamento {
        return (false, None, Some("trabalhando"));
    }
    // A pessoa já mandou mensagem depois de `situacao_em` e não há dúvida aberta nem entrega pronta.
    if situacao == "esperando" && ctx.pessoa_respondeu_pos_situacao {
        return (false, None, Some("trabalhando"));
    }
    if tem_pede_subir {
        return (true, Some("subir"), None);
    }
    if norm.contains("publicar")
        || norm.contains("publique")
        || norm.contains("publicacao")
        || norm.contains("postar")
        || norm.contains("poste")
        || norm.contains("postagem")
        || norm.contains("agendar")
        || norm.contains("agende")
        || norm.contains("agendamento")
    {
        return (true, Some("publicar"), None);
    }
    if cita_subida {
        return (true, Some("subir"), None);
    }
    (true, Some("aprovacao"), None)
}

pub(crate) async fn carregar_slugs_funcionarios(pool: &SqlitePool) -> HashSet<String> {
    sqlx::query_scalar::<_, String>("SELECT slug FROM funcionarios")
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn linha(r: &sqlx::sqlite::SqliteRow) -> Linha {
    Linha {
        id: r.try_get("id").unwrap_or(0),
        email: texto(r, "email"),
        sessao: texto(r, "sessao"),
        situacao: texto(r, "situacao"),
        estado: texto(r, "estado"),
        resumo: texto(r, "resumo"),
        espera: texto(r, "espera"),
        pede_subir: texto(r, "pede_subir"),
        situacao_em: r.try_get::<Option<i64>, _>("situacao_em").ok().flatten(),
        tem_duvida_aberta: r.try_get::<i64, _>("tem_duvida_aberta").unwrap_or(0) > 0,
        tem_entrega_pronta: r.try_get::<i64, _>("tem_entrega_pronta").unwrap_or(0) > 0,
        tem_entrega_em_andamento: r.try_get::<i64, _>("tem_entrega_em_andamento").unwrap_or(0) > 0,
        entrega_encerrada_pos_situacao: r
            .try_get::<i64, _>("entrega_encerrada_pos_situacao")
            .unwrap_or(0)
            > 0,
        pessoa_respondeu_pos_situacao: r
            .try_get::<i64, _>("pessoa_respondeu_pos_situacao")
            .unwrap_or(0)
            > 0,
    }
}

fn cortar(s: &str) -> String {
    s.chars().take(RESUMO_MAX).collect()
}

type MarcaSituacao = (i64, String, bool, Option<&'static str>);

/// Emite `sessao.situacao` pelo canal de avisos do SSE (`conectar_avisos`).
pub struct EmissorSituacao {
    nucleo: SqlitePool,
    tx: Arc<OnceLock<tokio::sync::broadcast::Sender<crate::Aviso>>>,
    /// `conversa_id → (situacao_em, situacao, esperando_ok, motivo_espera)` já emitido.
    vistos: Mutex<HashMap<i64, MarcaSituacao>>,
    /// Quando este processo subiu: `rodando` marcado antes disso é de outro processo.
    boot_ms: i64,
}

impl EmissorSituacao {
    pub fn novo(
        nucleo: SqlitePool,
        tx: Arc<OnceLock<tokio::sync::broadcast::Sender<crate::Aviso>>>,
    ) -> Self {
        Self {
            nucleo,
            tx,
            vistos: Mutex::new(HashMap::new()),
            boot_ms: crate::nucleo::estado::agora_ms(),
        }
    }

    /// Emite uma vez por `(situacao_em, situacao, esperando_ok, motivo_espera)`; conversa sem sessão não emite.
    fn emitir(&self, l: &Linha, slugs: &HashSet<String>) -> bool {
        if l.sessao.is_empty() {
            return false;
        }
        let (esperando_ok, motivo_espera, sit_virtual) = classificar_esperando_ok_com_estado(
            &l.estado,
            &l.situacao,
            &l.espera,
            &l.pede_subir,
            l.tem_duvida_aberta,
            l.tem_entrega_pronta,
            ContextoEsperaOk {
                tem_entrega_em_andamento: l.tem_entrega_em_andamento,
                entrega_encerrada_pos_situacao: l.entrega_encerrada_pos_situacao,
                pessoa_respondeu_pos_situacao: l.pessoa_respondeu_pos_situacao,
            },
            slugs,
        );
        let sit_efetiva = sit_virtual.unwrap_or(l.situacao.as_str());
        let espera_efetiva = if sit_virtual.is_some() { "" } else { l.espera.as_str() };
        let marca: MarcaSituacao = (
            l.situacao_em.unwrap_or(0),
            sit_efetiva.to_owned(),
            esperando_ok,
            motivo_espera,
        );
        if travar(&self.vistos).insert(l.id, marca.clone()) == Some(marca) {
            return false;
        }
        let Some(tx) = self.tx.get() else {
            return false;
        };
        let _ = tx.send(crate::Aviso {
            seq_global: None,
            nome: EVENTO_SITUACAO.to_owned(),
            dados: json!({
                "sessao": l.sessao,
                "conversa_id": l.id,
                "situacao": sit_efetiva,
                "resumo": cortar(&l.resumo),
                "espera": espera_efetiva,
                "situacao_em": l.situacao_em,
                "esperando_ok": esperando_ok,
                "motivo_espera": motivo_espera,
            }),
            publico: crate::Publico::Sessao {
                sessao: l.sessao.clone(),
                pessoa: l.email.clone(),
            },
        });
        true
    }

    /// Fim do `atualizar`: lê a linha gravada (a situação final) e emite.
    pub async fn emitir_da_conversa(&self, conversa_id: i64) {
        let r = sqlx::query(&format!("SELECT {COLUNAS} FROM conversas c WHERE c.id = ?"))
            .bind(conversa_id)
            .fetch_optional(&self.nucleo)
            .await;
        match r {
            Ok(Some(r)) => {
                let slugs = carregar_slugs_funcionarios(&self.nucleo).await;
                self.emitir(&linha(&r), &slugs);
            }
            Ok(None) => {}
            Err(e) => util::registrar(&format!("sessao.situacao: leitura da conversa falhou: {e}")),
        }
    }

    /// Passo periódico: emite o que mudou `situacao` na janela e ainda não saiu; devolve
    /// quantos eventos saíram.
    pub async fn varrer(&self, agora: i64) -> Result<usize, Recusa> {
        let desde = agora - JANELA_VARREDURA_MS;
        // Sem índice em `situacao_em`: varre `conversas` inteira a cada passo, aceitável com
        // poucos milhares de linhas (janela de 5 min e `LIMIT`). Ponto de troca: passando de
        // ~50 mil conversas (ou o passo ficando lento aqui), uma migração com
        // `CREATE INDEX conversas_situacao_em ON conversas(situacao_em) WHERE sessao <> ''`.
        let linhas = sqlx::query(&format!(
            "SELECT {COLUNAS} FROM conversas c WHERE c.situacao_em >= ? \
             AND c.sessao IS NOT NULL AND c.sessao <> '' ORDER BY c.situacao_em, c.id LIMIT ?"
        ))
        .bind(desde)
        .bind(MAX_POR_VARREDURA)
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("varredura de situação: {e}")))?;
        travar(&self.vistos).retain(|_, (em, _, _, _)| *em >= desde);
        if linhas.is_empty() {
            return Ok(0);
        }
        let slugs = carregar_slugs_funcionarios(&self.nucleo).await;
        Ok(linhas
            .iter()
            .filter(|r| self.emitir(&linha(r), &slugs))
            .count())
    }
}

/// A conversa do Orquestrador ligada à sessão do servidor, do mesmo dono (o e-mail do dono
/// da sessão resolvido no domínio): `(e-mail, id, sessão)`. Sem conversa ou de outra pessoa:
/// `None`. Sessão de outro nó que não o do lote: `None` também (o lote já a barra e
/// audita em `processar_eventos_lote_no`; aqui é a segunda trava, antes de qualquer efeito).
pub(crate) async fn conversa_da_sessao(
    srv: &Srv,
    no: &str,
    sessao: &str,
) -> Option<(String, i64, Value)> {
    let n = srv.nucleo()?;
    let sess = srv
        .banco
        .ler::<Value>(crate::banco::SESSOES, sessao)
        .ok()
        .flatten()?;
    if sess["no"] != no {
        return None;
    }
    let dono = sess["dono_sessao"].as_str()?;
    let ident = n.areas_srv.resolver_identidade_sync(dono).ok()?;
    let id: i64 = sqlx::query_scalar("SELECT id FROM conversas WHERE email = ? AND sessao = ?")
        .bind(&ident.email)
        .bind(sessao)
        .fetch_optional(n.pool_nucleo())
        .await
        .ok()
        .flatten()?;
    Some((ident.email, id, sess))
}

/// Grava uma situação "de fim de linha" (`parou`, `limite`) pelo app, uma vez: repetida não
/// regrava nem emite. Devolve se gravou.
async fn gravar_situacao_app(
    pool: &SqlitePool,
    id: i64,
    situacao: &str,
    espera: &str,
    t: i64,
) -> bool {
    sqlx::query(
        "UPDATE conversas SET situacao = ?1, situacao_em = ?2, situacao_de = 'app', espera = ?3, \
         atualizado_em = ?2 WHERE id = ?4 AND situacao <> ?1",
    )
    .bind(situacao)
    .bind(t)
    .bind(espera)
    .bind(id)
    .execute(pool)
    .await
    .is_ok_and(|r| r.rows_affected() > 0)
}

/// : início de turno da sessão (`turno.inicio` do nó, depois de gravado). A retomada marca
/// o turno rodando (`TurnoIniciado`: `rodando = 1`, `rodando_desde`); turno de `origem: pessoa`
/// grava `pessoa_em` (o pedido é dela: conta no fim do turno); e a situação volta a
/// `trabalhando`, salvo `esperando` com dúvida ou entrega ainda aberta. Mudou: evento na hora.
/// Idempotente (repetido não muda a situação nem emite).
pub(crate) async fn ao_turno_inicio(srv: &Arc<Srv>, no: &str, ev: &Value) {
    let Some(sessao) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some((email, id, _)) = conversa_da_sessao(srv, no, sessao).await else {
        return;
    };
    let t = crate::nucleo::estado::agora_ms();
    if let Err(e) = n
        .retomada
        .ao_evento_motor(EventoMotorRetomada::TurnoIniciado {
            email,
            conversa_id: id,
            agora_ms: t,
        })
        .await
    {
        util::registrar(&format!(
            "início de turno: retomada não atualizada ({})",
            e.mensagem
        ));
    }
    let eh_pessoa = ev["dados"]["origem"].as_str() == Some("pessoa");
    if eh_pessoa {
        let _ = sqlx::query("UPDATE conversas SET pessoa_em = ? WHERE id = ?")
            .bind(t)
            .bind(id)
            .execute(n.pool_nucleo())
            .await;
    }
    // `travada` só sai por fala direta da pessoa (`origem: pessoa`) ou por avanço do plano em
    // `equipe::pos_turno_fim_filha`; turno iniciado por colega/rotina não sobrescreve `travada`.
    // Apenas dúvida `aberta` ou entrega `pronta` (e `falhou` quando não foi fala direta da pessoa)
    // retêm `situacao = 'esperando'`: dúvida já `respondida` e entrega já `aprovada`/`subindo`
    // não podem travar a conversa em "Esperando teu ok".
    let r = sqlx::query(
        "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?1, situacao_de = 'app', \
         espera = '', pede_subir = CASE WHEN ?3 = 1 THEN '' ELSE pede_subir END, atualizado_em = ?1 \
         WHERE id = ?2 AND (situacao <> 'trabalhando' OR (?3 = 1 AND (espera <> '' OR pede_subir <> ''))) \
           AND (situacao <> 'travada' OR ?3 = 1) \
           AND NOT (situacao = 'esperando' AND ( \
           EXISTS (SELECT 1 FROM duvidas d WHERE d.email = conversas.email AND d.conversa_id = ?2 \
                   AND d.estado = 'aberta') \
           OR EXISTS (SELECT 1 FROM entregas WHERE conversa_id = ?2 \
                   AND (estado = 'pronta' OR (?3 = 0 AND estado = 'falhou')))))",
    )
    .bind(t)
    .bind(id)
    .bind(i64::from(eh_pessoa))
    .execute(n.pool_nucleo())
    .await;
    if r.is_ok_and(|r| r.rows_affected() > 0) {
        n.situacao.emitir_da_conversa(id).await;
    }
}

/// Envio direto de mensagem pela pessoa (`POST /api/v1/sessoes/{s}/mensagens` aceito pelo nó):
/// grava `pessoa_em` e tira a conversa de `esperando` (ou `concluida`/`parou`/`travada`) para
/// `trabalhando` na hora — sem esperar `turno.inicio` assíncrono do nó — preservando `esperando`
/// apenas se ainda houver dúvida `aberta` ou entrega `pronta`.
pub async fn ao_pessoa_enviar_na_sessao(srv: &Arc<Srv>, pessoa: &str, sessao: &str) {
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Ok(ident) = n.areas_srv.resolver_identidade_sync(pessoa) else {
        return;
    };
    let Ok(Some(id)) = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
    )
    .bind(&ident.email)
    .bind(sessao)
    .fetch_optional(n.pool_nucleo())
    .await
    else {
        return;
    };
    let t = crate::nucleo::estado::agora_ms();
    let _ = sqlx::query("UPDATE conversas SET pessoa_em = ?1, atualizado_em = ?1 WHERE id = ?2")
        .bind(t)
        .bind(id)
        .execute(n.pool_nucleo())
        .await;
    let r = sqlx::query(
        "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?1, situacao_de = 'app', \
         espera = '', pede_subir = '', atualizado_em = ?1 \
         WHERE id = ?2 \
           AND (situacao <> 'trabalhando' OR espera <> '' OR pede_subir <> '') \
           AND NOT (situacao = 'esperando' AND ( \
               EXISTS (SELECT 1 FROM duvidas d WHERE d.email = conversas.email AND d.conversa_id = ?2 \
                       AND d.estado = 'aberta') \
               OR EXISTS (SELECT 1 FROM entregas WHERE conversa_id = ?2 AND estado = 'pronta') \
           ))",
    )
    .bind(t)
    .bind(id)
    .execute(n.pool_nucleo())
    .await;
    if r.is_ok_and(|r| r.rows_affected() > 0) {
        n.situacao.emitir_da_conversa(id).await;
    }
}

/// Códigos de erro do motor que encerram um turno aberto sem `turno.fim` sintético (P-19).
pub(crate) fn erro_motor_derruba_turno(codigo: &str) -> bool {
    matches!(
        codigo,
        "sessao.interrompida_por_reinicio"
            | "agente.morreu"
            | "agente.falhou_ao_iniciar"
            | "sessao.memoria_estourada"
    )
}

/// Erro fatal de turno emitido pelo motor (`sessao.interrompida_por_reinicio`, `agente.morreu`,
/// `agente.falhou_ao_iniciar`, `sessao.memoria_estourada`): o motor não emite `turno.fim`
/// sintético (P-19), então solta `conversas.rodando` via `EventoMotorRetomada::TurnoFalhou`
/// preservando `situacao = 'trabalhando'` para que a retomada automática (`passo_agora` e
/// `passo_delegados`) recupere a conversa após `ESPERA_QUEDA_MS`.
pub(crate) async fn ao_evento_erro(srv: &Arc<Srv>, no: &str, ev: &Value) {
    let codigo = ev["dados"]["codigo"].as_str().unwrap_or("");
    if !erro_motor_derruba_turno(codigo) {
        return;
    }
    let Some(sessao) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some((email, id, _)) = conversa_da_sessao(srv, no, sessao).await else {
        return;
    };
    let t = crate::nucleo::estado::agora_ms();
    let msg_bruta = ev["dados"]["mensagem"].as_str().unwrap_or("").trim();
    let erro = if msg_bruta.is_empty() {
        format!("O turno caiu ({codigo}).")
    } else {
        msg_bruta.to_owned()
    };
    if let Err(e) = n
        .retomada
        .ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
            email,
            conversa_id: id,
            erro,
            agora_ms: t,
        })
        .await
    {
        util::registrar(&format!(
            "erro de sessão ({codigo}): retomada não atualizada ({})",
            e.mensagem
        ));
    }
}

/// : fim de turno da sessão (`turno.fim` do nó, depois de gravado), pela conversa do
/// Orquestrador ligada a ela e com o dono dela; sessão sem conversa não faz nada. Por `motivo`:
/// - `fim`: a retomada solta o turno (`TurnoConcluido`) e a conversa passa pela regra de
///   conclusão do domínio (`concluida`/`esperando`; com fila na sessão, só as voltas do C4). O pedido conta
///   como da pessoa quando o turno começou com ela digitando (`pessoa_em >= rodando_desde`):
///   marca o estado, sem sino;
/// - `cancelado`, `recusa` (e motivo desconhecido): `rodando = 0` pelo caminho neutro
///   (`TurnoConcluido`, sem `limite` de erro, sem bastão) e `parou` com o motivo legível;
/// - `limite_de_tokens`, `limite_de_passos`: o caminho de erro passageiro da retomada
///   (`TurnoFalhou`, `definitivo: false`, que ela retoma; nunca bastão) e `limite`.
///
/// Mudou a situação: `sessao.situacao` na hora. Repetido: nada muda, nada sai.
pub(crate) async fn ao_turno_fim(srv: &Arc<Srv>, no: &str, ev: &Value) {
    let Some(sessao) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some((email, id, sess)) = conversa_da_sessao(srv, no, sessao).await else {
        return;
    };
    let t = crate::nucleo::estado::agora_ms();
    let motivo = ev["dados"]["motivo"].as_str().unwrap_or("");
    let pool = n.pool_nucleo();
    if let Some(teto) = match motivo {
        "limite_de_tokens" => Some("tokens"),
        "limite_de_passos" => Some("passos"),
        _ => None,
    } {
        let texto = format!("O turno parou no teto de {teto} do agente ({motivo}).");
        let falhou = EventoMotorRetomada::TurnoFalhou {
            email,
            conversa_id: id,
            erro: texto.clone(),
            agora_ms: t,
        };
        if let Err(e) = n.retomada.ao_evento_motor(falhou).await {
            util::registrar(&format!(
                "fim de turno: retomada não atualizada ({})",
                e.mensagem
            ));
        }
        if gravar_situacao_app(pool, id, "limite", &texto, t).await {
            n.situacao.emitir_da_conversa(id).await;
        }
        return;
    }
    // Antes de soltar o turno: ele começou com a pessoa digitando na sessão?
    let marcas: Option<(Option<i64>, Option<i64>, i64)> =
        sqlx::query_as("SELECT pessoa_em, rodando_desde, rodando FROM conversas WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let pedido_na_sessao =
        marcas.is_some_and(|(p, r, _)| p.is_some_and(|p| r.is_some_and(|r| p >= r)));
    let concluiu = EventoMotorRetomada::TurnoConcluido {
        email: email.clone(),
        conversa_id: id,
        agora_ms: t,
    };
    if let Err(e) = n.retomada.ao_evento_motor(concluiu).await {
        util::registrar(&format!(
            "fim de turno: retomada não atualizada ({})",
            e.mensagem
        ));
    }
    // R2/R3: só o turno que estava aberto (`rodando`) tem início confiável; `turno.fim`
    // repetido, ou sem o `turno.inicio`, traz um `rodando_desde` velho e não se liga a nada.
    let turno_que_fechou = crate::c6_executor::TurnoQueFechou {
        inicio_ms: marcas.and_then(|(_, r, rodando)| r.filter(|_| rodando > 0)),
        pessoa_em_ms: marcas.and_then(|(p, _, _)| p),
    };
    // R2: o turno de rotina de agente julga a execução: `fim` zera as falhas
    // seguidas, erro do agente soma uma (a 5ª desliga). Turno que a pessoa puxou não é da rotina.
    if !pedido_na_sessao
        && let Err(e) = crate::c6_executor::julgar_turno_rotina(
            n,
            &email,
            id,
            turno_que_fechou,
            motivo,
            t / 1000,
        )
        .await
    {
        util::registrar(&format!("fim de turno: freio da rotina não julgou ({e})"));
    }
    if motivo != "fim" {
        let espera = match motivo {
            "cancelado" => "Turno cancelado.".to_owned(),
            "recusa" => "O agente recusou o pedido neste turno.".to_owned(),
            outro => format!("O turno terminou sem concluir ({}).", motivo_curto(outro)),
        };
        let mudou = if motivo == "cancelado" {
            sqlx::query(
                "UPDATE conversas SET situacao = 'parou', situacao_em = ?1, situacao_de = 'app', \
                 parou_em = ?1, espera = ?2, escopo = '', atualizado_em = ?1 \
                 WHERE id = ?3 AND (situacao <> 'parou' OR escopo <> '')",
            )
            .bind(t)
            .bind(&espera)
            .bind(id)
            .execute(pool)
            .await
            .is_ok_and(|r| r.rows_affected() > 0)
        } else {
            gravar_situacao_app(pool, id, "parou", &espera, t).await
        };
        if mudou {
            n.situacao.emitir_da_conversa(id).await;
        }
        return;
    }
    let na_fila = sess["fila"]["itens"]
        .as_array()
        .or_else(|| sess["fila"]["fila"]["itens"].as_array())
        .is_some_and(|l| !l.is_empty());
    let conv = match n.regras.uma_conversa(&email, id).await {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            util::registrar(&format!("fim de turno: conversa ilegível ({})", e.mensagem));
            return;
        }
    };
    let no = sess["no"].as_str().unwrap_or_default();
    let texto = crate::nucleo::despachante::ultima_resposta_no(srv, sessao, no)
        .await
        .unwrap_or_default();
    //  P2: sub chat que termina o turno esperando a mãe: a mãe recebe a PERGUNTA agora
    // (uma por episódio); o texto final é a pergunta, não a resposta das trocas dele.
    let perguntou = {
        use nucleo_equipe::empresa::esperas::PerguntaDaFilha;
        match n
            .equipe
            .pergunta_da_filha(&email, id, Some(&texto), t)
            .await
        {
            Ok(PerguntaDaFilha::NaoEspera) => false,
            Ok(PerguntaDaFilha::Pendente { .. }) => true,
            Ok(PerguntaDaFilha::NaoSaiu(motivo)) => {
                util::registrar(&format!("fim de turno: pergunta à mãe não saiu ({motivo})"));
                true
            }
            Err(e) => {
                util::registrar(&format!(
                    "fim de turno: espera pela mãe ilegível ({})",
                    e.mensagem
                ));
                false
            }
        }
    };
    //  C4 + P3 + Frente B P0: avalia conclusão/pendência de aprovação antes de reter
    // voltas da filha, para não fechar a troca da mãe com um pedido de ok humano pendente.
    let fim_foi_esperando = if na_fila {
        false
    } else {
        match n
            .regras
            .notificar_conclusao_turno(&conv, &texto, "turno_fim", pedido_na_sessao, t)
            .await
        {
            Ok(nucleo_regras::regras::FimDeTurno::Nada) => false,
            Ok(nucleo_regras::regras::FimDeTurno::Esperando) => {
                n.situacao.emitir_da_conversa(id).await;
                true
            }
            Ok(_) => {
                n.situacao.emitir_da_conversa(id).await;
                false
            }
            Err(e) => {
                util::registrar(&format!("fim de turno: conclusão falhou ({})", e.mensagem));
                false
            }
        }
    };
    // R3 (`C6-15.3`): o `[avisar]` do turno disparado por uma execução de rotina de agente vai
    // ao sino como chamado ao dono ("Precisa de ti"). Turno que a pessoa puxou não chama ninguém.
    if !pedido_na_sessao {
        match crate::c6_executor::avisar_fim_de_turno_rotina(
            n,
            &email,
            id,
            sessao,
            &texto,
            turno_que_fechou,
            t / 1000,
        )
        .await
        {
            Ok(crate::c6_executor::AvisoFimTurnoRotina::Limitado) => util::registrar(
                "fim de turno: [avisar] da rotina segurado pelo limite de avisos da origem",
            ),
            Ok(_) => {}
            Err(e) => util::registrar(&format!("fim de turno: [avisar] da rotina não saiu ({e})")),
        }
    }
    let tem_subfilha_aberta = conv.mae_id.is_some()
        && sqlx::query(
            "SELECT id FROM conversas \
             WHERE email = ?1 AND mae_id = ?2 AND estado = 'ativa' \
               AND situacao NOT IN ('concluida', 'parada', 'parou') \
             LIMIT 1",
        )
        .bind(&email)
        .bind(id)
        .fetch_optional(n.pool_nucleo())
        .await
        .ok()
        .flatten()
        .is_some();
    let filha_espera_ok = if conv.mae_id.is_none() {
        false
    } else if fim_foi_esperando {
        true
    } else {
        let slugs = carregar_slugs_funcionarios(pool).await;
        let tem_duv = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM duvidas WHERE email = ?1 AND conversa_id = ?2 AND estado = 'aberta' LIMIT 1",
        )
        .bind(&email)
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some();
        let tem_ent = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM entregas WHERE conversa_id = ?1 AND estado = 'pronta' LIMIT 1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some();
        classificar_esperando_ok(
            &conv.estado,
            &conv.situacao,
            &conv.espera,
            &conv.pede_subir,
            tem_duv,
            tem_ent,
            &slugs,
        )
        .0
    };
    if !perguntou && !tem_subfilha_aberta && !filha_espera_ok {
        let fila = crate::nucleo::origem::fila_no_fim_do_turno(srv, &email, sessao, &sess);
        let voltas = nucleo_equipe::trocas::VoltasDoTurno {
            texto_final: &texto,
            inicio_turno: marcas.and_then(|(_, r, _)| r),
            absorvidas: &fila.absorvidas,
            na_fila: &fila.na_fila,
            so_absorvidas: fila.colega_sem_registro,
        };
        if let Err(e) = n.equipe.reter_voltas_do_turno(&email, id, &voltas, t).await {
            util::registrar(&format!(
                "fim de turno: volta não guardada ({})",
                e.mensagem
            ));
        }
    }
}

/// Motivo desconhecido do nó, curto e só com caracteres de identificador (vai para a tela).
fn motivo_curto(motivo: &str) -> String {
    motivo
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(40)
        .collect()
}

/// Folga antes de soltar um `rodando` preso de turno deste processo: maior que o caminho
/// retomada → `sessao.enviar` → `turno.inicio` (o CAS da retomada marca antes de enviar).
const FOLGA_RODANDO_MS: i64 = 10 * 60 * 1000;

/// Verdadeiro quando a projeção da sessão indica que não há turno ativo rodando agora
/// (turno nulo OU estado já fora de execução, cobrindo linhas legadas cujo `turno` ficou preso).
pub(crate) fn sessao_sem_turno_ativo(sess: &Value) -> bool {
    let em_execucao = matches!(
        sess["estado"].as_str(),
        Some("rodando" | "esperando_permissao" | "aguardando_permissao")
    );
    sess["turno"].is_null() || !em_execucao
}

/// Verdadeiro quando a sessão foi derrubada por queda/reinício do motor e deve ficar apta à
/// retomada automática (`TurnoFalhou`) em vez de virar `parou` definitivo.
pub(crate) fn sessao_interrompida_por_queda(sess: &Value) -> bool {
    sess["estado"].as_str() == Some("erro")
        || sess["interrompida"].as_bool() == Some(true)
        || sess["motivo"].as_str() == Some("reinicio_do_motor")
        || sess["fila"]["parada_por"].as_str() == Some("queda")
}

impl EmissorSituacao {
    /// : `rodando` preso. O motor não manda `turno.fim` sintético no reinício (P-19), e um
    /// `turno.fim` perdido deixaria `rodando = 1` para sempre (segura a conclusão e a
    /// retomada). Solta quando a sessão do servidor não tem turno ativo (`turno` nulo ou
    /// estado fora de execução na projeção) e a marca é de antes deste processo subir (o
    /// primeiro passo depois do boot já reconcilia) ou tem mais de [`FOLGA_RODANDO_MS`].
    /// Quando a sessão foi interrompida por queda/reinício, preserva `situacao = 'trabalhando'`
    /// e grava `parou_em` + `limite` de erro transitório para a retomada automática agir; nos
    /// demais casos silenciosos, quem estava `trabalhando` vira `parou`.
    pub async fn reconciliar_rodando(&self, srv: Option<Arc<Srv>>, agora: i64) -> usize {
        let Some(srv) = srv else {
            return 0;
        };
        let corte = self.boot_ms.max(agora - FOLGA_RODANDO_MS);
        let linhas: Vec<(i64, String, Option<i64>)> = sqlx::query_as(
            "SELECT id, sessao, rodando_desde FROM conversas WHERE rodando = 1 \
             AND sessao IS NOT NULL AND sessao <> '' AND COALESCE(rodando_desde, 0) < ? LIMIT 200",
        )
        .bind(corte)
        .fetch_all(&self.nucleo)
        .await
        .unwrap_or_default();
        let mut soltos = 0;
        let lim_queda = limite_de_erro("O motor reiniciou com um turno aberto.");
        let pref_erro = format!("{PREFIXO_LIMITE_ERRO}%");
        for (id, sessao, desde) in linhas {
            let Ok(Some(sess)) = srv.banco.ler::<Value>(crate::banco::SESSOES, &sessao) else {
                continue;
            };
            if !sessao_sem_turno_ativo(&sess) {
                continue;
            }
            let r = if sessao_interrompida_por_queda(&sess) {
                sqlx::query(
                    "UPDATE conversas SET rodando = 0, atualizado_em = ?1, \
                     parou_em = CASE WHEN situacao = 'trabalhando' THEN ?1 ELSE parou_em END, \
                     limite = CASE WHEN situacao = 'trabalhando' \
                                    AND (COALESCE(limite, '') = '' OR limite LIKE ?4) \
                                   THEN ?5 ELSE limite END \
                     WHERE id = ?2 AND rodando = 1 AND rodando_desde IS ?3",
                )
                .bind(agora)
                .bind(id)
                .bind(desde)
                .bind(&pref_erro)
                .bind(&lim_queda)
                .execute(&self.nucleo)
                .await
            } else {
                sqlx::query(
                    "UPDATE conversas SET rodando = 0, atualizado_em = ?1, \
                     situacao = CASE WHEN situacao = 'trabalhando' THEN 'parou' ELSE situacao END, \
                     situacao_em = CASE WHEN situacao = 'trabalhando' THEN ?1 ELSE situacao_em END, \
                     situacao_de = CASE WHEN situacao = 'trabalhando' THEN 'app' ELSE situacao_de END, \
                     espera = CASE WHEN situacao = 'trabalhando' \
                              THEN 'O turno terminou sem o aviso de fim (reinício).' ELSE espera END \
                     WHERE id = ?2 AND rodando = 1 AND rodando_desde IS ?3",
                )
                .bind(agora)
                .bind(id)
                .bind(desde)
                .execute(&self.nucleo)
                .await
            };
            if r.is_ok_and(|r| r.rows_affected() > 0) {
                soltos += 1;
            }
        }
        soltos
    }
}

/// Linha de `conversas_ligadas`: id, título, estado e sessão.
type ConversaLigada = (i64, Option<String>, String, Option<String>);

/// : as conversas do mesmo dono que trocaram fala com a conversa desta sessão (origem ou
/// destino de alguma troca), com `arquivada`, para a tela resolver o `de_conversa.conversa_id`
/// (link ou só o número). Sem conversa ou sem núcleo: lista vazia.
pub(crate) async fn conversas_ligadas(srv: &Srv, pessoa: &str, sessao: &str) -> Value {
    let Some(n) = srv.nucleo() else {
        return json!([]);
    };
    let Ok(ident) = n.areas_srv.resolver_identidade_sync(pessoa) else {
        return json!([]);
    };
    let r: Result<Vec<ConversaLigada>, _> = sqlx::query_as(
        "WITH esta AS (SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2) \
         SELECT c.id, c.titulo, c.estado, c.sessao FROM conversas c WHERE c.email = ?1 AND c.id IN ( \
           SELECT t.origem_conversa_id FROM trocas t, esta WHERE t.email = ?1 \
             AND t.destino_conversa_id = esta.id \
           UNION SELECT t.destino_conversa_id FROM trocas t, esta WHERE t.email = ?1 \
             AND t.origem_conversa_id = esta.id) \
         ORDER BY c.id DESC LIMIT 200",
    )
    .bind(&ident.email)
    .bind(sessao)
    .fetch_all(n.pool_nucleo())
    .await;
    match r {
        Ok(l) => Value::Array(
            l.into_iter()
                .map(|(id, titulo, estado, sess)| {
                    json!({
                        "conversa_id": id,
                        "titulo": titulo.unwrap_or_default(),
                        "arquivada": estado == "arquivada",
                        "sessao": sess,
                    })
                })
                .collect(),
        ),
        Err(e) => {
            util::registrar(&format!("conversas ligadas: leitura falhou: {e}"));
            json!([])
        }
    }
}

/// O que a sessão do servidor ganha da conversa do Orquestrador ligada a ela.
#[derive(Debug, Clone, Default)]
pub(crate) struct DaConversa {
    /// `{situacao, resumo, espera, situacao_em, situacao_de, esperando_resposta, esperando_ok,
    /// motivo_espera, mae_id, mae_titulo, origem}` (Frente B).
    pub orq: Value,
    /// `{slug, nome, cargo, papel, especialidade, aparencia}` ou `null` sem funcionário.
    pub funcionario: Value,
    /// Metadado opcional `{sessao, titulo, slug?, agente?}` quando a sessão herdou modo da mãe.
    pub modo_herdado_de: Option<Value>,
    /// : a última troca de modelo ou de conta por limite da conversa
    /// (`{agente, de_modelo, para_modelo, de_conta, para_conta, motivo, detalhe, quando}`), ou
    /// `null` se nunca trocou. Vem de `conversas_troca_limite`, gravada com o registro da M2.
    pub trocou_por_limite: Value,
}

impl DaConversa {
    /// Põe `orq` e `funcionario` no objeto da sessão (`null` quando não há conversa), além de
    /// `modo_herdado_de` quando presente.
    pub fn aplicar(achado: Option<&Self>, alvo: &mut Value) {
        alvo["orq"] = achado.map_or(Value::Null, |d| d.orq.clone());
        alvo["funcionario"] = achado.map_or(Value::Null, |d| d.funcionario.clone());
        if let Some(mhd) = achado.and_then(|d| d.modo_herdado_de.as_ref()) {
            alvo["modo_herdado_de"] = mhd.clone();
        }
        alvo["trocou_por_limite"] = achado.map_or(Value::Null, |d| d.trocou_por_limite.clone());
    }
}

/// `orq` e `funcionario` de cada sessão da lista (já filtrada por dono e área pela rota), numa
/// consulta só (join `conversas.sessao` → `funcionario_id`), mais `modo_herdado_de` da projeção
/// da sessão. Sessão sem conversa mantém `orq = null` e `funcionario = null`.
///
/// A sessão gravada vem de `fonte`: o banco (o detalhe de uma sessão) ou o retrato em lote da
/// lista, que não vai ao banco por item (#105059).
pub(crate) async fn orq_das_sessoes<F: FonteSessoes + Sync + ?Sized>(
    srv: &Srv,
    fonte: &F,
    pessoa: &str,
    sessoes: &[String],
) -> HashMap<String, DaConversa> {
    let mut out = HashMap::new();
    if sessoes.is_empty() {
        return out;
    }
    let mut modo_herdado_por_sessao: HashMap<String, Value> = HashMap::new();
    let mut origem_sessao_por_id: HashMap<String, String> = HashMap::new();
    for sid in sessoes {
        if let Some(s) = fonte.sessao(sid) {
            if let Some(mhd) = s.get("modo_herdado_de").filter(|v| v.is_object()) {
                modo_herdado_por_sessao.insert(sid.clone(), mhd.clone());
            }
            if let Some(orig) = s
                .get("primeiro_pedido")
                .and_then(|p| p.get("origem"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|x| !x.is_empty())
            {
                origem_sessao_por_id.insert(sid.clone(), orig.to_owned());
            }
        }
    }
    let Some(n) = srv.nucleo() else {
        for (sid, mhd) in modo_herdado_por_sessao {
            out.insert(
                sid,
                DaConversa {
                    orq: Value::Null,
                    funcionario: Value::Null,
                    modo_herdado_de: Some(mhd),
                    trocou_por_limite: Value::Null,
                },
            );
        }
        return out;
    };
    let Ok(ident) = n.areas_srv.resolver_identidade_sync(pessoa) else {
        for (sid, mhd) in modo_herdado_por_sessao {
            out.insert(
                sid,
                DaConversa {
                    orq: Value::Null,
                    funcionario: Value::Null,
                    modo_herdado_de: Some(mhd),
                    trocou_por_limite: Value::Null,
                },
            );
        }
        return out;
    };
    let r = sqlx::query(
        "SELECT c.id AS c_id, c.sessao, c.situacao, c.estado AS c_estado, c.resumo, c.espera, \
                c.pede_subir AS c_pede_subir, c.situacao_em, c.situacao_de, c.mae_id AS c_mae_id, \
                c.item_origem AS c_item_origem, COALESCE(coa.origem_app, '') AS c_origem_app, \
                COALESCE(coa.oculta, 0) AS c_oculta, \
                m.titulo AS m_titulo, m.sessao AS m_sessao, mf.slug AS m_slug, \
                it.id AS it_id, it.origem AS it_origem, it.autoridade AS it_autoridade, \
                it.quem AS it_quem, it.texto AS it_texto, \
                f.id AS f_id, f.slug AS f_slug, f.nome AS f_nome, f.cargo AS f_cargo, \
                f.papel AS f_papel, f.especialidade AS f_especialidade, f.aparencia AS f_aparencia, \
                t.agente AS t_agente, t.de_modelo AS t_de_modelo, t.para_modelo AS t_para_modelo, \
                t.de_conta AS t_de_conta, t.para_conta AS t_para_conta, t.motivo AS t_motivo, \
                t.detalhe AS t_detalhe, t.em AS t_em, \
                EXISTS (SELECT 1 FROM duvidas d WHERE d.email = c.email AND d.conversa_id = c.id AND d.estado = 'aberta') AS tem_duvida_aberta, \
                EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado = 'pronta') AS tem_entrega_pronta, \
                EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('aprovada', 'subindo')) AS tem_entrega_em_andamento, \
                (EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('no_ar', 'retirada')) \
                 AND NOT EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('pronta', 'aprovada', 'subindo', 'falhou')) \
                 AND COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0) > COALESCE(c.situacao_em, 0) \
                 AND COALESCE(c.parou_em, 0) <= COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0)) AS entrega_encerrada_pos_situacao, \
                (c.pessoa_em IS NOT NULL AND c.situacao_em IS NOT NULL AND c.pessoa_em > c.situacao_em + 2000) AS pessoa_respondeu_pos_situacao, \
                (SELECT ag.id FROM agendados ag \
                  WHERE ag.conversa_id = c.id AND ag.email = c.email \
                    AND (ag.repetir <> 0 OR ag.evento <> '' OR ag.origem <> 'pessoa') \
                  ORDER BY COALESCE(ag.ultimo_em, ag.criado_em) DESC, ag.id DESC LIMIT 1) AS ag_rotina_id, \
                (SELECT ag.texto FROM agendados ag \
                  WHERE ag.conversa_id = c.id AND ag.email = c.email \
                    AND (ag.repetir <> 0 OR ag.evento <> '' OR ag.origem <> 'pessoa') \
                  ORDER BY COALESCE(ag.ultimo_em, ag.criado_em) DESC, ag.id DESC LIMIT 1) AS ag_rotina_texto \
         FROM conversas c \
         LEFT JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
         LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
         LEFT JOIN conversas m ON m.id = c.mae_id AND m.email = c.email \
         LEFT JOIN funcionarios mf ON mf.id = m.funcionario_id \
         LEFT JOIN itens it ON it.id = c.item_origem \
         LEFT JOIN conversas_troca_limite t ON t.conversa_id = c.id \
         WHERE c.email = ? AND c.sessao IN (SELECT value FROM json_each(?))",
    )
    .bind(&ident.email)
    .bind(json!(sessoes).to_string())
    .fetch_all(n.pool_nucleo())
    .await;
    let linhas = match r {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("orq das sessões: leitura falhou: {e}"));
            for (sid, mhd) in modo_herdado_por_sessao {
                out.insert(
                    sid,
                    DaConversa {
                        orq: Value::Null,
                        funcionario: Value::Null,
                        modo_herdado_de: Some(mhd),
                        trocou_por_limite: Value::Null,
                    },
                );
            }
            return out;
        }
    };
    let slugs = carregar_slugs_funcionarios(n.pool_nucleo()).await;
    // Origem via primeira troca recebida (`repasse`/`consulta`/`revisao`/`aviso`/`subchat`)
    // para conversas abertas sem `mae_id` (`orq_falar`, `revisao` de entrega).
    let mut origem_troca_por_conv: HashMap<i64, (i64, String, String, String)> = HashMap::new();
    let sem_mae_ids: Vec<i64> = linhas
        .iter()
        .filter(|r| r.try_get::<Option<i64>, _>("c_mae_id").ok().flatten().is_none())
        .filter_map(|r| r.try_get::<i64, _>("c_id").ok())
        .collect();
    if !sem_mae_ids.is_empty()
        && let Ok(trows) = sqlx::query(
            "SELECT t.destino_conversa_id AS dest_id, o.id AS o_id, o.titulo AS o_titulo, \
                    o.sessao AS o_sessao, ofunc.slug AS o_slug \
               FROM trocas t \
               JOIN conversas o ON o.id = t.origem_conversa_id AND o.email = t.email \
               LEFT JOIN funcionarios ofunc ON ofunc.id = o.funcionario_id \
              WHERE t.email = ?1 \
                AND t.destino_conversa_id IN (SELECT value FROM json_each(?2)) \
                AND t.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') \
                AND t.origem_conversa_id IS NOT NULL \
                AND t.origem_conversa_id != t.destino_conversa_id \
                AND COALESCE(o.mae_id, 0) != t.destino_conversa_id \
                AND NOT EXISTS ( \
                    SELECT 1 FROM trocas prev \
                     WHERE prev.email = t.email \
                       AND prev.origem_conversa_id = t.destino_conversa_id \
                       AND prev.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') \
                       AND prev.id < t.id \
                ) \
              ORDER BY t.id ASC",
        )
        .bind(&ident.email)
        .bind(json!(sem_mae_ids).to_string())
        .fetch_all(n.pool_nucleo())
        .await
    {
        for tr in trows {
            let Ok(dest_id) = tr.try_get::<i64, _>("dest_id") else {
                continue;
            };
            if origem_troca_por_conv.contains_key(&dest_id) {
                continue;
            }
            let Ok(o_id) = tr.try_get::<i64, _>("o_id") else {
                continue;
            };
            origem_troca_por_conv.insert(
                dest_id,
                (
                    o_id,
                    texto(&tr, "o_titulo"),
                    texto(&tr, "o_sessao"),
                    texto(&tr, "o_slug"),
                ),
            );
        }
    }
    //  P4: de quem cada sessão espera resposta (uma consulta só).
    let mut esperas =
        match nucleo_equipe::empresa::esperas::esperas_por_sessao(n.pool_nucleo(), sessoes).await {
            Ok(m) => m,
            Err(e) => {
                util::registrar(&format!(
                    "orq das sessões: esperas ilegíveis ({})",
                    e.mensagem
                ));
                HashMap::new()
            }
        };
    for r in &linhas {
        let sid = texto(r, "sessao");
        let f_id = r.try_get::<Option<i64>, _>("f_id").ok().flatten();
        let f_slug = texto(r, "f_slug");
        let f_nome = texto(r, "f_nome");
        let f_cargo = texto(r, "f_cargo");
        let funcionario = match f_id {
            None => Value::Null,
            Some(_) => {
                let ap = texto(r, "f_aparencia");
                let aparencia = if ap.trim().is_empty() {
                    None
                } else {
                    serde_json::from_str::<AparenciaFuncionario>(&ap).ok()
                };
                json!({
                    "slug": f_slug,
                    "nome": f_nome,
                    "cargo": f_cargo,
                    "papel": texto(r, "f_papel"),
                    "especialidade": texto(r, "f_especialidade"),
                    "aparencia": aparencia,
                })
            }
        };
        let situacao_bruta = texto(r, "situacao");
        let estado = texto(r, "c_estado");
        let espera_bruta = texto(r, "espera");
        let pede_subir = texto(r, "c_pede_subir");
        let tem_duvida_aberta = r.try_get::<i64, _>("tem_duvida_aberta").unwrap_or(0) > 0;
        let tem_entrega_pronta = r.try_get::<i64, _>("tem_entrega_pronta").unwrap_or(0) > 0;
        let ctx_ok = ContextoEsperaOk {
            tem_entrega_em_andamento: r.try_get::<i64, _>("tem_entrega_em_andamento").unwrap_or(0)
                > 0,
            entrega_encerrada_pos_situacao: r
                .try_get::<i64, _>("entrega_encerrada_pos_situacao")
                .unwrap_or(0)
                > 0,
            pessoa_respondeu_pos_situacao: r
                .try_get::<i64, _>("pessoa_respondeu_pos_situacao")
                .unwrap_or(0)
                > 0,
        };
        let (esperando_ok, motivo_espera, sit_virtual) = classificar_esperando_ok_com_estado(
            &estado,
            &situacao_bruta,
            &espera_bruta,
            &pede_subir,
            tem_duvida_aberta,
            tem_entrega_pronta,
            ctx_ok,
            &slugs,
        );
        let situacao = sit_virtual
            .map(str::to_owned)
            .unwrap_or(situacao_bruta);
        let espera = if sit_virtual.is_some() {
            String::new()
        } else {
            espera_bruta
        };
        let c_id_opt = r.try_get::<i64, _>("c_id").ok();
        let mae_id = r.try_get::<Option<i64>, _>("c_mae_id").ok().flatten();
        let troca_orig = if mae_id.is_none() {
            c_id_opt.and_then(|cid| origem_troca_por_conv.get(&cid))
        } else {
            None
        };
        let mae_titulo_bruto = texto(r, "m_titulo");
        let mae_titulo: Option<String> = mae_id
            .and_then(|_| {
                let limpo = mae_titulo_bruto.trim();
                (!limpo.is_empty()).then(|| cortar_chars(limpo, 120, true))
            })
            .or_else(|| {
                troca_orig.and_then(|(_, otit, _, _)| {
                    let limpo = otit.trim();
                    (!limpo.is_empty()).then(|| cortar_chars(limpo, 120, true))
                })
            });
        let mae_sessao = texto(r, "m_sessao");
        let mae_slug = texto(r, "m_slug");
        let ag_rotina_id = r.try_get::<Option<i64>, _>("ag_rotina_id").ok().flatten();
        let ag_rotina_texto = texto(r, "ag_rotina_texto");
        let it_id = r.try_get::<Option<i64>, _>("it_id").ok().flatten();
        let it_origem = texto(r, "it_origem");
        let it_autoridade = texto(r, "it_autoridade");
        let it_quem = texto(r, "it_quem");
        let it_texto = texto(r, "it_texto");
        let c_origem_app = texto(r, "c_origem_app");
        let c_oculta = r.try_get::<i64, _>("c_oculta").unwrap_or(0) != 0;
        let sess_orig = origem_sessao_por_id
            .get(&sid)
            .map(String::as_str)
            .unwrap_or_default();
        let slug_func_opt = (!f_slug.trim().is_empty()).then(|| f_slug.trim().to_owned());

        let origem: Option<OrigemSessao> = if let Some(mid) = mae_id {
            let oid = if !mae_sessao.trim().is_empty() {
                mae_sessao.trim().to_owned()
            } else {
                mid.to_string()
            };
            let otit = mae_titulo
                .clone()
                .unwrap_or_else(|| format!("Conversa #{mid}"));
            let oslug = (!mae_slug.trim().is_empty()).then(|| mae_slug.trim().to_owned());
            Some(OrigemSessao {
                tipo: "conversa".to_owned(),
                id: oid,
                titulo: otit,
                slug: oslug,
            })
        } else if let Some((oid_num, otit_bruto, osess, oslug_bruto)) = troca_orig {
            let oid = if !osess.trim().is_empty() {
                osess.trim().to_owned()
            } else {
                oid_num.to_string()
            };
            let otit = if !otit_bruto.trim().is_empty() {
                cortar_chars(otit_bruto.trim(), 120, true)
            } else {
                format!("Conversa #{oid_num}")
            };
            let oslug = (!oslug_bruto.trim().is_empty()).then(|| oslug_bruto.trim().to_owned());
            Some(OrigemSessao {
                tipo: "conversa".to_owned(),
                id: oid,
                titulo: otit,
                slug: oslug,
            })
        } else if !c_origem_app.trim().is_empty() {
            let slug_app = c_origem_app.trim().to_owned();
            Some(OrigemSessao {
                tipo: "app".to_owned(),
                id: slug_app.clone(),
                titulo: slug_app,
                slug: slug_func_opt,
            })
        } else if ag_rotina_id.is_some() || it_origem == "rotina" || sess_orig == "rotina" {
            let oid = ag_rotina_id
                .or(it_id)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "rotina".to_owned());
            let fonte_tit = if !ag_rotina_texto.trim().is_empty() {
                ag_rotina_texto.trim()
            } else if !it_texto.trim().is_empty() {
                it_texto.trim()
            } else {
                "Rotina"
            };
            Some(OrigemSessao {
                tipo: "rotina".to_owned(),
                id: oid,
                titulo: cortar_chars(fonte_tit, 120, true),
                slug: slug_func_opt,
            })
        } else if it_autoridade == "app" || sess_orig == "aplicativo" {
            let oid = it_id
                .map(|v| v.to_string())
                .unwrap_or_else(|| "app".to_owned());
            let fonte_tit = if !it_quem.trim().is_empty() {
                it_quem.trim()
            } else if !it_texto.trim().is_empty() {
                it_texto.trim()
            } else {
                "Aplicativo"
            };
            Some(OrigemSessao {
                tipo: "app".to_owned(),
                id: oid,
                titulo: cortar_chars(fonte_tit, 120, true),
                slug: slug_func_opt,
            })
        } else if it_id.is_some() && f_id.is_some() {
            let oid = slug_func_opt
                .clone()
                .or_else(|| f_id.map(|v| v.to_string()))
                .unwrap_or_else(|| "assistente".to_owned());
            let fonte_tit = if !f_nome.trim().is_empty() {
                f_nome.trim()
            } else if !f_cargo.trim().is_empty() {
                f_cargo.trim()
            } else if !f_slug.trim().is_empty() {
                f_slug.trim()
            } else {
                "Assistente"
            };
            Some(OrigemSessao {
                tipo: "assistente".to_owned(),
                id: oid,
                titulo: cortar_chars(fonte_tit, 120, true),
                slug: slug_func_opt,
            })
        } else {
            None
        };

        let esperando = esperas.remove(&sid).unwrap_or_default();
        let modo_herdado_de = modo_herdado_por_sessao.remove(&sid);
        out.insert(
            sid,
            DaConversa {
                orq: json!({
                    // : o número da conversa (para a tela ligar `de_conversa` à sessão).
                    "conversa_id": r.try_get::<i64, _>("c_id").ok(),
                    "situacao": situacao,
                    "resumo": cortar(&texto(r, "resumo")),
                    "espera": espera,
                    "situacao_em": r.try_get::<Option<i64>, _>("situacao_em").ok().flatten(),
                    "situacao_de": texto(r, "situacao_de"),
                    //  P4: de quem esta conversa espera resposta, desde quando.
                    "esperando_resposta": esperando,
                    // Frente B: pendência de aprovação humana + vínculo/origem para a tela.
                    "esperando_ok": esperando_ok,
                    "motivo_espera": motivo_espera,
                    "mae_id": mae_id,
                    "mae_titulo": mae_titulo,
                    "origem": origem,
                    "origem_app": (!c_origem_app.trim().is_empty()).then(|| c_origem_app.trim().to_owned()),
                    "oculta": c_oculta,
                }),
                funcionario,
                modo_herdado_de,
                trocou_por_limite: troca_da_linha(r),
            },
        );
    }
    for (sid, mhd) in modo_herdado_por_sessao {
        out.insert(
            sid,
            DaConversa {
                orq: Value::Null,
                funcionario: Value::Null,
                modo_herdado_de: Some(mhd),
                trocou_por_limite: Value::Null,
            },
        );
    }
    out
}

///  P1 + ajuste 5: a chave (e o `origem_id`) do sino de espera de uma troca.
fn chave_sino_espera(troca: i64) -> String {
    format!("espera-troca-{troca}")
}

///  P1: os sinos de espera no sino central (C6), um por troca (dedupe pela chave da
/// troca). Devolve quantos foram aceitos.
pub async fn emitir_sinos_de_espera(
    n: &crate::nucleo::estado::NucleoDominio,
    sinos: &[nucleo_equipe::empresa::esperas::SinoEspera],
) -> usize {
    let mut aceitos = 0usize;
    for s in sinos {
        let Ok(ident) = n.areas_srv.resolver_identidade_sync(&s.email) else {
            util::registrar("sino de espera: dono da troca sem identidade");
            continue;
        };
        let minutos = (crate::nucleo::estado::agora_ms() - s.desde_ms).max(0) / 60_000;
        let chave = chave_sino_espera(s.troca);
        let req = NovoAvisoC6 {
            destinatario: ident.pessoa_casca,
            area_id: None,
            origem_tipo: "sistema".to_owned(),
            origem_id: chave.clone(),
            categoria_push: "aviso".to_owned(),
            gravidade: GravidadeAviso::Atencao,
            chave_dedupe: chave,
            titulo: format!(
                "Conversa #{} espera resposta de #{} há {minutos} min",
                s.origem, s.destino
            )
            .chars()
            .take(140)
            .collect(),
            detalhe: format!(
                "«{}» · #{} está {}. Os agentes já foram avisados uma vez.",
                s.assunto, s.destino, s.estado_destino
            )
            .chars()
            .take(300)
            .collect(),
            rota_destino: None,
            silencioso: false,
            origem_taxa: None,
            agora_s: util::agora_unix(),
        };
        match n.c6.emitir_aviso(&req, &RedatorSegredos::novo()).await {
            Ok(_) => aceitos += 1,
            Err(e) => util::registrar(&format!("sino de espera não gravado ({})", e.codigo)),
        }
    }
    aceitos
}

///  ajuste 5 + #102844: reconcilia avisos já resolvidos no sino central e conclui conversas
/// `orq_falar` ociosas (>24 h) já devolvidas:
/// - `espera-troca-<id>`: marca como lido quando a troca saiu de `entregue`, tem mais de 7 dias,
///   ou quando a origem já concluiu/arquivou/parou/é legada sem sessão no núcleo (não retira pelo
///   destino estar `parou`/`concluida`/`arquivada`, pois o sino avisa justamente isso);
/// - `duvida-<id>`: marca como lido quando a dúvida saiu de `aberta` (inclui `duvida-fora`,
///   respondidas e descartadas; não toca em `duvida-<id>-falha-<t>`);
/// - `concluida-<id>-*`: marca como lido quando a conversa foi arquivada, concluída pela pessoa
///   ou conferida (`visto_em >= aviso.criado_em * 1000`).
pub async fn retirar_sinos_de_espera(n: &crate::nucleo::estado::NucleoDominio) {
    let pool = n.pool_nucleo();
    let agora_ms = crate::nucleo::estado::agora_ms();
    let agora_s = util::agora_unix();
    let corte_espera =
        agora_ms.saturating_sub(nucleo_equipe::empresa::esperas::MAX_IDADE_ESPERA_MS);

    // 1. Sinos `espera-troca-<id>` cujas trocas fecharam, envelheceram ou envolvem conversa morta/legada.
    let esperas_obsoletas: Vec<(String, String)> = match sqlx::query_as(
        "SELECT a.id, a.destinatario \
           FROM avisos_central a \
           LEFT JOIN trocas t \
             ON substr(a.origem_id, 14) GLOB '[0-9]*' \
            AND substr(a.origem_id, 14) NOT GLOB '*[^0-9]*' \
            AND t.id = CAST(substr(a.origem_id, 14) AS INTEGER) \
           LEFT JOIN conversas co ON co.id = t.origem_conversa_id AND co.email = t.email \
           LEFT JOIN conversas cd ON cd.id = t.destino_conversa_id AND cd.email = t.email \
          WHERE a.origem_tipo = 'sistema' \
            AND a.origem_id LIKE 'espera-troca-%' \
            AND a.lido_em IS NULL \
            AND substr(a.origem_id, 14) GLOB '[0-9]*' \
            AND substr(a.origem_id, 14) NOT GLOB '*[^0-9]*' \
            AND ( \
                t.id IS NULL \
                OR t.estado != 'entregue' \
                OR t.criado_em < ?1 \
                OR co.id IS NULL \
                OR co.estado != 'ativa' \
                OR co.situacao IN ('concluida', 'parada', 'parou') \
                OR cd.id IS NULL \
                OR (co.id < 10000 AND NOT EXISTS (SELECT 1 FROM servico_sessoes ss WHERE ss.sessao_id = co.sessao)) \
                OR (cd.id < 10000 AND cd.sessao IS NOT NULL AND trim(cd.sessao) != '' \
                    AND NOT EXISTS (SELECT 1 FROM servico_sessoes ss WHERE ss.sessao_id = cd.sessao)) \
            ) \
          ORDER BY a.criado_em ASC \
          LIMIT 200",
    )
    .bind(corte_espera)
    .fetch_all(pool)
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("sinos de espera ilegíveis ({e})"));
            Vec::new()
        }
    };
    for (aviso, destinatario) in esperas_obsoletas {
        if let Err(e) = n.c6.marcar_aviso_lido(&destinatario, &aviso, agora_s).await {
            util::registrar(&format!("sino de espera não retirado ({})", e.codigo));
        }
    }

    // 2. Sinos `duvida-<id>` cuja dúvida já não está aberta (inclui `duvida-fora`).
    let duvidas_obsoletas: Vec<(String, String)> = match sqlx::query_as(
        "SELECT a.id, a.destinatario \
           FROM avisos_central a \
           LEFT JOIN duvidas d \
             ON d.id = CAST(substr(a.origem_id, 8) AS INTEGER) \
          WHERE a.origem_tipo = 'sistema' \
            AND a.origem_id LIKE 'duvida-%' \
            AND a.lido_em IS NULL \
            AND substr(a.origem_id, 8) GLOB '[0-9]*' \
            AND substr(a.origem_id, 8) NOT GLOB '*[^0-9]*' \
            AND (d.id IS NULL OR d.estado != 'aberta') \
          ORDER BY a.criado_em ASC \
          LIMIT 200",
    )
    .fetch_all(pool)
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("sinos de dúvida ilegíveis ({e})"));
            Vec::new()
        }
    };
    for (aviso, destinatario) in duvidas_obsoletas {
        if let Err(e) = n.c6.marcar_aviso_lido(&destinatario, &aviso, agora_s).await {
            util::registrar(&format!("sino de dúvida não retirado ({})", e.codigo));
        }
    }

    // 3. Sinos `concluida-<id>-*` cuja conversa já foi arquivada, concluída pela pessoa ou vista.
    let concluidas_obsoletas: Vec<(String, String)> = match sqlx::query_as(
        "SELECT a.id, a.destinatario \
           FROM avisos_central a \
           LEFT JOIN conversas c \
             ON c.id = CAST( \
                 substr( \
                     substr(a.origem_id, 11), \
                     1, \
                     instr(substr(a.origem_id, 11), '-') - 1 \
                 ) AS INTEGER \
             ) \
          WHERE a.origem_tipo = 'sistema' \
            AND a.origem_id LIKE 'concluida-%-%' \
            AND a.lido_em IS NULL \
            AND instr(substr(a.origem_id, 11), '-') > 1 \
            AND substr(substr(a.origem_id, 11), 1, instr(substr(a.origem_id, 11), '-') - 1) GLOB '[0-9]*' \
            AND substr(substr(a.origem_id, 11), 1, instr(substr(a.origem_id, 11), '-') - 1) NOT GLOB '*[^0-9]*' \
            AND ( \
                c.id IS NULL \
                OR c.estado = 'arquivada' \
                OR (c.situacao = 'concluida' AND c.situacao_de = 'pessoa') \
                OR (c.visto_em IS NOT NULL AND c.visto_em >= a.criado_em * 1000) \
            ) \
          ORDER BY a.criado_em ASC \
          LIMIT 200",
    )
    .fetch_all(pool)
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("sinos de conclusão ilegíveis ({e})"));
            Vec::new()
        }
    };
    for (aviso, destinatario) in concluidas_obsoletas {
        if let Err(e) = n.c6.marcar_aviso_lido(&destinatario, &aviso, agora_s).await {
            util::registrar(&format!("sino de conclusão não retirado ({})", e.codigo));
        }
    }

    // 4. Auto-conclusão periódica de conversas `orq_falar` devolvidas e ociosas (>24 h).
    match nucleo_regras::conclusao::auto_concluir_conversas_falar_ociosas(pool, agora_ms).await {
        Ok(concluidas) => {
            for cid in concluidas {
                n.situacao.emitir_da_conversa(cid).await;
            }
        }
        Err(e) => util::registrar(&format!(
            "auto-conclusão periódica orq_falar falhou ({})",
            e.mensagem
        )),
    }
}

/// Computador fora do ar (acesso vencido, ou sem sinal com trabalho na fila): um aviso por queda
/// no sino central, com o caminho da tela que resolve. O aviso sai do sino sozinho quando o
/// computador volta. Devolve quantos avisos novos saíram.
pub async fn avisar_computadores_fora(
    n: &crate::nucleo::estado::NucleoDominio,
    agora_ms: i64,
) -> Result<usize, Recusa> {
    let fora = n.desktop.computadores_fora(agora_ms).await?;
    let agora_s = util::agora_unix();
    let mut novos = 0usize;
    // Um dono com problema não segura o aviso dos outros nem a retirada, logo abaixo.
    let mut falha: Option<Recusa> = None;
    for c in fora.iter().filter(|c| c.avisar) {
        match avisar_computador_fora(n, c, agora_s).await {
            Ok(true) => novos += 1,
            Ok(false) => {}
            Err(e) => falha = Some(e),
        }
    }

    // Quem voltou (ou esvaziou a fila) sai do sino. Pela conta e pelo intervalo de `origem_id`, a
    // busca usa o índice `idx_avisos_dedupe` em vez de varrer o sino inteiro a cada passo.
    let abertos: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT a.id, a.destinatario, a.origem_id \
           FROM auth_contas c CROSS JOIN avisos_central a ON a.destinatario = c.pessoa \
          WHERE a.origem_tipo = 'sistema' AND a.origem_id >= 'pc-' AND a.origem_id < 'pc.' \
            AND a.chave_dedupe != '' AND a.lido_em IS NULL \
            AND (a.origem_id LIKE 'pc-acesso-%' OR a.origem_id LIKE 'pc-fora-%') \
          ORDER BY a.criado_em ASC \
          LIMIT 200",
    )
    .fetch_all(n.pool_nucleo())
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o sino: {e}")))?;
    let vigentes: HashSet<&str> = fora.iter().map(|c| c.chave.as_str()).collect();
    for (aviso, destinatario, chave) in &abertos {
        if !vigentes.contains(chave.as_str())
            && let Err(e) = n.c6.marcar_aviso_lido(destinatario, aviso, agora_s).await
        {
            falha = Some(Recusa::erro_interno(format!(
                "Aviso não retirado do sino ({}).",
                e.codigo
            )));
        }
    }
    match falha {
        Some(e) => Err(e),
        None => Ok(novos),
    }
}

/// `true` quando o aviso desta queda saiu agora; `false` quando já tinha saído (lido ou não) ou
/// quando o dono não tem conta ativa para receber.
async fn avisar_computador_fora(
    n: &crate::nucleo::estado::NucleoDominio,
    c: &ComputadorFora,
    agora_s: i64,
) -> Result<bool, Recusa> {
    let ident = n.areas_srv.resolver_identidade_sync(&c.email)?;
    // O sino só junta repetição do que não foi lido, e por 6 h: sem esta conferência, a mesma
    // queda voltaria a apitar a cada passo depois de lida.
    let ja_avisado = sqlx::query_scalar::<_, i64>(
        "SELECT EXISTS (SELECT 1 FROM avisos_central \
          WHERE destinatario = ?1 AND origem_tipo = 'sistema' AND origem_id = ?2 \
            AND chave_dedupe = ?2 AND chave_dedupe != '')",
    )
    .bind(&ident.pessoa_casca)
    .bind(&c.chave)
    .fetch_one(n.pool_nucleo())
    .await
    .map_err(|e| Recusa::erro_interno(format!("Falha ao ler o sino: {e}")))?;
    if ja_avisado != 0 {
        return Ok(false);
    }
    let req = NovoAvisoC6 {
        destinatario: ident.pessoa_casca,
        area_id: None,
        origem_tipo: "sistema".to_owned(),
        origem_id: c.chave.clone(),
        categoria_push: "aviso".to_owned(),
        gravidade: GravidadeAviso::Atencao,
        chave_dedupe: c.chave.clone(),
        titulo: c.titulo.chars().take(140).collect(),
        detalhe: c.detalhe.chars().take(300).collect(),
        rota_destino: Some(ROTA_COMPUTADORES.to_owned()),
        silencioso: false,
        origem_taxa: None,
        agora_s,
    };
    match n.c6.emitir_aviso(&req, &RedatorSegredos::novo()).await {
        Ok(_) => Ok(true),
        // Situação estável: não vai ao log a cada passo.
        Err(e) if matches!(e.codigo.as_str(), "conta.inativa" | "conta.nao_encontrada") => {
            Ok(false)
        }
        Err(e) => Err(Recusa::erro_interno(format!(
            "Aviso não gravado no sino ({}).",
            e.codigo
        ))),
    }
}

/// `trocou_por_limite` da linha do `LEFT JOIN` (`null` sem troca gravada).
fn troca_da_linha(r: &sqlx::sqlite::SqliteRow) -> Value {
    match r.try_get::<Option<i64>, _>("t_em").ok().flatten() {
        None => Value::Null,
        Some(em) => json!({
            "agente": texto(r, "t_agente"),
            "de_modelo": texto(r, "t_de_modelo"),
            "para_modelo": texto(r, "t_para_modelo"),
            "de_conta": texto(r, "t_de_conta"),
            "para_conta": texto(r, "t_para_conta"),
            "motivo": texto(r, "t_motivo"),
            "detalhe": texto(r, "t_detalhe"),
            "quando": em,
        }),
    }
}

/// Sino da conclusão no sino central (C6): destinatário é a `pessoa_casca` do e-mail da
/// conversa; dedupe pela `chave` do domínio (`concluida-<id>-<gatilho>`).
pub struct SinoC6 {
    pub c6: Arc<RepositorioC6>,
    pub areas: Arc<crate::areas::ServicoAreas>,
}

impl PortaSino for SinoC6 {
    fn avisar<'a>(&'a self, aviso: AvisoSino) -> FutConclusao<'a, ()> {
        Box::pin(async move {
            let Ok(ident) = self.areas.resolver_identidade_sync(&aviso.email) else {
                util::registrar("sino da conclusão: dono da conversa sem identidade");
                return;
            };
            let chave: String = aviso.chave.chars().take(128).collect();
            let req = NovoAvisoC6 {
                destinatario: ident.pessoa_casca,
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: chave.clone(),
                categoria_push: "aviso".to_owned(),
                gravidade: if aviso.grave {
                    GravidadeAviso::Atencao
                } else {
                    GravidadeAviso::Info
                },
                chave_dedupe: chave,
                titulo: aviso.texto.chars().take(140).collect(),
                detalhe: aviso.detalhe.chars().take(300).collect(),
                rota_destino: Some(aviso.caminho).filter(|c| !c.is_empty()),
                silencioso: false,
                origem_taxa: None,
                agora_s: util::agora_unix(),
            };
            // Deduplicado ou limitado por taxa (`Ok`) não é falha; só o erro vai ao log.
            if let Err(e) = self.c6.emitir_aviso(&req, &RedatorSegredos::novo()).await {
                util::registrar(&format!("sino da conclusão não gravado ({})", e.codigo));
            }
        })
    }
}

#[cfg(test)]
mod testes_motivo_espera {
    use super::classificar_esperando_ok;
    use std::collections::HashSet;

    /// Leo: conversa com dúvida aberta espera a resposta dela ("duvida"), não uma
    /// "aprovação" que a sessão não mostra; entrega pronta segue mandando ("subir").
    #[test]
    fn duvida_aberta_da_o_motivo_duvida() {
        let slugs = HashSet::new();
        assert_eq!(
            classificar_esperando_ok("ativa", "concluida", "", "", true, false, &slugs),
            (true, Some("duvida"))
        );
        assert_eq!(
            classificar_esperando_ok(
                "ativa",
                "esperando",
                "publicar o post",
                "",
                true,
                false,
                &slugs
            ),
            (true, Some("duvida"))
        );
        assert_eq!(
            classificar_esperando_ok("ativa", "esperando", "", "", true, true, &slugs),
            (true, Some("subir"))
        );
        assert_eq!(
            classificar_esperando_ok("ativa", "esperando", "teu ok", "", false, false, &slugs),
            (true, Some("aprovacao"))
        );
        assert_eq!(
            classificar_esperando_ok("arquivada", "esperando", "", "", true, false, &slugs),
            (false, None)
        );
        // Agendamentos / monitoramento sem ação humana não poluem "Esperando teu ok · Aprovação".
        assert_eq!(
            classificar_esperando_ok(
                "ativa",
                "esperando",
                "Agendado #102320, terça 29/12 10h30",
                "",
                false,
                false,
                &slugs
            ),
            (false, None)
        );
        assert_eq!(
            classificar_esperando_ok(
                "ativa",
                "esperando",
                "Leitura de 7 dias, agendada para 02/01 (lembrete #102175). Nada depende do Leo.",
                "",
                false,
                false,
                &slugs
            ),
            (false, None)
        );
        assert_eq!(
            classificar_esperando_ok(
                "ativa",
                "esperando",
                "O site refazer o catálogo inteiro. Confiro às 14:00Z.",
                "",
                false,
                false,
                &slugs
            ),
            (false, None)
        );
        // Mas quando pede ação humana real junto com lembrete, continua esperando ok.
        assert_eq!(
            classificar_esperando_ok(
                "ativa",
                "esperando",
                "Confirmar host key da vps-us2 em Servidores. Lembrete #102406 p/ 29/12.",
                "",
                false,
                false,
                &slugs
            ),
            (true, Some("aprovacao"))
        );
    }

    #[test]
    fn esperando_ok_reconcilia_entrega_no_ar_em_andamento_e_envio_humano() {
        use super::{ContextoEsperaOk, classificar_esperando_ok_com_estado};
        let slugs = HashSet::new();

        // 1) Entrega já foi `no_ar`/`retirada` após `situacao_em`: não fica mais em Esperando teu ok.
        assert_eq!(
            classificar_esperando_ok_com_estado(
                "ativa",
                "esperando",
                "Aprovação/subida da entrega #2765 na aba Subir",
                "",
                false,
                false,
                ContextoEsperaOk {
                    entrega_encerrada_pos_situacao: true,
                    ..ContextoEsperaOk::default()
                },
                &slugs,
            ),
            (false, None, Some("concluida"))
        );

        // 2) Entrega já aprovada/subindo: deixa de esperar ok da pessoa e vai para trabalhando.
        assert_eq!(
            classificar_esperando_ok_com_estado(
                "ativa",
                "esperando",
                "Subida via @release da entrega #2767",
                "{\"texto\":\"subir\"}",
                false,
                false,
                ContextoEsperaOk {
                    tem_entrega_em_andamento: true,
                    ..ContextoEsperaOk::default()
                },
                &slugs,
            ),
            (false, None, Some("trabalhando"))
        );

        // 3) Pessoa já respondeu depois de `situacao_em` (sem dúvida aberta nem entrega pronta).
        assert_eq!(
            classificar_esperando_ok_com_estado(
                "ativa",
                "esperando",
                "Posso publicar essa alteração?",
                "",
                false,
                false,
                ContextoEsperaOk {
                    pessoa_respondeu_pos_situacao: true,
                    ..ContextoEsperaOk::default()
                },
                &slugs,
            ),
            (false, None, Some("trabalhando"))
        );

        // 4) Com entrega `pronta` ainda aberta, continua `esperando_ok: true` ("subir").
        assert_eq!(
            classificar_esperando_ok_com_estado(
                "ativa",
                "esperando",
                "Aprovar entrega #2761 na aba Subir",
                "",
                false,
                true,
                ContextoEsperaOk {
                    pessoa_respondeu_pos_situacao: true,
                    ..ContextoEsperaOk::default()
                },
                &slugs,
            ),
            (true, Some("subir"), None)
        );

        // 5) Espera que não é sobre subida não é limpa por entrega antiga encerrada.
        assert_eq!(
            classificar_esperando_ok_com_estado(
                "ativa",
                "esperando",
                "Salvar TG_ADS_TOKEN no cofre",
                "",
                false,
                false,
                ContextoEsperaOk {
                    entrega_encerrada_pos_situacao: true,
                    ..ContextoEsperaOk::default()
                },
                &slugs,
            ),
            (true, Some("aprovacao"), None)
        );
    }

    #[test]
    fn erro_motor_e_reconciliacao_de_turno_preso() {
        use super::{
            erro_motor_derruba_turno, sessao_interrompida_por_queda, sessao_sem_turno_ativo,
        };
        use serde_json::json;

        assert!(erro_motor_derruba_turno("sessao.interrompida_por_reinicio"));
        assert!(erro_motor_derruba_turno("agente.morreu"));
        assert!(erro_motor_derruba_turno("agente.falhou_ao_iniciar"));
        assert!(erro_motor_derruba_turno("sessao.memoria_estourada"));
        assert!(!erro_motor_derruba_turno("agente.opcao_indisponivel"));
        assert!(!erro_motor_derruba_turno("fila.cheia"));

        assert!(sessao_sem_turno_ativo(
            &json!({ "estado": "erro", "turno": "t-1" })
        ));
        assert!(sessao_sem_turno_ativo(
            &json!({ "estado": "dormindo", "turno": "t-1" })
        ));
        assert!(sessao_sem_turno_ativo(
            &json!({ "estado": "rodando", "turno": null })
        ));
        assert!(!sessao_sem_turno_ativo(
            &json!({ "estado": "rodando", "turno": "t-1" })
        ));
        assert!(!sessao_sem_turno_ativo(
            &json!({ "estado": "esperando_permissao", "turno": "t-1" })
        ));

        assert!(sessao_interrompida_por_queda(&json!({ "estado": "erro" })));
        assert!(sessao_interrompida_por_queda(
            &json!({ "estado": "dormindo", "interrompida": true })
        ));
        assert!(sessao_interrompida_por_queda(
            &json!({ "estado": "dormindo", "motivo": "reinicio_do_motor" })
        ));
        assert!(sessao_interrompida_por_queda(
            &json!({ "estado": "livre", "fila": { "parada": true, "parada_por": "queda" } })
        ));
        assert!(!sessao_interrompida_por_queda(
            &json!({ "estado": "livre", "interrompida": false })
        ));
    }
}
