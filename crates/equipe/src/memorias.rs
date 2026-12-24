//! Motor de memórias duradouras sobre o split SQLite (`nucleo.db` + `busca.db` FTS5).
//!
//! - Validação estrita (escopo, tipo — incluindo `'metodo'` e rejeitando `'decisao'` [D29] — e tamanhos).
//! - Busca FTS5 em `busca.db` (`memorias_fts`, `unicode61 remove_diacritics 2`) sincronizada em toda
//!   escrita/edição/resolução de disputa e 100% reconstruível via `nucleo_fundacao::esquema::reconstruir_busca`.
//! - Proteção de regra humana verificada (`em_disputa`) com aviso de sino.
//! - Aprendizado pós-turno (`registrar_aprendizado_pos_turno`) passando pelo caminho unificado de
//!   `salvar_memoria` (corrige bug `empresa.ts:2667`).
//! - Área no domínio (A-3a): toda memória tem `area_id` (migração 054). As funções `*_na_area`
//!   recebem o chamador e recusam fora da área, com a regra única de
//!   `nucleo_arquivos_eventos::drive` (a mesma do C5/C3); deduplicação e disputa só olham a mesma
//!   área. As funções sem área são invólucros de rotina interna (PONTO DE LIGAÇÃO A-3b).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nucleo_arquivos_eventos::drive::{
    AreasLegiveis, ChamadorArea, area_padrao_pool, areas_legiveis_pool, autorizar_area_pool,
    autorizar_objeto_pool,
};
use nucleo_arquivos_eventos::texto::{cortar_chars, sem_acento_minusculo};
use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::tx::tx_imediata;

pub const ESCOPOS_MEMORIA: &[&str] = &["global", "startup", "setor", "funcionario"];
pub const TIPOS_MEMORIA: &[&str] = &["regra", "preferencia", "fato", "metodo", "licao"];
pub const CONFIANCAS_MEMORIA: &[&str] = &["verificada", "aprendida", "externa"];
pub const ACOES_DISPUTA: &[&str] = &["aceitar_nova", "manter_antiga", "arquivar", "confirmar"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Memoria {
    pub id: i64,
    pub escopo: String,
    pub escopo_id: String,
    pub tipo: String,
    pub titulo: String,
    pub conteudo: String,
    pub confianca: String,
    pub estado: String,
    pub conflita_com: Option<i64>,
    pub fonte_conversa_id: Option<i64>,
    pub quote_humano: String,
    pub usos: i64,
    pub acertos: i64,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaSalvarMemoria {
    pub escopo: String,
    pub escopo_id: String,
    pub tipo: String,
    pub titulo: String,
    pub conteudo: String,
    pub confianca: Option<String>,
    pub quote_humano: String,
}

impl Default for EntradaSalvarMemoria {
    fn default() -> Self {
        Self {
            escopo: "global".to_owned(),
            escopo_id: String::new(),
            tipo: "fato".to_owned(),
            titulo: String::new(),
            conteudo: String::new(),
            confianca: None,
            quote_humano: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FiltroBuscaMemoria {
    pub consulta: String,
    pub escopo: String,
    pub escopo_id: String,
    pub incluir_disputas: bool,
    pub limite: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoSalvarMemoria {
    pub id: i64,
    pub estado: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflita_com: Option<i64>,
    #[serde(default)]
    pub atualizada: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvisoSinoMemoria {
    pub email: String,
    pub texto: String,
    pub detalhe: String,
    pub grave: bool,
    pub caminho: String,
    pub chave: String,
}

pub type CallbackSinoMemoria = Arc<dyn Fn(AvisoSinoMemoria) + Send + Sync>;

/// Monta a expressão MATCH FTS5 para memórias (termos alfanuméricos ≥ 2 chars, máx. 8, `"w"* OR`).
pub fn montar_consulta_fts_memoria(consulta: &str) -> String {
    let mut termos = Vec::new();
    let mut atual = String::new();
    for ch in consulta.chars() {
        if ch.is_alphanumeric() {
            atual.push(ch);
        } else if !atual.is_empty() {
            if atual.chars().count() >= 2 {
                termos.push(std::mem::take(&mut atual));
            } else {
                atual.clear();
            }
        }
    }
    if atual.chars().count() >= 2 {
        termos.push(atual);
    }
    termos.truncate(8);
    if termos.is_empty() {
        return String::new();
    }
    termos
        .into_iter()
        .map(|w| format!("\"{}\"*", w.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn validar_entrada_memoria(e: &EntradaSalvarMemoria) -> Result<(), Recusa> {
    if !ESCOPOS_MEMORIA.contains(&e.escopo.as_str()) {
        return Err(Recusa::entrada_invalida(format!(
            "Escopo de memória inválido: \"{}\".",
            e.escopo
        )));
    }
    if e.escopo_id.trim().chars().count() > 80 {
        return Err(Recusa::entrada_invalida(
            "escopo_id excede o limite de 80 caracteres.",
        ));
    }
    if !TIPOS_MEMORIA.contains(&e.tipo.as_str()) {
        return Err(Recusa::entrada_invalida(format!(
            "Tipo de memória inválido: \"{}\" (use regra, preferencia, fato, metodo ou licao).",
            e.tipo
        )));
    }
    let tit_len = e.titulo.trim().chars().count();
    if !(2..=160).contains(&tit_len) {
        return Err(Recusa::entrada_invalida(
            "Título da memória deve ter entre 2 e 160 caracteres.",
        ));
    }
    let cont_len = e.conteudo.trim().chars().count();
    if !(2..=4000).contains(&cont_len) {
        return Err(Recusa::entrada_invalida(
            "Conteúdo da memória deve ter entre 2 e 4000 caracteres.",
        ));
    }
    if let Some(ref c) = e.confianca
        && !CONFIANCAS_MEMORIA.contains(&c.as_str())
    {
        return Err(Recusa::entrada_invalida(format!(
            "Confiança de memória inválida: \"{c}\"."
        )));
    }
    if e.quote_humano.trim().chars().count() > 1000 {
        return Err(Recusa::entrada_invalida(
            "quote_humano excede o limite de 1000 caracteres.",
        ));
    }
    Ok(())
}

pub(crate) fn linha_memoria(r: &sqlx::sqlite::SqliteRow) -> Result<Memoria, Recusa> {
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    Ok(Memoria {
        id: r.try_get("id").map_err(e)?,
        escopo: r.try_get("escopo").map_err(e)?,
        escopo_id: r.try_get("escopo_id").map_err(e)?,
        tipo: r.try_get("tipo").map_err(e)?,
        titulo: r.try_get("titulo").map_err(e)?,
        conteudo: r.try_get("conteudo").map_err(e)?,
        confianca: r.try_get("confianca").map_err(e)?,
        estado: r.try_get("estado").map_err(e)?,
        conflita_com: r.try_get("conflita_com").map_err(e)?,
        fonte_conversa_id: r.try_get("fonte_conversa_id").map_err(e)?,
        quote_humano: r.try_get("quote_humano").map_err(e)?,
        usos: r.try_get("usos").map_err(e)?,
        acertos: r.try_get("acertos").map_err(e)?,
        criado_em: r.try_get("criado_em").map_err(e)?,
        atualizado_em: r.try_get("atualizado_em").map_err(e)?,
    })
}

pub async fn sincronizar_fts_memoria(pool_busca: &SqlitePool, m: &Memoria) -> Result<(), Recusa> {
    tx_imediata!(pool_busca, |tx| {
        sqlx::query("DELETE FROM memorias_fts WHERE memoria_id = ?")
            .bind(m.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if m.estado == "ativa" || m.estado == "em_disputa" {
            sqlx::query(
                "INSERT INTO memorias_fts (memoria_id, escopo, escopo_id, titulo, conteudo) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(m.id)
            .bind(&m.escopo)
            .bind(&m.escopo_id)
            .bind(&m.titulo)
            .bind(&m.conteudo)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }
        Ok(())
    })
}

pub async fn remover_fts_memoria(pool_busca: &SqlitePool, id: i64) -> Result<(), Recusa> {
    sqlx::query("DELETE FROM memorias_fts WHERE memoria_id = ?")
        .bind(id)
        .execute(pool_busca)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(())
}

pub async fn buscar_ids_memorias_fts(
    pool_busca: &SqlitePool,
    consulta: &str,
    escopo: &str,
    escopo_id: &str,
    limite: usize,
) -> Vec<i64> {
    let expr = montar_consulta_fts_memoria(consulta);
    if expr.is_empty() {
        return Vec::new();
    }
    let lim = limite.clamp(1, 200) as i64;
    sqlx::query_scalar::<_, i64>(
        "SELECT memoria_id FROM memorias_fts \
         WHERE memorias_fts MATCH ? \
           AND (? = '' OR escopo = ?) \
           AND (? = '' OR escopo_id = ?) \
         ORDER BY bm25(memorias_fts) LIMIT ?",
    )
    .bind(&expr)
    .bind(escopo)
    .bind(escopo)
    .bind(escopo_id)
    .bind(escopo_id)
    .bind(lim)
    .fetch_all(pool_busca)
    .await
    .unwrap_or_default()
}

/// Página da varredura FTS em ordem de `bm25` (fase 1 de [`ServicoMemorias::ids_fts_recortados`]).
const PAGINA_FTS_MEMORIA: i64 = 500;
/// Teto de linhas FTS varridas na fase 1; passou dele, a fase 2 (faixas de ids) dá o resultado
/// exato sem ler todos os ids permitidos de uma vez.
const TETO_VARREDURA_FTS_MEMORIA: i64 = 10_000;
/// Tamanho de cada faixa de ids permitidos na fase 2.
const FAIXA_IDS_MEMORIA: i64 = 2_000;

/// Recorte de uma busca FTS de memórias, aplicado ANTES do `LIMIT` (b).
struct RecorteFts<'a> {
    incluir_disputas: bool,
    escopo: &'a str,
    escopo_id: &'a str,
    /// `true`: `escopo` e `escopo_id` exatos (vazio é valor); `false`: vazio = qualquer.
    escopo_exato: bool,
    /// Lista de áreas legíveis ([`RecorteArea`]).
    todas: bool,
    ids_json: &'a str,
    /// `Some(a)`: só `area_id IS a` (deduplicação do salvar, na mesma área).
    area_exata: Option<Option<&'a str>>,
}

/// Condição de `memorias` para o recorte, com os parâmetros `?1`..`?8` na ordem de
/// [`ligar_recorte`].
const SQL_RECORTE_MEMORIA: &str = "(estado = 'ativa' OR (?1 = 1 AND estado = 'em_disputa')) \
     AND ((?4 = 1 AND escopo = ?2 AND escopo_id = ?3) \
          OR (?4 = 0 AND (?2 = '' OR escopo = ?2) AND (?3 = '' OR escopo_id = ?3))) \
     AND (?5 = 1 OR area_id IN (SELECT value FROM json_each(?6))) \
     AND (?7 = 0 OR area_id IS ?8)";

fn ligar_recorte<'q, O>(
    q: sqlx::query::QueryScalar<'q, sqlx::Sqlite, O, sqlx::sqlite::SqliteArguments<'q>>,
    r: &'q RecorteFts<'q>,
) -> sqlx::query::QueryScalar<'q, sqlx::Sqlite, O, sqlx::sqlite::SqliteArguments<'q>> {
    q.bind(r.incluir_disputas)
        .bind(r.escopo)
        .bind(r.escopo_id)
        .bind(r.escopo_exato)
        .bind(r.todas)
        .bind(r.ids_json)
        .bind(r.area_exata.is_some())
        .bind(r.area_exata.flatten())
}

/// Recorte por área de uma leitura de memórias: `todas`, ou só `ids` (no SQL, via `json_each`).
struct RecorteArea {
    todas: bool,
    ids: Vec<String>,
    ids_json: String,
}

impl RecorteArea {
    fn de(legiveis: &AreasLegiveis, so: Option<&str>) -> Self {
        let ids: Vec<String> = match (so, legiveis) {
            (Some(a), _) => vec![a.trim().to_owned()],
            (None, AreasLegiveis::Todas) => {
                return Self {
                    todas: true,
                    ids: Vec::new(),
                    ids_json: "[]".to_owned(),
                };
            }
            (None, AreasLegiveis::Lista(l)) => l.iter().cloned().collect(),
        };
        let ids_json = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_owned());
        Self {
            todas: false,
            ids,
            ids_json,
        }
    }

    fn permite(&self, area: Option<&str>) -> bool {
        self.todas || area.is_some_and(|a| self.ids.iter().any(|x| x == a))
    }
}

fn area_da_linha(r: &sqlx::sqlite::SqliteRow) -> Result<Option<String>, Recusa> {
    r.try_get("area_id")
        .map_err(|e: sqlx::Error| Recusa::erro_interno(e.to_string()))
}

const NAO_ACHADA: &str = "Memória não encontrada.";

pub struct ServicoMemorias {
    pool_nucleo: SqlitePool,
    pool_busca: SqlitePool,
    sino: Option<CallbackSinoMemoria>,
    /// Falhas do índice FTS (`busca.db`) que a busca da tela engoliu (Lyber 1214 #18).
    falhas_fts_busca: AtomicU64,
}

/// Falha de [`ServicoMemorias::ids_fts_recortados`]: o índice derivado (`busca.db`) separado
/// do banco principal, para a busca da tela degradar só no primeiro caso.
enum FalhaIdsFts {
    Indice(String),
    Recusa(Recusa),
}

impl From<Recusa> for FalhaIdsFts {
    fn from(r: Recusa) -> Self {
        Self::Recusa(r)
    }
}

impl From<FalhaIdsFts> for Recusa {
    fn from(f: FalhaIdsFts) -> Self {
        match f {
            FalhaIdsFts::Indice(e) => Recusa::erro_interno(format!("índice FTS de memórias: {e}")),
            FalhaIdsFts::Recusa(r) => r,
        }
    }
}

impl ServicoMemorias {
    pub fn novo(
        pool_nucleo: SqlitePool,
        pool_busca: SqlitePool,
        sino: Option<CallbackSinoMemoria>,
    ) -> Self {
        Self {
            pool_nucleo,
            pool_busca,
            sino,
            falhas_fts_busca: AtomicU64::new(0),
        }
    }

    /// Quantas vezes a busca da tela seguiu sem o índice FTS porque ele falhou.
    pub fn falhas_fts_busca(&self) -> u64 {
        self.falhas_fts_busca.load(Ordering::Relaxed)
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo; usado pelo contexto de funcionário e pelas rotas
    /// antigas). Pedido de pessoa usa [`Self::buscar_na_area`].
    pub async fn buscar(&self, filtro: &FiltroBuscaMemoria) -> Result<Vec<Memoria>, Recusa> {
        self.buscar_interno(&RecorteArea::de(&AreasLegiveis::Todas, None), filtro)
            .await
    }

    /// Busca/lista só nas áreas que o chamador lê (ou só em `area`, se dada e legível). Conta sem
    /// área nenhuma é recusada.
    pub async fn buscar_na_area(
        &self,
        ch: &ChamadorArea,
        area: Option<&str>,
        filtro: &FiltroBuscaMemoria,
    ) -> Result<Vec<Memoria>, Recusa> {
        let legiveis = areas_legiveis_pool(&self.pool_nucleo, ch).await?;
        if legiveis.vazia() {
            return Err(Recusa::proibido(
                "Esta conta não tem acesso a nenhuma área: as memórias ficam fechadas.",
            ));
        }
        if let Some(a) = area {
            autorizar_area_pool(&self.pool_nucleo, ch, a, false).await?;
        }
        self.buscar_interno(&RecorteArea::de(&legiveis, area), filtro)
            .await
    }

    /// Ids FTS (melhor `bm25` primeiro, empate pelo id) só entre as memórias do recorte, até
    /// `limite`: o recorte entra antes do corte, então a página vem cheia sempre que há memória
    /// legível que case, e nada de fora conta. `busca.db` não guarda a área (pôr `area_id` na
    /// FTS pede migração do `busca.db`), então:
    /// - fase 1: varre o FTS em páginas de [`PAGINA_FTS_MEMORIA`] na ordem final e filtra cada
    ///   página em `nucleo.db`; para quando enche, quando o FTS acaba ou no teto
    ///   [`TETO_VARREDURA_FTS_MEMORIA`] (o caso comum para na primeira página);
    /// - fase 2 (passou do teto: quem lê pouco entre muitas que casam): percorre os ids
    ///   permitidos em faixas de [`FAIXA_IDS_MEMORIA`] (por id, sem ler todos de uma vez),
    ///   pega o melhor de cada faixa no FTS e junta pelo `bm25`. Mesmo resultado da fase 1.
    async fn ids_fts_recortados(
        &self,
        consulta: &str,
        r: &RecorteFts<'_>,
        limite: usize,
    ) -> Result<Vec<i64>, FalhaIdsFts> {
        let expr = montar_consulta_fts_memoria(consulta);
        if expr.is_empty() {
            return Ok(Vec::new());
        }
        let lim = limite.clamp(1, 200);
        let filtro_fts = "((?2 = 1 AND escopo = ?3 AND escopo_id = ?4) \
             OR (?2 = 0 AND (?3 = '' OR escopo = ?3) AND (?4 = '' OR escopo_id = ?4)))";

        // Fase 1.
        let mut out: Vec<i64> = Vec::with_capacity(lim);
        let mut varridas: i64 = 0;
        loop {
            let pagina: Vec<i64> = sqlx::query_scalar(&format!(
                "SELECT memoria_id FROM memorias_fts WHERE memorias_fts MATCH ?1 AND {filtro_fts} \
                 ORDER BY bm25(memorias_fts), memoria_id LIMIT ?5 OFFSET ?6"
            ))
            .bind(&expr)
            .bind(r.escopo_exato)
            .bind(r.escopo)
            .bind(r.escopo_id)
            .bind(PAGINA_FTS_MEMORIA)
            .bind(varridas)
            .fetch_all(&self.pool_busca)
            .await
            .map_err(|e| FalhaIdsFts::Indice(e.to_string()))?;
            let n = pagina.len() as i64;
            varridas += n;
            if n > 0 {
                let pagina_json =
                    serde_json::to_string(&pagina).unwrap_or_else(|_| "[]".to_owned());
                let sql = format!(
                    "SELECT id FROM memorias WHERE id IN (SELECT value FROM json_each(?9)) \
                     AND {SQL_RECORTE_MEMORIA}"
                );
                let ok: HashSet<i64> = ligar_recorte(sqlx::query_scalar(&sql), r)
                    .bind(&pagina_json)
                    .fetch_all(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
                    .into_iter()
                    .collect();
                for id in pagina {
                    if out.len() >= lim {
                        break;
                    }
                    if ok.contains(&id) && !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
            if out.len() >= lim || n < PAGINA_FTS_MEMORIA {
                return Ok(out);
            }
            if varridas >= TETO_VARREDURA_FTS_MEMORIA {
                break;
            }
        }

        // Fase 2.
        let mut melhores: Vec<(f64, i64)> = Vec::with_capacity(lim * 2);
        let mut depois_de: i64 = i64::MIN;
        loop {
            let sql = format!(
                "SELECT id FROM memorias WHERE id > ?9 AND {SQL_RECORTE_MEMORIA} \
                 ORDER BY id LIMIT ?10"
            );
            let faixa: Vec<i64> = ligar_recorte(sqlx::query_scalar(&sql), r)
                .bind(depois_de)
                .bind(FAIXA_IDS_MEMORIA)
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let Some(&ultimo) = faixa.last() else {
                break;
            };
            depois_de = ultimo;
            let faixa_json = serde_json::to_string(&faixa).unwrap_or_else(|_| "[]".to_owned());
            let achadas: Vec<(i64, f64)> = sqlx::query_as(
                "SELECT memoria_id, bm25(memorias_fts) FROM memorias_fts \
                 WHERE memorias_fts MATCH ?1 AND memoria_id IN (SELECT value FROM json_each(?2)) \
                 ORDER BY bm25(memorias_fts), memoria_id LIMIT ?3",
            )
            .bind(&expr)
            .bind(&faixa_json)
            .bind(lim as i64)
            .fetch_all(&self.pool_busca)
            .await
            .map_err(|e| FalhaIdsFts::Indice(e.to_string()))?;
            melhores.extend(achadas.into_iter().map(|(id, nota)| (nota, id)));
            melhores.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            melhores.dedup_by_key(|x| x.1);
            melhores.truncate(lim);
            if (faixa.len() as i64) < FAIXA_IDS_MEMORIA {
                break;
            }
        }
        Ok(melhores.into_iter().map(|(_, id)| id).collect())
    }

    async fn buscar_interno(
        &self,
        recorte: &RecorteArea,
        filtro: &FiltroBuscaMemoria,
    ) -> Result<Vec<Memoria>, Recusa> {
        let limite = if filtro.limite == 0 {
            20
        } else {
            filtro.limite.min(200)
        };
        let q = filtro.consulta.trim();
        let ids_fts = if q.is_empty() {
            Vec::new()
        } else {
            // Recorte (área, estado, escopo) antes do corte; o FTS só ranqueia entre elas.
            let r = RecorteFts {
                incluir_disputas: filtro.incluir_disputas,
                escopo: &filtro.escopo,
                escopo_id: &filtro.escopo_id,
                escopo_exato: false,
                todas: recorte.todas,
                ids_json: &recorte.ids_json,
                area_exata: None,
            };
            // Índice FTS quebrado não vira 500 na tela: segue sem ele (o filtro por texto
            // abaixo) e registra; decisão da coordenação no Lyber 1214 #18.
            match self
                .ids_fts_recortados(q, &r, limite.saturating_mul(2))
                .await
            {
                Ok(ids) => ids,
                Err(FalhaIdsFts::Indice(e)) => {
                    self.falhas_fts_busca.fetch_add(1, Ordering::Relaxed);
                    eprintln!("memorias: busca seguiu sem o índice FTS: {e}");
                    Vec::new()
                }
                Err(FalhaIdsFts::Recusa(r)) => return Err(r),
            }
        };

        let mut linhas: Vec<Memoria> = if !ids_fts.is_empty() {
            let mut out = Vec::with_capacity(ids_fts.len());
            for id in &ids_fts {
                if let Some(row) = sqlx::query("SELECT * FROM memorias WHERE id = ?")
                    .bind(id)
                    .fetch_optional(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
                {
                    if !recorte.permite(area_da_linha(&row)?.as_deref()) {
                        continue;
                    }
                    let m = linha_memoria(&row)?;
                    let estado_ok = m.estado == "ativa"
                        || (filtro.incluir_disputas && m.estado == "em_disputa");
                    let esc_ok = filtro.escopo.is_empty() || m.escopo == filtro.escopo;
                    let eid_ok = filtro.escopo_id.is_empty() || m.escopo_id == filtro.escopo_id;
                    if estado_ok && esc_ok && eid_ok {
                        out.push(m);
                    }
                }
            }
            out
        } else {
            let lim_sql = if q.is_empty() { limite as i64 } else { 200 };
            let rows = if filtro.incluir_disputas {
                sqlx::query(
                    "SELECT * FROM memorias WHERE estado IN ('ativa', 'em_disputa') \
                     AND (? = '' OR escopo = ?) AND (? = '' OR escopo_id = ?) \
                     AND (? = 1 OR area_id IN (SELECT value FROM json_each(?))) \
                     ORDER BY atualizado_em DESC LIMIT ?",
                )
                .bind(&filtro.escopo)
                .bind(&filtro.escopo)
                .bind(&filtro.escopo_id)
                .bind(&filtro.escopo_id)
                .bind(recorte.todas)
                .bind(&recorte.ids_json)
                .bind(lim_sql)
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
            } else {
                sqlx::query(
                    "SELECT * FROM memorias WHERE estado = 'ativa' \
                     AND (? = '' OR escopo = ?) AND (? = '' OR escopo_id = ?) \
                     AND (? = 1 OR area_id IN (SELECT value FROM json_each(?))) \
                     ORDER BY atualizado_em DESC LIMIT ?",
                )
                .bind(&filtro.escopo)
                .bind(&filtro.escopo)
                .bind(&filtro.escopo_id)
                .bind(&filtro.escopo_id)
                .bind(recorte.todas)
                .bind(&recorte.ids_json)
                .bind(lim_sql)
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
            };
            let mut v = Vec::with_capacity(rows.len());
            for r in &rows {
                v.push(linha_memoria(r)?);
            }
            if !q.is_empty() {
                let q_norm = sem_acento_minusculo(q);
                v.retain(|m| {
                    let hay = sem_acento_minusculo(&format!(
                        "{} {} {}",
                        m.titulo, m.conteudo, m.escopo_id
                    ));
                    hay.contains(&q_norm)
                });
                v.truncate(limite);
            }
            v
        };

        let peso_conf = |c: &str| -> u8 {
            match c {
                "verificada" => 3,
                "aprendida" => 2,
                "externa" => 1,
                _ => 0,
            }
        };
        let rank_fts: HashMap<i64, usize> =
            ids_fts.iter().enumerate().map(|(i, &id)| (id, i)).collect();

        linhas.sort_by(|a, b| {
            peso_conf(&b.confianca)
                .cmp(&peso_conf(&a.confianca))
                .then_with(|| {
                    rank_fts
                        .get(&a.id)
                        .copied()
                        .unwrap_or(999)
                        .cmp(&rank_fts.get(&b.id).copied().unwrap_or(999))
                })
                .then_with(|| b.atualizado_em.cmp(&a.atualizado_em))
        });
        linhas.truncate(limite);
        Ok(linhas)
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (rotina interna); grava na área padrão (ou sem área, se
    /// ainda não há nenhuma). Pedido de pessoa usa [`Self::salvar_na_area`].
    pub async fn salvar(
        &self,
        email: &str,
        via: &str,
        entrada: &EntradaSalvarMemoria,
        fonte_conversa_id: Option<i64>,
        agora_ms: i64,
    ) -> Result<ResultadoSalvarMemoria, Recusa> {
        validar_entrada_memoria(entrada)?;
        let area = area_padrao_pool(&self.pool_nucleo).await?;
        self.salvar_interno(
            area.as_deref(),
            email,
            via,
            entrada,
            fonte_conversa_id,
            agora_ms,
        )
        .await
    }

    /// Salva na área `area_id`, que o chamador tem de poder escrever. Deduplicação e disputa contra
    /// regra verificada só olham memórias da mesma área.
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_na_area(
        &self,
        ch: &ChamadorArea,
        area_id: &str,
        email: &str,
        via: &str,
        entrada: &EntradaSalvarMemoria,
        fonte_conversa_id: Option<i64>,
        agora_ms: i64,
    ) -> Result<ResultadoSalvarMemoria, Recusa> {
        validar_entrada_memoria(entrada)?;
        autorizar_area_pool(&self.pool_nucleo, ch, area_id, true).await?;
        self.salvar_interno(
            Some(area_id.trim()),
            email,
            via,
            entrada,
            fonte_conversa_id,
            agora_ms,
        )
        .await
    }

    async fn salvar_interno(
        &self,
        area: Option<&str>,
        email: &str,
        via: &str,
        entrada: &EntradaSalvarMemoria,
        fonte_conversa_id: Option<i64>,
        agora_ms: i64,
    ) -> Result<ResultadoSalvarMemoria, Recusa> {
        validar_entrada_memoria(entrada)?;
        let escopo = entrada.escopo.trim().to_owned();
        let escopo_id = entrada.escopo_id.trim().to_owned();
        let tipo = entrada.tipo.trim().to_owned();
        let titulo = entrada.titulo.trim().to_owned();
        let conteudo = entrada.conteudo.trim().to_owned();
        let quote_humano = entrada.quote_humano.trim().to_owned();

        let confianca = if via == "tela" {
            entrada
                .confianca
                .as_deref()
                .unwrap_or("verificada")
                .to_owned()
        } else {
            match entrada.confianca.as_deref() {
                Some("verificada") | None => "aprendida".to_owned(),
                Some(outra) => outra.to_owned(),
            }
        };

        // Top 6 vizinhas FTS em busca.db entre as ativas do mesmo (escopo, escopo_id) E da mesma
        // área: o recorte vem antes do LIMIT (b), senão memórias parecidas de outra área
        // tomavam as 6 vagas e a duplicata da mesma área passava.
        let r = RecorteFts {
            incluir_disputas: false,
            escopo: &escopo,
            escopo_id: &escopo_id,
            escopo_exato: true,
            todas: true,
            ids_json: "[]",
            area_exata: Some(area),
        };
        // Sem o índice não dá para achar as vizinhas: recusar em vez de nascer duplicata
        // (Lyber 1214 #18).
        let ids_fts = self
            .ids_fts_recortados(&format!("{titulo} {conteudo}"), &r, 6)
            .await
            .map_err(Recusa::from)?;

        let (mem_fts, resultado, disputa_titulo) = tx_imediata!(&self.pool_nucleo, |tx| {
            let mut vizinhas = Vec::new();
            for id in &ids_fts {
                if let Some(row) = sqlx::query(
                    "SELECT * FROM memorias WHERE id = ? AND escopo = ? AND escopo_id = ? AND estado = 'ativa' \
                     AND area_id IS ?",
                )
                .bind(id)
                .bind(&escopo)
                .bind(&escopo_id)
                .bind(area)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                {
                    vizinhas.push(linha_memoria(&row)?);
                }
            }

            // Fallback de segurança caso FTS esteja vazio/desatualizado: confere título idêntico no mesmo escopo
            if vizinhas.is_empty() {
                let rows_mesmo = sqlx::query(
                    "SELECT * FROM memorias WHERE escopo = ? AND escopo_id = ? AND estado = 'ativa' \
                     AND area_id IS ? ORDER BY atualizado_em DESC LIMIT 50",
                )
                .bind(&escopo)
                .bind(&escopo_id)
                .bind(area)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let tit_low = titulo.to_lowercase();
                for r in &rows_mesmo {
                    let m = linha_memoria(r)?;
                    if m.titulo.to_lowercase() == tit_low {
                        vizinhas.push(m);
                    }
                }
            }

            let mesma_verificada = if via != "tela" {
                vizinhas
                    .iter()
                    .find(|v| v.confianca == "verificada" && v.tipo == tipo)
                    .cloned()
            } else {
                None
            };

            if let Some(verif) = mesma_verificada {
                let row = sqlx::query(
                    "INSERT INTO memorias \
                     (area_id, escopo, escopo_id, tipo, titulo, conteudo, confianca, estado, conflita_com, fonte_conversa_id, quote_humano, criado_em, atualizado_em) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, 'em_disputa', ?, ?, ?, ?, ?) RETURNING *",
                )
                .bind(area)
                .bind(&escopo)
                .bind(&escopo_id)
                .bind(&tipo)
                .bind(&titulo)
                .bind(&conteudo)
                .bind(&confianca)
                .bind(verif.id)
                .bind(fonte_conversa_id)
                .bind(&quote_humano)
                .bind(agora_ms)
                .bind(agora_ms)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let nova = linha_memoria(&row)?;
                let res = ResultadoSalvarMemoria {
                    id: nova.id,
                    estado: "em_disputa".to_owned(),
                    conflita_com: Some(verif.id),
                    atualizada: false,
                };
                return Ok((nova, res, Some(verif.titulo)));
            }

            let tit_low = titulo.to_lowercase();
            let igual = vizinhas
                .iter()
                .find(|v| {
                    v.titulo.to_lowercase() == tit_low
                        && (via == "tela" || v.confianca != "verificada")
                })
                .cloned();

            if let Some(mut ig) = igual {
                let novo_quote = if quote_humano.is_empty() {
                    ig.quote_humano.clone()
                } else {
                    quote_humano.clone()
                };
                sqlx::query(
                    "UPDATE memorias SET conteudo = ?, confianca = ?, quote_humano = ?, atualizado_em = ? WHERE id = ?",
                )
                .bind(&conteudo)
                .bind(&confianca)
                .bind(&novo_quote)
                .bind(agora_ms)
                .bind(ig.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                ig.conteudo = conteudo.clone();
                ig.confianca = confianca.clone();
                ig.quote_humano = novo_quote;
                ig.atualizado_em = agora_ms;
                let res = ResultadoSalvarMemoria {
                    id: ig.id,
                    estado: "ativa".to_owned(),
                    conflita_com: None,
                    atualizada: true,
                };
                return Ok((ig, res, None));
            }

            let row = sqlx::query(
                "INSERT INTO memorias \
                 (area_id, escopo, escopo_id, tipo, titulo, conteudo, confianca, estado, fonte_conversa_id, quote_humano, criado_em, atualizado_em) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'ativa', ?, ?, ?, ?) RETURNING *",
            )
            .bind(area)
            .bind(&escopo)
            .bind(&escopo_id)
            .bind(&tipo)
            .bind(&titulo)
            .bind(&conteudo)
            .bind(&confianca)
            .bind(fonte_conversa_id)
            .bind(&quote_humano)
            .bind(agora_ms)
            .bind(agora_ms)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let nova = linha_memoria(&row)?;
            let res = ResultadoSalvarMemoria {
                id: nova.id,
                estado: "ativa".to_owned(),
                conflita_com: None,
                atualizada: false,
            };
            Ok((nova, res, None))
        })?;
        sincronizar_fts_memoria(&self.pool_busca, &mem_fts).await?;
        if let Some(verif_titulo) = disputa_titulo
            && let Some(ref sino) = self.sino
        {
            sino(AvisoSinoMemoria {
                email: email.to_owned(),
                texto: format!("Memória em disputa: {}", cortar_chars(&titulo, 70, true)),
                detalhe: format!(
                    "Conflita com regra verificada \"{}\". Revise na aba Memória.",
                    cortar_chars(&verif_titulo, 80, true)
                ),
                grave: true,
                caminho: "/#memoria".to_owned(),
                chave: format!("mem-disputa-{}", resultado.id),
            });
        }
        Ok(resultado)
    }

    /// Registra aprendizado pós-turno passando obrigatoriamente pelo caminho unificado de `salvar`
    /// (detecção de disputa contra regra verificada + deduplicação + sincronização `memorias_fts`).
    /// Corrige a lacuna `empresa.ts:2667` da auditoria.
    ///
    /// PONTO DE LIGAÇÃO (A-3b): grava na área padrão; quem tem a área da conversa usa
    /// [`Self::registrar_aprendizado_pos_turno_na_area`].
    #[allow(clippy::too_many_arguments)]
    pub async fn registrar_aprendizado_pos_turno(
        &self,
        email: &str,
        tipo_julgado: &str,
        funcionario_slug: Option<&str>,
        titulo_conversa: &str,
        texto_final: &str,
        fonte_conversa_id: i64,
        agora_ms: i64,
    ) -> Result<Option<ResultadoSalvarMemoria>, Recusa> {
        let area = area_padrao_pool(&self.pool_nucleo).await?;
        self.aprendizado_interno(
            area.as_deref(),
            email,
            tipo_julgado,
            funcionario_slug,
            titulo_conversa,
            texto_final,
            fonte_conversa_id,
            agora_ms,
        )
        .await
    }

    /// Aprendizado pós-turno gravado na área da conversa (`area_id`, que tem de existir e estar
    /// ativa). Rotina interna: não há pessoa a autorizar, só a área a conferir.
    #[allow(clippy::too_many_arguments)]
    pub async fn registrar_aprendizado_pos_turno_na_area(
        &self,
        area_id: &str,
        email: &str,
        tipo_julgado: &str,
        funcionario_slug: Option<&str>,
        titulo_conversa: &str,
        texto_final: &str,
        fonte_conversa_id: i64,
        agora_ms: i64,
    ) -> Result<Option<ResultadoSalvarMemoria>, Recusa> {
        autorizar_area_pool(&self.pool_nucleo, &ChamadorArea::Sistema, area_id, true).await?;
        self.aprendizado_interno(
            Some(area_id.trim()),
            email,
            tipo_julgado,
            funcionario_slug,
            titulo_conversa,
            texto_final,
            fonte_conversa_id,
            agora_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn aprendizado_interno(
        &self,
        area: Option<&str>,
        email: &str,
        tipo_julgado: &str,
        funcionario_slug: Option<&str>,
        titulo_conversa: &str,
        texto_final: &str,
        fonte_conversa_id: i64,
        agora_ms: i64,
    ) -> Result<Option<ResultadoSalvarMemoria>, Recusa> {
        if texto_final.chars().count() < 120 {
            return Ok(None);
        }
        let tipo_norm = match tipo_julgado.trim() {
            "nenhum" | "" => return Ok(None),
            "correcao" => "licao",
            outro if TIPOS_MEMORIA.contains(&outro) => outro,
            _ => return Ok(None),
        };
        let (escopo, escopo_id) = match funcionario_slug.map(str::trim).filter(|s| !s.is_empty()) {
            Some(slug) => ("funcionario".to_owned(), slug.to_owned()),
            None => ("global".to_owned(), String::new()),
        };
        let base_tit = if titulo_conversa.trim().is_empty() {
            "Aprendizado"
        } else {
            titulo_conversa.trim()
        };
        let titulo_cru = if escopo_id.is_empty() {
            base_tit.to_owned()
        } else {
            format!("@{escopo_id}: {base_tit}")
        };
        let entrada = EntradaSalvarMemoria {
            escopo,
            escopo_id,
            tipo: tipo_norm.to_owned(),
            titulo: cortar_chars(&titulo_cru, 140, true),
            conteudo: cortar_chars(texto_final.trim(), 1200, true),
            confianca: Some("aprendida".to_owned()),
            quote_humano: String::new(),
        };
        let res = self
            .salvar_interno(
                area,
                email,
                "pos_turno",
                &entrada,
                Some(fonte_conversa_id),
                agora_ms,
            )
            .await?;
        Ok(Some(res))
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa [`Self::abrir_na_area`].
    pub async fn abrir(&self, id: i64) -> Result<Memoria, Recusa> {
        self.abrir_interno(&ChamadorArea::Sistema, id).await
    }

    /// Abre a memória `id` se o chamador lê a área dela (senão, "não encontrada").
    pub async fn abrir_na_area(&self, ch: &ChamadorArea, id: i64) -> Result<Memoria, Recusa> {
        self.abrir_interno(ch, id).await
    }

    /// Área gravada na memória `id` (`Ok(None)` se a memória não existe; `Some(None)` = sem área).
    async fn area_da_memoria(&self, id: i64) -> Result<Option<Option<String>>, Recusa> {
        sqlx::query_scalar::<_, Option<String>>("SELECT area_id FROM memorias WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))
    }

    async fn autorizar_memoria(
        &self,
        ch: &ChamadorArea,
        id: i64,
        exige_escrita: bool,
    ) -> Result<(), Recusa> {
        if matches!(ch, ChamadorArea::Sistema) {
            return Ok(());
        }
        let Some(area) = self.area_da_memoria(id).await? else {
            return Err(Recusa::nao_encontrado(NAO_ACHADA));
        };
        autorizar_objeto_pool(
            &self.pool_nucleo,
            ch,
            area.as_deref(),
            exige_escrita,
            NAO_ACHADA,
        )
        .await
    }

    async fn abrir_interno(&self, ch: &ChamadorArea, id: i64) -> Result<Memoria, Recusa> {
        self.autorizar_memoria(ch, id, false).await?;
        let mut m = tx_imediata!(&self.pool_nucleo, |tx| {
            let row = sqlx::query("SELECT * FROM memorias WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                .ok_or_else(|| Recusa::nao_encontrado(format!("Memória #{id} não encontrada.")))?;
            let m = linha_memoria(&row)?;
            sqlx::query("UPDATE memorias SET usos = usos + 1 WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(m)
        })?;
        m.usos += 1;
        Ok(m)
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (rotina interna). Pedido de pessoa usa
    /// [`Self::resolver_disputa_na_area`].
    pub async fn resolver_disputa(
        &self,
        id: i64,
        acao: &str,
        agora_ms: i64,
    ) -> Result<Memoria, Recusa> {
        self.resolver_disputa_interno(&ChamadorArea::Sistema, id, acao, agora_ms)
            .await
    }

    /// Resolve a disputa da memória `id` (escrita na área dela). A antiga que ela substitui só é
    /// mexida se é da mesma área.
    pub async fn resolver_disputa_na_area(
        &self,
        ch: &ChamadorArea,
        id: i64,
        acao: &str,
        agora_ms: i64,
    ) -> Result<Memoria, Recusa> {
        self.resolver_disputa_interno(ch, id, acao, agora_ms).await
    }

    async fn resolver_disputa_interno(
        &self,
        ch: &ChamadorArea,
        id: i64,
        acao: &str,
        agora_ms: i64,
    ) -> Result<Memoria, Recusa> {
        if !ACOES_DISPUTA.contains(&acao) {
            return Err(Recusa::entrada_invalida(format!(
                "Ação de disputa inválida: \"{acao}\"."
            )));
        }
        self.autorizar_memoria(ch, id, true).await?;
        let (atualizada, antiga_id, substituiu_antiga) = tx_imediata!(&self.pool_nucleo, |tx| {
            let row = sqlx::query("SELECT * FROM memorias WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
                .ok_or_else(|| Recusa::nao_encontrado("Memória não encontrada."))?;
            let area_m = area_da_linha(&row)?;
            let m = linha_memoria(&row)?;
            let antiga_id = m.conflita_com;

            let mut substituiu_antiga = false;
            match acao {
                "aceitar_nova" => {
                    if let Some(aid) = antiga_id {
                        let res = sqlx::query(
                            "UPDATE memorias SET estado = 'substituida', atualizado_em = ? \
                             WHERE id = ? AND area_id IS ?",
                        )
                        .bind(agora_ms)
                        .bind(aid)
                        .bind(&area_m)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        substituiu_antiga = res.rows_affected() > 0;
                    }
                    sqlx::query(
                        "UPDATE memorias SET estado = 'ativa', confianca = 'verificada', \
                         conflita_com = NULL, atualizado_em = ? WHERE id = ?",
                    )
                    .bind(agora_ms)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                }
                "manter_antiga" | "arquivar" => {
                    sqlx::query(
                        "UPDATE memorias SET estado = 'arquivada', atualizado_em = ? WHERE id = ?",
                    )
                    .bind(agora_ms)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                }
                "confirmar" => {
                    sqlx::query(
                        "UPDATE memorias SET confianca = 'verificada', estado = 'ativa', atualizado_em = ? WHERE id = ?",
                    )
                    .bind(agora_ms)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                }
                _ => unreachable!(),
            }

            let row_pos = sqlx::query("SELECT * FROM memorias WHERE id = ?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let atualizada = linha_memoria(&row_pos)?;
            Ok((atualizada, antiga_id, substituiu_antiga))
        })?;

        if substituiu_antiga && let Some(aid) = antiga_id {
            remover_fts_memoria(&self.pool_busca, aid).await?;
        }
        sincronizar_fts_memoria(&self.pool_busca, &atualizada).await?;
        Ok(atualizada)
    }
}
