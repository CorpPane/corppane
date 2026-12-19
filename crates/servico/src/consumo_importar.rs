//! Importador idempotente do histórico do app Consumo aposentado (`consumo.db`) para o CorpPane
//! (`servico operar consumo importar --de <consumo.db> [--ensaiar]`, Fatia 4).
//!
//! Invariantes:
//! - **só números, nunca texto**: lê apenas contadores numéricos, datas, modelos, ids de sessão e
//!   nomes de conta para casamento; jamais lê `sessoes.titulo`, `sessoes.pasta` ou qualquer texto;
//! - **idempotente**: semanas usam `MAX`, conversas usam upsert determinístico, e totais diários
//!   aplicam apenas o delta positivo em relação a `consumo_importado_diario`;
//! - **casamento de conta**: tenta apelido (exato ou normalizado) e e-mail / `dono_pessoa`; o que
//!   não casar (ou for ambíguo) sai listado no relatório de ensaio e execução.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Row, SqlitePool};

use crate::util;

const PROVEDORES_DIARIO_VALIDOS: &[&str] = &[
    "claude",
    "codex",
    "grok",
    "opencode",
    "antigravity",
    "gemini",
    "deepseek",
];

#[derive(Debug, Clone)]
pub struct OpcoesImportarConsumo {
    pub origem: PathBuf,
    pub pessoa_padrao: String,
    pub ensaiar: bool,
}

#[derive(Debug, Clone)]
pub struct ContaNucleo {
    pub conta_id: String,
    pub provedor: String,
    pub apelido: String,
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub identificacao_mascarada: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoCasamento {
    Casada { conta_id: String, apelido: String },
    NaoCasada { motivo: &'static str },
}

fn normalizar_chave(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '-' || c == '_' { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn email_bate_mascara(email: &str, mascarada: &str) -> bool {
    let e = email.trim().to_ascii_lowercase();
    let m = mascarada.trim().to_ascii_lowercase();
    if e.is_empty() || m.is_empty() {
        return false;
    }
    if e == m {
        return true;
    }
    let (Some((e_loc, e_dom)), Some((m_loc, m_dom))) = (e.split_once('@'), m.split_once('@'))
    else {
        return false;
    };
    if e_dom != m_dom {
        return false;
    }
    let pref = m_loc.trim_end_matches('*');
    !pref.is_empty() && e_loc.starts_with(pref)
}

/// Casa uma conta do `consumo.db` (`provedor`, `conta_legada`, `nome_legado`, `email_pessoa`)
/// contra as contas vigentes do CorpPane, por apelido ou e-mail.
pub fn casar_conta(
    contas: &[ContaNucleo],
    provedor: &str,
    conta_legada: &str,
    nome_legado: Option<&str>,
    email_pessoa: Option<&str>,
) -> ResultadoCasamento {
    let candidatas: Vec<&ContaNucleo> = contas
        .iter()
        .filter(|c| c.provedor.eq_ignore_ascii_case(provedor))
        .collect();
    if candidatas.is_empty() {
        return ResultadoCasamento::NaoCasada {
            motivo: "sem_conta_do_provedor",
        };
    }

    let c_leg = conta_legada.trim();
    let n_leg = nome_legado.map(str::trim).filter(|s| !s.is_empty());

    let mut termos_exatos: Vec<String> = Vec::new();
    if !c_leg.is_empty() && !c_leg.eq_ignore_ascii_case("propria") {
        termos_exatos.push(c_leg.to_ascii_lowercase());
    }
    if let Some(n) = n_leg {
        let low = n.to_ascii_lowercase();
        if !termos_exatos.contains(&low) {
            termos_exatos.push(low);
        }
    }

    // 1. Casamento exato por conta_id ou apelido (case-insensitive).
    let mut hits: Vec<&ContaNucleo> = candidatas
        .iter()
        .copied()
        .filter(|c| {
            let ap = c.apelido.trim().to_ascii_lowercase();
            let cid = c.conta_id.trim().to_ascii_lowercase();
            termos_exatos.iter().any(|t| t == &ap || t == &cid)
        })
        .collect();
    if hits.len() == 1 {
        return ResultadoCasamento::Casada {
            conta_id: hits[0].conta_id.clone(),
            apelido: hits[0].apelido.clone(),
        };
    }
    if hits.len() > 1 {
        return ResultadoCasamento::NaoCasada { motivo: "ambigua" };
    }

    // 2. Casamento por apelido normalizado (ignorando '-' / '_' / espaços extras).
    let termos_norm: Vec<String> = termos_exatos.iter().map(|t| normalizar_chave(t)).collect();
    hits = candidatas
        .iter()
        .copied()
        .filter(|c| {
            let ap_n = normalizar_chave(&c.apelido);
            termos_norm.iter().any(|t| !t.is_empty() && t == &ap_n)
        })
        .collect();
    if hits.len() == 1 {
        return ResultadoCasamento::Casada {
            conta_id: hits[0].conta_id.clone(),
            apelido: hits[0].apelido.clone(),
        };
    }
    if hits.len() > 1 {
        return ResultadoCasamento::NaoCasada { motivo: "ambigua" };
    }

    // 3. Casamento por e-mail (conta_legada, nome_legado ou email_pessoa quando "propria").
    let mut emails: Vec<String> = Vec::new();
    for t in &termos_exatos {
        if t.contains('@') {
            emails.push(t.clone());
        }
    }
    if c_leg.eq_ignore_ascii_case("propria")
        && let Some(em) = email_pessoa.map(str::trim).filter(|s| s.contains('@'))
    {
        emails.push(em.to_ascii_lowercase());
    }
    if !emails.is_empty() {
        hits = candidatas
            .iter()
            .copied()
            .filter(|c| {
                emails.iter().any(|em| {
                    email_bate_mascara(em, &c.identificacao_mascarada)
                        || (c.escopo_conta == "pessoal"
                            && c.dono_pessoa
                                .as_deref()
                                .is_some_and(|d| d.eq_ignore_ascii_case(em)))
                })
            })
            .collect();
        if hits.len() == 1 {
            return ResultadoCasamento::Casada {
                conta_id: hits[0].conta_id.clone(),
                apelido: hits[0].apelido.clone(),
            };
        }
        if hits.len() > 1 {
            return ResultadoCasamento::NaoCasada { motivo: "ambigua" };
        }
    }

    // 4. Fallback para `propria`: única conta pessoal do provedor para aquela pessoa.
    if c_leg.eq_ignore_ascii_case("propria")
        && let Some(em) = email_pessoa
    {
        hits = candidatas
            .iter()
            .copied()
            .filter(|c| {
                c.escopo_conta == "pessoal"
                    && c.dono_pessoa
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(em))
            })
            .collect();
        if hits.len() == 1 {
            return ResultadoCasamento::Casada {
                conta_id: hits[0].conta_id.clone(),
                apelido: hits[0].apelido.clone(),
            };
        }
    }

    ResultadoCasamento::NaoCasada {
        motivo: "sem_correspondencia",
    }
}

fn mapear_provedor(agente_legado: &str) -> String {
    match agente_legado.trim().to_ascii_lowercase().as_str() {
        "claude" => "claude".to_owned(),
        "codex" => "codex".to_owned(),
        "antigravity" => "antigravity".to_owned(),
        "grok" => "grok".to_owned(),
        "gemini" => "gemini".to_owned(),
        "opencode" => "opencode".to_owned(),
        "deepseek" => "deepseek".to_owned(),
        outro => outro.chars().take(32).collect(),
    }
}

fn mapear_origem(origem_raw: Option<&str>, subagente: i64) -> &'static str {
    if subagente != 0 {
        return "subchat";
    }
    match origem_raw
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "rotina" => "rotina",
        "terminal" | "script" => "script",
        "subchat" => "subchat",
        _ => "chat",
    }
}

fn dia_utc_de_s(unix_s: i64) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp(unix_s)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day())
}

async fn abrir_consumo_origem(origem: &Path) -> Result<SqliteConnection, String> {
    if !origem.is_file() {
        return Err(format!("arquivo não encontrado: {}", origem.display()));
    }
    let wal = PathBuf::from(format!("{}-wal", origem.display()));
    let wal_vazio = std::fs::metadata(&wal)
        .map(|m| m.len() == 0)
        .unwrap_or(true);
    let mut opcoes = SqliteConnectOptions::new()
        .filename(origem)
        .read_only(true)
        .create_if_missing(false);
    if wal_vazio {
        opcoes = opcoes.immutable(true);
    }
    SqliteConnection::connect_with(&opcoes)
        .await
        .map_err(|e| format!("abrir {}: {e}", origem.display()))
}

/// Executa a importação idempotente de `consumo.db` para `nucleo.db`.
/// Com `op.ensaiar = true`, faz toda a análise, casamento e contagem sem alterar `nucleo.db`.
pub async fn importar(pool: &SqlitePool, op: &OpcoesImportarConsumo) -> Result<Value, String> {
    let mut src = abrir_consumo_origem(&op.origem).await?;
    let agora = util::agora_unix();

    // 1. Pessoas e contas vigentes do CorpPane.
    let auth_pessoas: Vec<String> = sqlx::query_scalar("SELECT pessoa FROM auth_contas")
        .fetch_all(pool)
        .await
        .map_err(|e| format!("ler auth_contas: {e}"))?;
    let auth_map: HashMap<String, String> = auth_pessoas
        .into_iter()
        .map(|p| (p.to_ascii_lowercase(), p))
        .collect();

    let contas_rows = sqlx::query(
        "SELECT conta_id, provedor, apelido, escopo_conta, dono_pessoa, identificacao_mascarada \
           FROM agentes_contas \
          WHERE ciclo = 'vigente'",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("ler agentes_contas: {e}"))?;
    let mut contas_nucleo = Vec::with_capacity(contas_rows.len());
    for r in contas_rows {
        contas_nucleo.push(ContaNucleo {
            conta_id: r.try_get("conta_id").unwrap_or_default(),
            provedor: r.try_get("provedor").unwrap_or_default(),
            apelido: r.try_get("apelido").unwrap_or_default(),
            escopo_conta: r.try_get("escopo_conta").unwrap_or_default(),
            dono_pessoa: r.try_get("dono_pessoa").ok().flatten(),
            identificacao_mascarada: r.try_get("identificacao_mascarada").unwrap_or_default(),
        });
    }

    // 2. Mapeia `usuario` Linux -> `pessoa` do CorpPane via tabela `pessoas` do `consumo.db`.
    let pessoas_src = sqlx::query("SELECT email, usuario FROM pessoas")
        .fetch_all(&mut src)
        .await
        .unwrap_or_default();
    let mut usuario_para_email: HashMap<String, String> = HashMap::new();
    for r in pessoas_src {
        let email: String = r.try_get("email").unwrap_or_default();
        let usuario: Option<String> = r.try_get("usuario").ok().flatten();
        if let Some(u) = usuario.filter(|s| !s.trim().is_empty()) {
            usuario_para_email.insert(u.trim().to_owned(), email.trim().to_owned());
        }
    }

    let resolver_pessoa = |usuario: &str| -> Option<String> {
        if let Some(em) = usuario_para_email.get(usuario)
            && let Some(p) = auth_map.get(&em.to_ascii_lowercase())
        {
            return Some(p.clone());
        }
        if let Some(p) = auth_map.get(&usuario.to_ascii_lowercase()) {
            return Some(p.clone());
        }
        auth_map
            .get(&op.pessoa_padrao.to_ascii_lowercase())
            .cloned()
    };

    // 3. Carrega nomes de contas do `consumo.db` e casa cada `(usuario, agente, conta)`.
    let contas_src = sqlx::query("SELECT usuario, agente, conta, nome FROM contas")
        .fetch_all(&mut src)
        .await
        .unwrap_or_default();
    let mut nome_conta_src: HashMap<(String, String, String), String> = HashMap::new();
    let mut chaves_contas_vistas: BTreeSet<(String, String, String)> = BTreeSet::new();
    for r in contas_src {
        let u: String = r.try_get("usuario").unwrap_or_default();
        let ag: String = r.try_get("agente").unwrap_or_default();
        let ct: String = r.try_get("conta").unwrap_or_default();
        let nm: Option<String> = r.try_get("nome").ok().flatten();
        if let Some(n) = nm.filter(|s| !s.trim().is_empty()) {
            nome_conta_src.insert((u.clone(), ag.clone(), ct.clone()), n);
        }
        chaves_contas_vistas.insert((u, ag, ct));
    }

    // Descobre também contas que aparecem só em `limites` ou `chamadas`.
    let extras_lim = sqlx::query("SELECT DISTINCT usuario, agente, conta FROM limites")
        .fetch_all(&mut src)
        .await
        .unwrap_or_default();
    for r in extras_lim {
        let u: String = r.try_get("usuario").unwrap_or_default();
        let ag: String = r.try_get("agente").unwrap_or_default();
        let ct: String = r.try_get("conta").unwrap_or_default();
        chaves_contas_vistas.insert((u, ag, ct));
    }

    let mut mapa_contas: HashMap<(String, String, String), String> = HashMap::new();
    let mut contas_casadas_json: Vec<Value> = Vec::new();
    let mut contas_nao_casadas_json: Vec<Value> = Vec::new();

    for (u, ag, ct) in chaves_contas_vistas {
        let prov = mapear_provedor(&ag);
        let nome_opt = nome_conta_src
            .get(&(u.clone(), ag.clone(), ct.clone()))
            .map(String::as_str);
        let email_opt = usuario_para_email
            .get(&u)
            .map(String::as_str)
            .or(Some(op.pessoa_padrao.as_str()));
        match casar_conta(&contas_nucleo, &prov, &ct, nome_opt, email_opt) {
            ResultadoCasamento::Casada { conta_id, apelido } => {
                mapa_contas.insert((u, ag, ct.clone()), conta_id.clone());
                contas_casadas_json.push(json!({
                    "provedor": prov,
                    "conta_legada": ct,
                    "conta_id": conta_id,
                    "apelido": apelido,
                }));
            }
            ResultadoCasamento::NaoCasada { motivo } => {
                contas_nao_casadas_json.push(json!({
                    "provedor": prov,
                    "conta_legada": ct,
                    "apelido_legado": nome_opt,
                    "motivo": motivo,
                }));
            }
        }
    }

    // 4. Lê semanas anteriores (`limites` com `janela = 'semana'`).
    let semanas_rows = sqlx::query(
        "SELECT usuario, agente, conta, \
                (volta / 1000) AS semana_fim, \
                MAX(uso) * 100.0 AS pico_uso_pct \
           FROM limites \
          WHERE janela = 'semana' AND volta IS NOT NULL AND volta > 0 \
          GROUP BY usuario, agente, conta, (volta / 1000)",
    )
    .fetch_all(&mut src)
    .await
    .map_err(|e| format!("ler limites de origem: {e}"))?;

    // 5. Agrega `chamadas` diretamente no SQLite de origem (SÓ números, nunca texto).
    let diario_rows = sqlx::query(
        "SELECT usuario, agente, conta, \
                COALESCE(modelo, '') AS modelo, \
                COALESCE(origem, '') AS origem, \
                subagente, \
                (em / 86400000) AS dia_num, \
                SUM(COALESCE(vezes, 1)) AS chamadas, \
                COUNT(DISTINCT NULLIF(sessao, '')) AS sessoes, \
                SUM(entrada) AS entrada, \
                SUM(saida) AS saida, \
                SUM(cache_lido) AS cache_lido, \
                SUM(cache_escrita) AS cache_escrita, \
                SUM(COALESCE(custo, 0.0)) AS custo_usd \
           FROM chamadas \
          GROUP BY usuario, agente, conta, COALESCE(modelo, ''), COALESCE(origem, ''), subagente, (em / 86400000)",
    )
    .fetch_all(&mut src)
    .await
    .map_err(|e| format!("ler chamadas diárias de origem: {e}"))?;

    let conversas_rows = sqlx::query(
        "SELECT usuario, agente, sessao, conta, \
                COALESCE(modelo, '') AS modelo, \
                COALESCE(origem, '') AS origem, \
                MAX(subagente) AS subagente, \
                MIN(em / 1000) AS primeiro_em, \
                MAX(em / 1000) AS ultimo_em, \
                SUM(COALESCE(vezes, 1)) AS chamadas, \
                SUM(entrada) AS entrada, \
                SUM(saida) AS saida, \
                SUM(cache_lido) AS cache_lido, \
                SUM(cache_escrita) AS cache_escrita, \
                SUM(COALESCE(custo, 0.0)) AS custo_usd \
           FROM chamadas \
          WHERE sessao IS NOT NULL AND sessao != '' \
          GROUP BY usuario, agente, sessao",
    )
    .fetch_all(&mut src)
    .await
    .map_err(|e| format!("ler chamadas por conversa de origem: {e}"))?;

    // 6. Consolida totais diários por chave canônica para o delta idempotente.
    #[derive(Default)]
    struct AcumDia {
        turnos: i64,
        sessoes: i64,
        tok_in: i64,
        tok_out: i64,
        tok_cl: i64,
        tok_cg: i64,
        custo_micros: i64,
    }
    type ChaveDia = (String, String, String, String, String, String, String);
    let mut por_dia_chave: BTreeMap<ChaveDia, AcumDia> = BTreeMap::new();
    let mut provedores_fora_diario: BTreeSet<String> = BTreeSet::new();
    let mut chamadas_lidas: i64 = 0;

    for r in &diario_rows {
        let u: String = r.try_get("usuario").unwrap_or_default();
        let Some(pessoa) = resolver_pessoa(&u) else {
            continue;
        };
        let ag: String = r.try_get("agente").unwrap_or_default();
        let prov = mapear_provedor(&ag);
        let ct: String = r.try_get("conta").unwrap_or_default();
        let conta_id = mapa_contas.get(&(u, ag, ct)).cloned().unwrap_or_default();
        let modelo: String = r
            .try_get::<String, _>("modelo")
            .unwrap_or_default()
            .chars()
            .take(96)
            .collect();
        let orig_raw: String = r.try_get("origem").unwrap_or_default();
        let sub: i64 = r.try_get("subagente").unwrap_or(0);
        let origem = mapear_origem(Some(&orig_raw), sub).to_owned();
        let dia_num: i64 = r.try_get("dia_num").unwrap_or(0);
        let dia = dia_utc_de_s(dia_num.saturating_mul(86_400));
        let chamadas: i64 = r.try_get::<i64, _>("chamadas").unwrap_or(0).max(0);
        let sessoes: i64 = r.try_get::<i64, _>("sessoes").unwrap_or(0).max(0);
        let t_in: i64 = r.try_get::<i64, _>("entrada").unwrap_or(0).max(0);
        let t_out: i64 = r.try_get::<i64, _>("saida").unwrap_or(0).max(0);
        let t_cl: i64 = r.try_get::<i64, _>("cache_lido").unwrap_or(0).max(0);
        let t_cg: i64 = r.try_get::<i64, _>("cache_escrita").unwrap_or(0).max(0);
        let custo_usd: f64 = r.try_get::<f64, _>("custo_usd").unwrap_or(0.0).max(0.0);
        let custo_micros = (custo_usd * 1_000_000.0).round() as i64;
        let moeda = if custo_micros > 0 { "USD" } else { "" }.to_owned();

        chamadas_lidas += chamadas;
        if !PROVEDORES_DIARIO_VALIDOS.contains(&prov.as_str()) {
            provedores_fora_diario.insert(prov.clone());
        }

        let chave = (dia, pessoa, prov, conta_id, modelo, origem, moeda);
        let ent = por_dia_chave.entry(chave).or_default();
        ent.turnos += chamadas;
        ent.sessoes += sessoes;
        ent.tok_in += t_in;
        ent.tok_out += t_out;
        ent.tok_cl += t_cl;
        ent.tok_cg += t_cg;
        ent.custo_micros += custo_micros;
    }

    // 7. Aplica tudo numa única transação no `nucleo.db` (e faz rollback se `op.ensaiar == true`).
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("iniciar transação: {e}"))?;

    let mut semanas_importadas: usize = 0;
    let mut semanas_sem_conta: usize = 0;
    for r in &semanas_rows {
        let u: String = r.try_get("usuario").unwrap_or_default();
        let ag: String = r.try_get("agente").unwrap_or_default();
        let ct: String = r.try_get("conta").unwrap_or_default();
        let semana_fim: i64 = r.try_get("semana_fim").unwrap_or(0);
        let pico: f64 = r
            .try_get::<f64, _>("pico_uso_pct")
            .unwrap_or(0.0)
            .clamp(0.0, 100.0);
        let Some(conta_id) = mapa_contas.get(&(u.clone(), ag.clone(), ct.clone())) else {
            semanas_sem_conta += 1;
            continue;
        };
        let prov = mapear_provedor(&ag);
        let ini_ms = semana_fim.saturating_sub(604_800).saturating_mul(1000);
        let fim_ms = semana_fim.saturating_mul(1000);
        let tot_sem = sqlx::query(
            "SELECT COALESCE(SUM(entrada), 0) AS ent, \
                    COALESCE(SUM(saida), 0) AS sai, \
                    COALESCE(SUM(cache_lido), 0) AS cl, \
                    COALESCE(SUM(cache_escrita), 0) AS ce, \
                    COALESCE(SUM(COALESCE(custo, 0.0)), 0.0) AS usd \
               FROM chamadas \
              WHERE usuario = ?1 AND agente = ?2 AND conta = ?3 \
                AND em > ?4 AND em <= ?5",
        )
        .bind(&u)
        .bind(&ag)
        .bind(&ct)
        .bind(ini_ms)
        .bind(fim_ms)
        .fetch_one(&mut src)
        .await
        .ok();
        let (t_in, t_out, t_cl, t_ce, c_m) = match tot_sem {
            Some(tr) => (
                tr.try_get::<i64, _>("ent").unwrap_or(0).max(0),
                tr.try_get::<i64, _>("sai").unwrap_or(0).max(0),
                tr.try_get::<i64, _>("cl").unwrap_or(0).max(0),
                tr.try_get::<i64, _>("ce").unwrap_or(0).max(0),
                (tr.try_get::<f64, _>("usd").unwrap_or(0.0).max(0.0) * 1_000_000.0).round() as i64,
            ),
            None => (0, 0, 0, 0, 0),
        };

        sqlx::query(
            "INSERT INTO agentes_cotas_semanas \
                (conta_id, provedor, grupo_cota, semana_fim, pico_uso_pct, \
                 tokens_entrada, tokens_saida, tokens_cache_lida, tokens_cache_escrita, \
                 custo_micros, atualizado_em) \
             VALUES (?1, ?2, 'padrao', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (conta_id, provedor, grupo_cota, semana_fim) DO UPDATE SET \
                pico_uso_pct = MAX(agentes_cotas_semanas.pico_uso_pct, excluded.pico_uso_pct), \
                tokens_entrada = MAX(agentes_cotas_semanas.tokens_entrada, excluded.tokens_entrada), \
                tokens_saida = MAX(agentes_cotas_semanas.tokens_saida, excluded.tokens_saida), \
                tokens_cache_lida = MAX(agentes_cotas_semanas.tokens_cache_lida, excluded.tokens_cache_lida), \
                tokens_cache_escrita = MAX(agentes_cotas_semanas.tokens_cache_escrita, excluded.tokens_cache_escrita), \
                custo_micros = MAX(agentes_cotas_semanas.custo_micros, excluded.custo_micros), \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(conta_id)
        .bind(&prov)
        .bind(semana_fim)
        .bind(pico)
        .bind(t_in)
        .bind(t_out)
        .bind(t_cl)
        .bind(t_ce)
        .bind(c_m)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("gravar agentes_cotas_semanas: {e}"))?;
        semanas_importadas += 1;
    }

    let mut dias_modelos_aplicados: usize = 0;
    let mut origens_aplicadas: usize = 0;

    for ((dia, pessoa, prov, conta_id, modelo, origem, moeda), ac) in &por_dia_chave {
        let prev: Option<(i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT turnos, sessoes, tokens_entrada, tokens_saida, \
                    tokens_cache_lida, tokens_cache_gravada, custo_micros \
               FROM consumo_importado_diario \
              WHERE dia = ?1 AND pessoa = ?2 AND provedor = ?3 AND conta_id = ?4 \
                AND modelo = ?5 AND origem = ?6 AND moeda = ?7",
        )
        .bind(dia)
        .bind(pessoa)
        .bind(prov)
        .bind(conta_id)
        .bind(modelo)
        .bind(origem)
        .bind(moeda)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("ler consumo_importado_diario: {e}"))?;

        let (p_t, p_s, p_in, p_out, p_cl, p_cg, p_c) = prev.unwrap_or((0, 0, 0, 0, 0, 0, 0));
        let dt = (ac.turnos - p_t).max(0);
        let ds = (ac.sessoes - p_s).max(0);
        let din = (ac.tok_in - p_in).max(0);
        let dout = (ac.tok_out - p_out).max(0);
        let dcl = (ac.tok_cl - p_cl).max(0);
        let dcg = (ac.tok_cg - p_cg).max(0);
        let dc = (ac.custo_micros - p_c).max(0);

        if dt == 0 && ds == 0 && din == 0 && dout == 0 && dcl == 0 && dcg == 0 && dc == 0 {
            continue;
        }

        sqlx::query(
            "INSERT INTO consumo_importado_diario \
                (dia, pessoa, provedor, conta_id, modelo, origem, moeda, \
                 turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
                 tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
             ON CONFLICT (dia, pessoa, provedor, conta_id, modelo, origem, moeda) DO UPDATE SET \
                turnos = MAX(consumo_importado_diario.turnos, excluded.turnos), \
                sessoes = MAX(consumo_importado_diario.sessoes, excluded.sessoes), \
                tokens_entrada = MAX(consumo_importado_diario.tokens_entrada, excluded.tokens_entrada), \
                tokens_saida = MAX(consumo_importado_diario.tokens_saida, excluded.tokens_saida), \
                tokens_cache_lida = MAX(consumo_importado_diario.tokens_cache_lida, excluded.tokens_cache_lida), \
                tokens_cache_gravada = MAX(consumo_importado_diario.tokens_cache_gravada, excluded.tokens_cache_gravada), \
                custo_micros = MAX(consumo_importado_diario.custo_micros, excluded.custo_micros), \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(dia)
        .bind(pessoa)
        .bind(prov)
        .bind(conta_id)
        .bind(modelo)
        .bind(origem)
        .bind(moeda)
        .bind(ac.turnos)
        .bind(ac.sessoes)
        .bind(ac.tok_in)
        .bind(ac.tok_out)
        .bind(ac.tok_cl)
        .bind(ac.tok_cg)
        .bind(ac.custo_micros)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("gravar consumo_importado_diario: {e}"))?;

        if PROVEDORES_DIARIO_VALIDOS.contains(&prov.as_str()) {
            sqlx::query(
                "INSERT INTO agentes_consumo_diario \
                    (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda, \
                     turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
                     tokens_cache_gravada, custo_micros, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                 ON CONFLICT (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda) DO UPDATE SET \
                    turnos = agentes_consumo_diario.turnos + excluded.turnos, \
                    sessoes = agentes_consumo_diario.sessoes + excluded.sessoes, \
                    tokens_entrada = agentes_consumo_diario.tokens_entrada + excluded.tokens_entrada, \
                    tokens_saida = agentes_consumo_diario.tokens_saida + excluded.tokens_saida, \
                    tokens_cache_lida = agentes_consumo_diario.tokens_cache_lida + excluded.tokens_cache_lida, \
                    tokens_cache_gravada = agentes_consumo_diario.tokens_cache_gravada + excluded.tokens_cache_gravada, \
                    custo_micros = agentes_consumo_diario.custo_micros + excluded.custo_micros, \
                    atualizado_em = excluded.atualizado_em",
            )
            .bind(dia)
            .bind(pessoa)
            .bind(prov)
            .bind(conta_id)
            .bind(modelo)
            .bind(moeda)
            .bind(dt)
            .bind(ds)
            .bind(din)
            .bind(dout)
            .bind(dcl)
            .bind(dcg)
            .bind(dc)
            .bind(agora)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("gravar agentes_consumo_diario: {e}"))?;
            dias_modelos_aplicados += 1;
        }

        sqlx::query(
            "INSERT INTO agentes_consumo_origem_diario \
                (dia, pessoa, origem, provedor, modelo, \
                 turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
                 tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (dia, pessoa, origem, provedor, modelo) DO UPDATE SET \
                turnos = agentes_consumo_origem_diario.turnos + excluded.turnos, \
                sessoes = agentes_consumo_origem_diario.sessoes + excluded.sessoes, \
                tokens_entrada = agentes_consumo_origem_diario.tokens_entrada + excluded.tokens_entrada, \
                tokens_saida = agentes_consumo_origem_diario.tokens_saida + excluded.tokens_saida, \
                tokens_cache_lida = agentes_consumo_origem_diario.tokens_cache_lida + excluded.tokens_cache_lida, \
                tokens_cache_gravada = agentes_consumo_origem_diario.tokens_cache_gravada + excluded.tokens_cache_gravada, \
                custo_micros = agentes_consumo_origem_diario.custo_micros + excluded.custo_micros, \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(dia)
        .bind(pessoa)
        .bind(origem)
        .bind(prov)
        .bind(modelo)
        .bind(dt)
        .bind(ds)
        .bind(din)
        .bind(dout)
        .bind(dcl)
        .bind(dcg)
        .bind(dc)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("gravar agentes_consumo_origem_diario: {e}"))?;
        origens_aplicadas += 1;
    }

    let mut conversas_importadas: usize = 0;
    for r in &conversas_rows {
        let u: String = r.try_get("usuario").unwrap_or_default();
        let Some(pessoa) = resolver_pessoa(&u) else {
            continue;
        };
        let ag: String = r.try_get("agente").unwrap_or_default();
        let prov = mapear_provedor(&ag);
        let sessao: String = r.try_get("sessao").unwrap_or_default();
        if sessao.trim().is_empty() {
            continue;
        }
        let ct: String = r.try_get("conta").unwrap_or_default();
        let conta_id = mapa_contas.get(&(u, ag, ct)).cloned().unwrap_or_default();
        let modelo: String = r
            .try_get::<String, _>("modelo")
            .unwrap_or_default()
            .chars()
            .take(96)
            .collect();
        let orig_raw: String = r.try_get("origem").unwrap_or_default();
        let sub: i64 = r.try_get("subagente").unwrap_or(0);
        let origem = mapear_origem(Some(&orig_raw), sub);
        let primeiro_em: i64 = r.try_get("primeiro_em").unwrap_or(0);
        let ultimo_em: i64 = r.try_get("ultimo_em").unwrap_or(0);
        let chamadas: i64 = r.try_get::<i64, _>("chamadas").unwrap_or(0).max(0);
        let t_in: i64 = r.try_get::<i64, _>("entrada").unwrap_or(0).max(0);
        let t_out: i64 = r.try_get::<i64, _>("saida").unwrap_or(0).max(0);
        let t_cl: i64 = r.try_get::<i64, _>("cache_lido").unwrap_or(0).max(0);
        let t_ce: i64 = r.try_get::<i64, _>("cache_escrita").unwrap_or(0).max(0);
        let custo_usd: f64 = r.try_get::<f64, _>("custo_usd").unwrap_or(0.0).max(0.0);
        let custo_micros = (custo_usd * 1_000_000.0).round() as i64;

        sqlx::query(
            "INSERT INTO consumo_historico_conversas \
                (pessoa, provedor, sessao_legada, conta_id, modelo, origem, \
                 primeiro_em, ultimo_em, chamadas, tokens_entrada, tokens_saida, \
                 tokens_cache_lida, tokens_cache_escrita, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
             ON CONFLICT (pessoa, provedor, sessao_legada) DO UPDATE SET \
                conta_id = CASE WHEN excluded.conta_id != '' THEN excluded.conta_id ELSE consumo_historico_conversas.conta_id END, \
                modelo = CASE WHEN excluded.modelo != '' THEN excluded.modelo ELSE consumo_historico_conversas.modelo END, \
                primeiro_em = MIN(consumo_historico_conversas.primeiro_em, excluded.primeiro_em), \
                ultimo_em = MAX(consumo_historico_conversas.ultimo_em, excluded.ultimo_em), \
                chamadas = MAX(consumo_historico_conversas.chamadas, excluded.chamadas), \
                tokens_entrada = MAX(consumo_historico_conversas.tokens_entrada, excluded.tokens_entrada), \
                tokens_saida = MAX(consumo_historico_conversas.tokens_saida, excluded.tokens_saida), \
                tokens_cache_lida = MAX(consumo_historico_conversas.tokens_cache_lida, excluded.tokens_cache_lida), \
                tokens_cache_escrita = MAX(consumo_historico_conversas.tokens_cache_escrita, excluded.tokens_cache_escrita), \
                custo_micros = MAX(consumo_historico_conversas.custo_micros, excluded.custo_micros), \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(&pessoa)
        .bind(&prov)
        .bind(&sessao)
        .bind(&conta_id)
        .bind(&modelo)
        .bind(origem)
        .bind(primeiro_em)
        .bind(ultimo_em)
        .bind(chamadas)
        .bind(t_in)
        .bind(t_out)
        .bind(t_cl)
        .bind(t_ce)
        .bind(custo_micros)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("gravar consumo_historico_conversas: {e}"))?;
        conversas_importadas += 1;
    }

    if op.ensaiar {
        tx.rollback()
            .await
            .map_err(|e| format!("desfazer ensaio: {e}"))?;
    } else {
        tx.commit()
            .await
            .map_err(|e| format!("confirmar importação: {e}"))?;
    }

    Ok(json!({
        "ok": true,
        "ensaio": op.ensaiar,
        "origem": op.origem.display().to_string(),
        "chamadas_lidas": chamadas_lidas,
        "semanas_importadas": semanas_importadas,
        "semanas_sem_conta": semanas_sem_conta,
        "dias_modelos_aplicados": dias_modelos_aplicados,
        "origens_aplicadas": origens_aplicadas,
        "conversas_importadas": conversas_importadas,
        "contas_casadas": contas_casadas_json,
        "contas_nao_casadas": contas_nao_casadas_json,
        "provedores_fora_diario": provedores_fora_diario.into_iter().collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    fn conta(
        id: &str,
        prov: &str,
        ap: &str,
        escopo: &str,
        dono: Option<&str>,
        masc: &str,
    ) -> ContaNucleo {
        ContaNucleo {
            conta_id: id.into(),
            provedor: prov.into(),
            apelido: ap.into(),
            escopo_conta: escopo.into(),
            dono_pessoa: dono.map(str::to_owned),
            identificacao_mascarada: masc.into(),
        }
    }

    #[test]
    fn casa_conta_por_apelido_normalizado_e_email_e_lista_nao_casadas() {
        let contas = vec![
            conta(
                "ct_11111111",
                "claude",
                "Noreply Ultra",
                "time",
                None,
                "nor***@empresa.com",
            ),
            conta(
                "ct_22222222",
                "claude",
                "Pessoal",
                "pessoal",
                Some("leo@exemplo.com"),
                "leo***@exemplo.com",
            ),
        ];
        assert_eq!(
            casar_conta(&contas, "claude", "noreply-ultra", None, None),
            ResultadoCasamento::Casada {
                conta_id: "ct_11111111".into(),
                apelido: "Noreply Ultra".into()
            }
        );
        assert_eq!(
            casar_conta(&contas, "claude", "propria", None, Some("leo@exemplo.com")),
            ResultadoCasamento::Casada {
                conta_id: "ct_22222222".into(),
                apelido: "Pessoal".into()
            }
        );
        assert_eq!(
            casar_conta(&contas, "claude", "outra", Some("nor123@empresa.com"), None),
            ResultadoCasamento::Casada {
                conta_id: "ct_11111111".into(),
                apelido: "Noreply Ultra".into()
            }
        );
        assert_eq!(
            casar_conta(&contas, "claude", "desconhecida", None, None),
            ResultadoCasamento::NaoCasada {
                motivo: "sem_correspondencia"
            }
        );
    }
}
