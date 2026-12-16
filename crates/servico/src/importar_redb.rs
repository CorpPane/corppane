//! Subcomando CLI `servico importar-redb --config <arquivo.toml>` (`CM-2` / `N2c-0` / `CTM-25`).
//!
//! Consolida `<pasta_dados>/nucleo-n2/bancos/{nucleo.db,eventos.db,busca.db}` em
//! `<pasta_dados>/bancos/` via `VACUUM INTO` (quando aplicável), aplica as migrações
//! canônicas (`nucleo.db` v49, `eventos.db` v3, `busca.db` v1), importa os dados de
//! `estado.redb` e `eventos.redb` em modo estritamente somente leitura (`ReadOnlyDatabase`)
//! para SQLite e renomeia os arquivos antigos com `.migrado-<UTC>.guardar-7d`.
//!
//! Não migra sessões web (`SESSOES_WEB`), códigos de pareamento (`CODIGOS`) nem tentativas
//! (`TENTATIVAS`), e é idempotente via marca `servico_migracao_redb (id = 1)`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz;
use redb::{ReadOnlyDatabase, ReadableDatabase, ReadableTable, TableDefinition};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{ConnectOptions, Connection, Row, SqlitePool};

use crate::banco;
use crate::config::Config;
use crate::util;

pub const USO_IMPORTAR_REDB: &str = "uso:
  servico importar-redb --config <arquivo.toml>";

type TabStr = TableDefinition<'static, &'static str, &'static [u8]>;

const R_META: TabStr = TableDefinition::new("meta");
const R_NOS: TabStr = TableDefinition::new("nos");
const R_SESSOES: TabStr = TableDefinition::new("sessoes");
const R_PERMISSOES: TabStr = TableDefinition::new("permissoes");
const R_IDEM: TabStr = TableDefinition::new("idempotencia");
const R_CREDENCIAIS: TabStr = TableDefinition::new("credenciais");
const R_CONTAS: TabStr = TableDefinition::new("contas");
const R_EQUIPE_FILHAS: TableDefinition<(&str, &str), ()> = TableDefinition::new("equipe_filhas");
const R_AUDITORIA: TableDefinition<u64, &[u8]> = TableDefinition::new("auditoria");

const R_EVENTOS: TableDefinition<u64, &[u8]> = TableDefinition::new("eventos");
const R_EV_NO: TableDefinition<(&str, &str, u64), u64> = TableDefinition::new("ev_no");
const R_EV_HORA: TableDefinition<u64, i64> = TableDefinition::new("ev_hora");

#[derive(Default)]
struct DadosRedb {
    meta: Vec<(String, String)>,
    nos: Vec<(String, Value)>,
    sessoes: Vec<(String, Value)>,
    permissoes: Vec<(String, Value)>,
    idem: Vec<(String, Value)>,
    credenciais: Vec<(String, Value)>,
    contas: Vec<(String, Value)>,
    equipe_filhas: Vec<(String, String)>,
    auditoria: Vec<(u64, Value)>,
    eventos: Vec<(u64, Value, i64)>,
    ev_no: Vec<(String, String, u64, u64)>,
}

fn timestamp_utc_arquivo() -> String {
    let agora = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        agora.year(),
        u8::from(agora.month()),
        agora.day(),
        agora.hour(),
        agora.minute(),
        agora.second()
    )
}

fn unix_de_rfc3339_ou(s: Option<&str>, padrao: i64) -> i64 {
    s.and_then(|t| {
        time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
    })
    .map(|dt| dt.unix_timestamp())
    .unwrap_or(padrao)
}

fn email_canonico(pessoa: &str) -> String {
    let p = pessoa.trim().to_ascii_lowercase();
    if p.len() >= 3 && p.len() <= 254 && p.find('@').is_some_and(|i| i > 0) {
        p
    } else {
        let base: String = p
            .chars()
            .map(|c| if c == '@' { '.' } else { c })
            .take(200)
            .collect();
        let base = if base.is_empty() {
            "conta".to_owned()
        } else {
            base
        };
        format!("{base}@local.invalid")
    }
}

fn normalizar_chave_idem(chave: &str) -> String {
    if (16..=128).contains(&chave.len()) {
        chave.to_owned()
    } else {
        let h = util::sha256_hex(chave.as_bytes());
        format!("k256:{}", &h[..48])
    }
}

fn parse_chave_permissao(k: &str) -> (&str, &str) {
    match k.split_once('\u{1f}') {
        Some((s, p)) => (s, p),
        None => ("", k),
    }
}

fn verificar_arquivo_regular(p: &Path) -> Result<(), String> {
    let m = fs::symlink_metadata(p).map_err(|e| format!("inspecionar {}: {e}", p.display()))?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(format!(
            "{} deve ser um arquivo regular (não symlink)",
            p.display()
        ));
    }
    Ok(())
}

async fn vacuum_into_arquivo(orig: &Path, dest: &Path) -> Result<(), String> {
    verificar_arquivo_regular(orig)?;
    if dest.exists() {
        return Ok(());
    }
    let opts = SqliteConnectOptions::new()
        .filename(orig)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal);
    let mut conn = opts
        .connect()
        .await
        .map_err(|e| format!("abrir {} para VACUUM INTO: {e}", orig.display()))?;
    let dest_str = dest.to_string_lossy().replace('\'', "''");
    let sql = format!("VACUUM INTO '{dest_str}'");
    sqlx::raw_sql(&sql)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("VACUUM INTO {}: {e}", dest.display()))?;
    let _ = conn.close().await;
    #[cfg(unix)]
    fs::set_permissions(dest, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("ajustar 0600 em {}: {e}", dest.display()))?;
    Ok(())
}

fn ler_tabela_str(
    tx: &redb::ReadTransaction,
    tab: TabStr,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let table = match tx.open_table(tab) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(e) => return Err(format!("abrir tabela redb: {e}")),
    };
    let mut saida = Vec::new();
    let iter = table
        .iter()
        .map_err(|e| format!("iterar tabela redb: {e}"))?;
    for item in iter {
        let (k, v) = item.map_err(|e| format!("ler item redb: {e}"))?;
        saida.push((k.value().to_owned(), v.value().to_vec()));
    }
    Ok(saida)
}

fn ler_dados_redb(
    arq_estado: &Path,
    arq_eventos: &Path,
    cfg: &Config,
    agora: i64,
) -> Result<DadosRedb, String> {
    let mut dados = DadosRedb::default();
    let idem_s = i64::try_from(cfg.retencao.idempotencia_s).unwrap_or(7 * 86_400);
    let seg_s = i64::try_from(cfg.retencao.segredos_s).unwrap_or(86_400);

    if arq_estado.exists() {
        verificar_arquivo_regular(arq_estado)?;
        let db = ReadOnlyDatabase::open(arq_estado)
            .map_err(|e| format!("abrir {} somente leitura: {e}", arq_estado.display()))?;
        let tx = db
            .begin_read()
            .map_err(|e| format!("iniciar leitura de estado.redb: {e}"))?;

        for (k, bytes) in ler_tabela_str(&tx, R_META)? {
            let s =
                String::from_utf8(bytes).map_err(|e| format!("meta {k} UTF-8 inválido: {e}"))?;
            dados.meta.push((k, s));
        }
        for (k, bytes) in ler_tabela_str(&tx, R_NOS)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                dados.nos.push((k, v));
            }
        }
        for (k, bytes) in ler_tabela_str(&tx, R_SESSOES)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                dados.sessoes.push((k, v));
            }
        }
        for (k, bytes) in ler_tabela_str(&tx, R_PERMISSOES)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                dados.permissoes.push((k, v));
            }
        }
        for (k, bytes) in ler_tabela_str(&tx, R_IDEM)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                let criada = v["criada_unix"]
                    .as_i64()
                    .unwrap_or_else(|| unix_de_rfc3339_ou(v["criada_em"].as_str(), agora));
                if criada.saturating_add(idem_s) >= agora {
                    dados.idem.push((k, v));
                }
            }
        }
        for (k, bytes) in ler_tabela_str(&tx, R_CREDENCIAIS)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                let expira = v["expira_unix"].as_i64().unwrap_or(0);
                let fim = v["revogada_unix"]
                    .as_i64()
                    .map_or(expira, |rv| rv.min(expira));
                if fim.saturating_add(seg_s) >= agora {
                    dados.credenciais.push((k, v));
                }
            }
        }
        for (k, bytes) in ler_tabela_str(&tx, R_CONTAS)? {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                dados.contas.push((k, v));
            }
        }
        match tx.open_table(R_EQUIPE_FILHAS) {
            Ok(t) => {
                let iter = t.iter().map_err(|e| format!("iterar equipe_filhas: {e}"))?;
                for item in iter {
                    let (k, _) = item.map_err(|e| format!("ler equipe_filhas: {e}"))?;
                    let (mae, filha) = k.value();
                    dados.equipe_filhas.push((mae.to_owned(), filha.to_owned()));
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(format!("abrir equipe_filhas: {e}")),
        }
        match tx.open_table(R_AUDITORIA) {
            Ok(t) => {
                let iter = t.iter().map_err(|e| format!("iterar auditoria: {e}"))?;
                for item in iter {
                    let (k, v) = item.map_err(|e| format!("ler auditoria: {e}"))?;
                    if let Ok(val) = serde_json::from_slice::<Value>(v.value()) {
                        dados.auditoria.push((k.value(), val));
                    }
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(format!("abrir auditoria: {e}")),
        }
    }

    if arq_eventos.exists() {
        verificar_arquivo_regular(arq_eventos)?;
        let db = ReadOnlyDatabase::open(arq_eventos)
            .map_err(|e| format!("abrir {} somente leitura: {e}", arq_eventos.display()))?;
        let tx = db
            .begin_read()
            .map_err(|e| format!("iniciar leitura de eventos.redb: {e}"))?;

        let mut horas: HashMap<u64, i64> = HashMap::new();
        match tx.open_table(R_EV_HORA) {
            Ok(t) => {
                let iter = t.iter().map_err(|e| format!("iterar ev_hora: {e}"))?;
                for item in iter {
                    let (k, v) = item.map_err(|e| format!("ler ev_hora: {e}"))?;
                    horas.insert(k.value(), v.value());
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(format!("abrir ev_hora: {e}")),
        }
        match tx.open_table(R_EVENTOS) {
            Ok(t) => {
                let iter = t.iter().map_err(|e| format!("iterar eventos: {e}"))?;
                for item in iter {
                    let (k, v) = item.map_err(|e| format!("ler eventos: {e}"))?;
                    let ev_id = k.value();
                    if let Ok(val) = serde_json::from_slice::<Value>(v.value()) {
                        let ts = horas
                            .get(&ev_id)
                            .copied()
                            .unwrap_or_else(|| unix_de_rfc3339_ou(val["hora"].as_str(), agora));
                        dados.eventos.push((ev_id, val, ts));
                    }
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(format!("abrir eventos: {e}")),
        }
        match tx.open_table(R_EV_NO) {
            Ok(t) => {
                let iter = t.iter().map_err(|e| format!("iterar ev_no: {e}"))?;
                for item in iter {
                    let (k, v) = item.map_err(|e| format!("ler ev_no: {e}"))?;
                    let (no, epoca, seq) = k.value();
                    dados
                        .ev_no
                        .push((no.to_owned(), epoca.to_owned(), seq, v.value()));
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(format!("abrir ev_no: {e}")),
        }
    }

    dados.eventos.sort_by_key(|(id, _, _)| *id);
    dados.auditoria.sort_by_key(|(id, _)| *id);
    Ok(dados)
}

async fn listar_convites_pendentes(pool_nucleo: &SqlitePool) -> Result<Vec<Value>, String> {
    let rows = sqlx::query(
        "SELECT pessoa, email, nome FROM auth_contas \
         WHERE estado = 'convite_pendente' ORDER BY pessoa ASC",
    )
    .fetch_all(pool_nucleo)
    .await
    .map_err(|e| format!("listar contas convite_pendente: {e}"))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let pessoa: String = r.try_get("pessoa").map_err(|e| e.to_string())?;
        let email: String = r.try_get("email").map_err(|e| e.to_string())?;
        let nome: String = r.try_get("nome").map_err(|e| e.to_string())?;
        out.push(json!({"pessoa": pessoa, "email": email, "nome": nome}));
    }
    Ok(out)
}

async fn verificar_integridade_pool(nome: &str, pool: &SqlitePool) -> Result<(), String> {
    let ic: String = sqlx::query("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .and_then(|r| r.try_get(0))
        .map_err(|e| format!("integrity_check {nome}: {e}"))?;
    if ic != "ok" {
        return Err(format!("integrity_check {nome} falhou: {ic}"));
    }
    let fks = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .map_err(|e| format!("foreign_key_check {nome}: {e}"))?;
    if !fks.is_empty() {
        return Err(format!(
            "foreign_key_check {nome} encontrou {} violação(ões)",
            fks.len()
        ));
    }
    Ok(())
}

/// Executa a importação única de `.redb` (+ consolidação de `nucleo-n2/bancos/`) para `<pasta_dados>/bancos/`.
pub async fn executar_importar_redb(cfg: &Config) -> Result<Value, String> {
    banco::pasta_privada(&cfg.pasta_dados)?;
    let pasta_bancos = cfg.pasta_dados.join("bancos");
    banco::pasta_privada(&pasta_bancos)?;

    let pasta_n2_bancos = cfg.pasta_dados.join("nucleo-n2").join("bancos");
    let arquivos_n2 = ["nucleo.db", "eventos.db", "busca.db"];
    let tem_n2 = arquivos_n2
        .iter()
        .any(|nome| pasta_n2_bancos.join(nome).is_file());
    let mut consolidou_n2 = false;
    if tem_n2 {
        let existentes: Vec<&str> = arquivos_n2
            .iter()
            .copied()
            .filter(|nome| pasta_bancos.join(nome).exists())
            .collect();
        if !existentes.is_empty() {
            // Só permite prosseguir com `nucleo-n2/bancos` ainda no disco se o destino já
            // estiver marcado como migrado (idempotência); caso contrário, aborta fail-closed
            // para nunca descartar silenciosamente o banco N2.
            let ja_migrado_dest = if pasta_bancos.join("nucleo.db").is_file() {
                let opts = sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(pasta_bancos.join("nucleo.db"))
                    .read_only(true);
                match sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(1)
                    .connect_with(opts)
                    .await
                {
                    Ok(p) => {
                        let ok: Option<i64> = sqlx::query_scalar(
                            "SELECT 1 FROM servico_migracao_redb WHERE id = 1 LIMIT 1",
                        )
                        .fetch_optional(&p)
                        .await
                        .ok()
                        .flatten();
                        p.close().await;
                        ok.is_some()
                    }
                    Err(_) => false,
                }
            } else {
                false
            };
            if !ja_migrado_dest {
                return Err(format!(
                    "importar-redb abortado: destino {} já contém {:?} enquanto {} ainda está pendente de consolidação; remova o destino não migrado ou restaure o backup antes de rodar novamente",
                    pasta_bancos.display(),
                    existentes,
                    pasta_n2_bancos.display()
                ));
            }
        } else {
            // Consolida atômica e integralmente via arquivos temporários: se qualquer VACUUM INTO
            // falhar, nenhum destino parcial fica no lugar e o retry reexecuta do zero.
            let mut preparados: Vec<(PathBuf, PathBuf)> = Vec::new();
            for nome in arquivos_n2 {
                let tmp = pasta_bancos.join(format!(".import-tmp-{nome}"));
                let _ = fs::remove_file(&tmp);
                let orig = pasta_n2_bancos.join(nome);
                if orig.is_file() {
                    if let Err(e) = vacuum_into_arquivo(&orig, &tmp).await {
                        for (t, _) in &preparados {
                            let _ = fs::remove_file(t);
                        }
                        let _ = fs::remove_file(&tmp);
                        return Err(e);
                    }
                    preparados.push((tmp, pasta_bancos.join(nome)));
                }
            }
            for (tmp, dest) in preparados {
                fs::rename(&tmp, &dest).map_err(|e| {
                    format!("consolidar {} -> {}: {e}", tmp.display(), dest.display())
                })?;
            }
            consolidou_n2 = true;
        }
    }

    let raiz_areas = cfg
        .raiz_areas
        .clone()
        .unwrap_or_else(|| cfg.pasta_dados.join("areas"));
    let bancos = abrir_conjunto_bancos_com_raiz(&pasta_bancos, Some(&raiz_areas))
        .await
        .map_err(|r| format!("abrir bancos SQLite unificados: {}", r.mensagem))?;
    // Restaura 0700 (esquema::garantir_dir_dados usa 0750; S-37 / TC3-02 exigem 0700).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pasta_bancos, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("ajustar 0700 em {}: {e}", pasta_bancos.display()))?;
    }

    // Idempotência (CTM-25 / M1 revisão 2208): se já concluído antes, conclui eventuais renames
    // `.guardar-7d` pendentes de uma queda anterior entre a gravação da marca e o passo 4.
    let ja: Option<(i64, String)> =
        sqlx::query_as("SELECT concluida_em, detalhe_json FROM servico_migracao_redb WHERE id = 1")
            .fetch_optional(&bancos.nucleo.pool)
            .await
            .map_err(|e| format!("ler servico_migracao_redb: {e}"))?;
    if let Some((migrado_em, resumo_ant)) = ja {
        let pendentes = listar_convites_pendentes(&bancos.nucleo.pool).await?;
        let resumo_val: Value = serde_json::from_str(&resumo_ant).unwrap_or(Value::Null);
        bancos.fechar().await;
        let renomeados = arquivar_legados_guardar_7d(
            &pasta_bancos,
            &pasta_n2_bancos,
            pasta_n2_bancos != pasta_bancos && pasta_n2_bancos.exists(),
        )?;
        return Ok(json!({
            "ok": true,
            "ja_migrado": true,
            "migrado_em": migrado_em,
            "contas_convite_pendente": pendentes,
            "resumo_anterior": resumo_val,
            "arquivos_guardados_7d": renomeados,
        }));
    }

    let agora = util::agora_unix();
    let arq_estado = pasta_bancos.join("estado.redb");
    let arq_eventos = pasta_bancos.join("eventos.redb");
    let tem_estado = arq_estado.exists();
    let tem_eventos = arq_eventos.exists();

    let dados = ler_dados_redb(&arq_estado, &arq_eventos, cfg, agora)?;

    // C3-40.5(h): passa `pessoa` das contas antigas para minúsculas e aborta sem gravar nada
    // se duas contas do estado antigo colidirem na mesma `pessoa` normalizada.
    let mut vistas_contas: HashMap<String, String> = HashMap::with_capacity(dados.contas.len());
    for (k, v) in &dados.contas {
        let bruta = v["pessoa"].as_str().filter(|s| !s.is_empty()).unwrap_or(k);
        let norm = bruta.trim().to_lowercase();
        if norm.is_empty() || norm.len() > 128 {
            bancos.fechar().await;
            return Err(format!(
                "importar-redb abortado: conta com pessoa inválida no estado.redb: {bruta:?}"
            ));
        }
        if let Some(ant) = vistas_contas.insert(norm.clone(), bruta.to_owned()) {
            bancos.fechar().await;
            return Err(format!(
                "importar-redb abortado: colisão de pessoa após minúsculas em estado.redb ({ant:?} e {bruta:?} -> {norm:?})"
            ));
        }
    }

    // Pré-calcula mapeamento `(evento_id -> seq_global)` em leitura pura sobre `eventos.db`,
    // reaproveitando `evento_id` já existente (retry idempotente) e garantindo que o piso de
    // `eventos_outbox` fique em `max(ultimo_seq_global, ultimo_ev_id)` para evitar colisão em
    // `UNIQUE(evento_id)` quando `eventos.redb` tiver lacunas de retenção S-38.
    let base_seq: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
            .fetch_one(&bancos.eventos.pool)
            .await
            .map_err(|e| format!("ler MAX(seq_global): {e}"))?;
    let base_ev: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(evento_id), 0) FROM eventos_consumo")
            .fetch_one(&bancos.eventos.pool)
            .await
            .map_err(|e| format!("ler MAX(evento_id): {e}"))?;
    let linhas_existentes: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT evento_id, seq_global FROM eventos_consumo WHERE evento_id IS NOT NULL",
    )
    .fetch_all(&bancos.eventos.pool)
    .await
    .map_err(|e| format!("ler eventos_consumo existentes: {e}"))?;
    let mut existentes_por_ev: HashMap<u64, i64> = HashMap::with_capacity(linhas_existentes.len());
    for (ev_i, sg_i) in linhas_existentes {
        if ev_i > 0 {
            existentes_por_ev.insert(ev_i as u64, sg_i);
        }
    }

    let mut mapa_seq_por_ev: HashMap<u64, i64> = HashMap::with_capacity(dados.eventos.len());
    let mut prox_seq = base_seq;
    let mut ultimo_ev_id: u64 = base_ev.max(0) as u64;
    for (ev_id, _, _) in &dados.eventos {
        let sg = if let Some(&ja_sg) = existentes_por_ev.get(ev_id) {
            ja_sg
        } else {
            prox_seq += 1;
            prox_seq
        };
        mapa_seq_por_ev.insert(*ev_id, sg);
        if *ev_id > ultimo_ev_id {
            ultimo_ev_id = *ev_id;
        }
    }
    let ultimo_seq_global = prox_seq;
    let piso_outbox = ultimo_seq_global.max(ultimo_ev_id as i64);
    let qtd_eventos = dados.eventos.len() as u64;
    let qtd_auditoria = dados.auditoria.len() as u64;

    // 1. Transação atômica em `nucleo.db` PRIMEIRO: contas (`ON CONFLICT`), nos, sessoes,
    // permissoes, idempotencia_http, credenciais, equipe_filhas, dedup e cursor outbox.
    // Se qualquer validação/colisão falhar em `nucleo.db`, `eventos.db` ainda não foi tocado,
    // preservando retry 100% limpo.
    let mut contas_promovidas = 0u64;
    let resumo_gravacao = json!({
        "contas": dados.contas.len(),
        "nos": dados.nos.len(),
        "sessoes": dados.sessoes.len(),
        "permissoes": dados.permissoes.len(),
        "idempotencia": dados.idem.len(),
        "credenciais": dados.credenciais.len(),
        "equipe_filhas": dados.equipe_filhas.len(),
        "eventos": qtd_eventos,
        "auditoria": qtd_auditoria,
        "ultimo_seq_global": ultimo_seq_global,
        "ultimo_evento_id": ultimo_ev_id,
        "piso_outbox": piso_outbox,
        "consolidou_n2": consolidou_n2,
    });
    {
        let mut conn_n = bancos
            .nucleo
            .pool
            .acquire()
            .await
            .map_err(|e| format!("adquirir conexão nucleo.db: {e}"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn_n)
            .await
            .map_err(|e| format!("BEGIN nucleo.db: {e}"))?;

        let r: Result<(), String> = async {
            for (k, v) in &dados.contas {
                let pessoa_bruta = v["pessoa"].as_str().filter(|s| !s.is_empty()).unwrap_or(k);
                let pessoa = pessoa_bruta.trim().to_lowercase();
                let existente: Option<(String, Option<String>, Option<i64>)> = sqlx::query_as(
                    "SELECT email, senha_hash, desativado_em FROM auth_contas WHERE pessoa = ?1",
                )
                .bind(&pessoa)
                .fetch_optional(&mut *conn_n)
                .await
                .map_err(|e| format!("consultar email auth_contas {pessoa}: {e}"))?;
                let (email_existente, senha_existente, desativado_existente) = match existente {
                    Some((em, sh, des)) => (Some(em), sh, des),
                    None => (None, None, None),
                };
                let email = match email_existente {
                    Some(e) => e,
                    None => {
                        let cand = email_canonico(&pessoa);
                        let ocupado: Option<String> = sqlx::query_scalar(
                            "SELECT pessoa FROM auth_contas WHERE lower(email) = lower(?1) AND pessoa != ?2 LIMIT 1",
                        )
                        .bind(&cand)
                        .bind(&pessoa)
                        .fetch_optional(&mut *conn_n)
                        .await
                        .map_err(|e| format!("verificar email auth_contas {pessoa}: {e}"))?;
                        if let Some(dono_ant) = ocupado {
                            return Err(format!(
                                "importar-redb: e-mail {cand:?} da conta {pessoa:?} colide com conta existente {dono_ant:?}"
                            ));
                        }
                        cand
                    }
                };
                let nome_raw = v["nome"].as_str().unwrap_or(&pessoa);
                let nome: String = if nome_raw.is_empty() {
                    pessoa.chars().take(120).collect()
                } else {
                    nome_raw.chars().take(120).collect()
                };
                let papel = match v["papel"].as_str() {
                    Some("administrador") => "administrador",
                    _ => "usuario",
                };
                let senha_hash = v["senha_hash"]
                    .as_str()
                    .filter(|s| s.starts_with("$argon2id$v=19$"));
                let atualizado = unix_de_rfc3339_ou(v["atualizada_em"].as_str(), agora);
                let (estado, desativado_em) = resolver_estado_e_desativado_conta(
                    v,
                    senha_hash.is_some() || senha_existente.is_some(),
                    desativado_existente,
                    atualizado,
                );
                // C3-40.5(h) + BF-11: preserva `email` e `desativado_em` e respeita `v["estado"]`.
                sqlx::query(
                    "INSERT INTO auth_contas \
                     (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
                      versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
                     VALUES (?1, ?2, ?3, ?4, 'completo', ?5, 'local', ?6, 1, 1, ?7, ?7, ?8) \
                     ON CONFLICT(pessoa) DO UPDATE SET \
                         nome = excluded.nome, \
                         papel = excluded.papel, \
                         estado = excluded.estado, \
                         senha_hash = COALESCE(excluded.senha_hash, auth_contas.senha_hash), \
                         versao_seguranca = auth_contas.versao_seguranca + 1, \
                         atualizado_em = excluded.atualizado_em, \
                         desativado_em = CASE \
                             WHEN excluded.estado = 'suspensa' \
                                 THEN COALESCE(auth_contas.desativado_em, excluded.desativado_em) \
                             ELSE NULL \
                         END",
                )
                .bind(&pessoa)
                .bind(&email)
                .bind(&nome)
                .bind(papel)
                .bind(estado)
                .bind(senha_hash)
                .bind(atualizado)
                .bind(desativado_em)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar auth_contas {pessoa}: {e}"))?;
                if estado == "ativa" {
                    contas_promovidas += 1;
                }
            }

            for (k, v_str) in &dados.meta {
                sqlx::query(
                    "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                     VALUES (?1, ?2, ?3) \
                     ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
                )
                .bind(k)
                .bind(v_str)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_meta {k}: {e}"))?;
            }
            if ultimo_ev_id > 0 {
                sqlx::query(
                    "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                     VALUES ('ultimo_evento_id', ?1, ?2) \
                     ON CONFLICT(chave) DO UPDATE SET \
                         valor_json = CAST(MAX(COALESCE(CAST(servico_meta.valor_json AS INTEGER), 0), CAST(excluded.valor_json AS INTEGER)) AS TEXT), \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(ultimo_ev_id.to_string())
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("gravar ultimo_evento_id: {e}"))?;
            }

            for (k, v) in &dados.nos {
                let raw = serde_json::to_string(v).map_err(|e| e.to_string())?;
                let dono = v["dono"].as_str().unwrap_or_default();
                let estado = v["estado"].as_str().unwrap_or("ativo");
                let ultimo_seq = v["ultimo_seq"].as_i64().unwrap_or(0).max(0);
                let epoca = v["epoca"].as_i64().unwrap_or(0).max(0);
                let criado_em = v["criado_em"].as_str().unwrap_or_default();
                sqlx::query(
                    "INSERT INTO servico_nos \
                     (no_id, dono, estado, ultimo_seq, epoca, dados_json, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT(no_id) DO UPDATE SET \
                         dono = excluded.dono, estado = excluded.estado, ultimo_seq = excluded.ultimo_seq, \
                         epoca = excluded.epoca, dados_json = excluded.dados_json, atualizado_em = excluded.atualizado_em",
                )
                .bind(k)
                .bind(dono)
                .bind(estado)
                .bind(ultimo_seq)
                .bind(epoca)
                .bind(&raw)
                .bind(criado_em)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_nos {k}: {e}"))?;
            }

            for (k, v) in &dados.sessoes {
                let raw = serde_json::to_string(v).map_err(|e| e.to_string())?;
                let no_id = v["no"].as_str().unwrap_or_default();
                let dono = v["dono_sessao"].as_str().unwrap_or_default();
                let area = v["area"].as_str().unwrap_or_default();
                let estado = v["estado"].as_str().unwrap_or("livre");
                sqlx::query(
                    "INSERT INTO servico_sessoes \
                     (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT(sessao_id) DO UPDATE SET \
                         no_id = excluded.no_id, dono_sessao = excluded.dono_sessao, area_id = excluded.area_id, \
                         estado = excluded.estado, dados_json = excluded.dados_json, \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(k)
                .bind(no_id)
                .bind(dono)
                .bind(area)
                .bind(estado)
                .bind(&raw)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_sessoes {k}: {e}"))?;
            }

            for (mae, filha) in &dados.equipe_filhas {
                sqlx::query(
                    "INSERT INTO servico_sessoes_filhas (mae_sessao, filha_sessao) VALUES (?1, ?2) \
                     ON CONFLICT(mae_sessao, filha_sessao) DO NOTHING",
                )
                .bind(mae)
                .bind(filha)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_sessoes_filhas: {e}"))?;
            }

            for (k, v) in &dados.permissoes {
                let raw = serde_json::to_string(v).map_err(|e| e.to_string())?;
                let (sid, pid) = parse_chave_permissao(k);
                let sessao_id = if sid.is_empty() {
                    v["sessao"].as_str().unwrap_or_default()
                } else {
                    sid
                };
                let pedido_id = if pid.is_empty() {
                    v["pedido"].as_str().unwrap_or(k)
                } else {
                    pid
                };
                let no_id = v["no"].as_str().unwrap_or_default();
                sqlx::query(
                    "INSERT INTO servico_permissoes (sessao_id, pedido_id, no_id, dados_json, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(sessao_id, pedido_id) DO UPDATE SET \
                         no_id = excluded.no_id, dados_json = excluded.dados_json",
                )
                .bind(sessao_id)
                .bind(pedido_id)
                .bind(no_id)
                .bind(&raw)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_permissoes: {e}"))?;
            }

            for (k, v) in &dados.credenciais {
                let raw = serde_json::to_string(v).map_err(|e| e.to_string())?;
                let sessao_id = v["sessao"].as_str().unwrap_or_default();
                let expira = v["expira_unix"].as_i64().unwrap_or(agora);
                sqlx::query(
                    "INSERT INTO servico_ferramentas_credenciais \
                     (resumo, sessao_id, expira_unix, dados_json) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(resumo) DO UPDATE SET \
                         sessao_id = excluded.sessao_id, expira_unix = excluded.expira_unix, \
                         dados_json = excluded.dados_json",
                )
                .bind(k)
                .bind(sessao_id)
                .bind(expira)
                .bind(&raw)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_ferramentas_credenciais: {e}"))?;
            }

            for (k, v) in &dados.idem {
                let raw = serde_json::to_string(v).map_err(|e| e.to_string())?;
                let pessoa = v["pessoa"].as_str().unwrap_or_default();
                let rota = v["rota"].as_str().unwrap_or_default();
                let metodo = v["metodo"]
                    .as_str()
                    .filter(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"))
                    .unwrap_or("POST");
                let kn = normalizar_chave_idem(k);
                let corpo_sha256 = v["corpo_sha256"]
                    .as_str()
                    .filter(|s| s.len() == 64)
                    .map(str::to_owned)
                    .unwrap_or_else(|| util::sha256_hex(raw.as_bytes()));
                let status_http = v["status_http"]
                    .as_i64()
                    .filter(|&s| (100..=599).contains(&s))
                    .unwrap_or(102);
                let criado_em = v["criada_unix"]
                    .as_i64()
                    .unwrap_or_else(|| unix_de_rfc3339_ou(v["criada_em"].as_str(), agora));
                sqlx::query(
                    "INSERT INTO idempotencia_http \
                     (pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT(pessoa, metodo, rota, idempotency_key) DO NOTHING",
                )
                .bind(pessoa)
                .bind(metodo)
                .bind(rota)
                .bind(&kn)
                .bind(&corpo_sha256)
                .bind(status_http)
                .bind(&raw)
                .bind(criado_em)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar idempotencia_http: {e}"))?;
            }

            for (no, epoca, seq, ev_id) in &dados.ev_no {
                let Some(&sg) = mapa_seq_por_ev.get(ev_id) else {
                    continue;
                };
                sqlx::query(
                    "INSERT INTO servico_eventos_dedup \
                     (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, '', ?6) \
                     ON CONFLICT(no_id, epoca, seq) DO NOTHING",
                )
                .bind(no)
                .bind(epoca)
                .bind(*seq as i64)
                .bind(*ev_id as i64)
                .bind(sg)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("importar servico_eventos_dedup: {e}"))?;
            }

            // Avança a sequência AUTOINCREMENT de `eventos_outbox` para `max(ultimo_seq_global, ultimo_ev_id)`
            // garantindo monotonicidade e zero colisão em `UNIQUE(evento_id)` mesmo quando
            // `eventos.redb` tiver lacunas de retenção S-38 (CM-29).
            if piso_outbox > 0 {
                let hora = util::agora();
                sqlx::query(
                    "INSERT INTO eventos_outbox \
                     (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em, copiado_em) \
                     VALUES (?1, NULL, '', '', '', '', 'migracao.marcador', ?2, '{}', ?3, ?3) \
                     ON CONFLICT(seq_global) DO NOTHING",
                )
                .bind(piso_outbox)
                .bind(&hora)
                .bind(agora)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("ajustar sequencia eventos_outbox: {e}"))?;
                sqlx::query(
                    "DELETE FROM eventos_outbox WHERE seq_global = ?1 AND nome = 'migracao.marcador'",
                )
                .bind(piso_outbox)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| format!("limpar marcador eventos_outbox: {e}"))?;
            }

            Ok(())
        }
        .await;

        match r {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn_n)
                    .await
                    .map_err(|e| format!("COMMIT nucleo.db: {e}"))?;
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn_n).await;
                drop(conn_n);
                bancos.fechar().await;
                return Err(e);
            }
        }
    }

    // 2. Transação atômica e idempotente em `eventos.db`: `eventos_consumo` + `registro` (auditoria).
    // Só executa depois de `nucleo.db` validar e commitar tudo; em caso de retry após queda entre
    // este COMMIT e a gravação de `servico_migracao_redb`, o marcador `migracao.redb_concluida`
    // evita qualquer duplicação de `registro` ou colisão em `UNIQUE(evento_id)`.
    {
        let mut conn_e = bancos
            .eventos
            .pool
            .acquire()
            .await
            .map_err(|e| format!("adquirir conexão eventos.db: {e}"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn_e)
            .await
            .map_err(|e| format!("BEGIN eventos.db: {e}"))?;

        let r: Result<(), String> = async {
            let ja_ev: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM registro WHERE via = 'servico' AND acao = 'migracao.redb_concluida' LIMIT 1",
            )
            .fetch_optional(&mut *conn_e)
            .await
            .map_err(|e| format!("consultar migracao.redb_concluida: {e}"))?;

            if ja_ev.is_none() {
                for (ev_id, env, ts) in &dados.eventos {
                    if existentes_por_ev.contains_key(ev_id) {
                        continue;
                    }
                    let Some(&sg) = mapa_seq_por_ev.get(ev_id) else {
                        continue;
                    };
                    let env_str = serde_json::to_string(env).map_err(|e| e.to_string())?;
                    let tam = env_str.len() as i64;
                    let sessao_id = env["sessao"].as_str().unwrap_or_default();
                    let no_id = env["no"].as_str().unwrap_or_default();
                    let area_id = env["dados"]["area"]
                        .as_str()
                        .or_else(|| env["area"].as_str())
                        .unwrap_or_default();
                    let nome = env["nome"].as_str().unwrap_or("evento");
                    let hora = env["hora"].as_str().unwrap_or_default();
                    sqlx::query(
                        "INSERT INTO eventos_consumo \
                         (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                          envelope_json, tamanho_bytes, criado_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?7, ?8, ?9, ?10) \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(sg)
                    .bind(*ev_id as i64)
                    .bind(sessao_id)
                    .bind(no_id)
                    .bind(area_id)
                    .bind(nome)
                    .bind(hora)
                    .bind(&env_str)
                    .bind(tam)
                    .bind(*ts)
                    .execute(&mut *conn_e)
                    .await
                    .map_err(|e| format!("inserir eventos_consumo {ev_id}: {e}"))?;
                }

                for (_, reg) in &dados.auditoria {
                    let email = reg
                        .get("pessoa")
                        .or_else(|| reg.get("por"))
                        .or_else(|| reg.get("criador"))
                        .and_then(Value::as_str)
                        .unwrap_or("sistema");
                    let acao = reg
                        .get("tipo")
                        .and_then(Value::as_str)
                        .unwrap_or("servico.evento");
                    let alvo = reg
                        .get("no")
                        .or_else(|| reg.get("sessao"))
                        .or_else(|| reg.get("tentativa"))
                        .or_else(|| reg.get("area"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let detalhe = serde_json::to_string(reg).map_err(|e| e.to_string())?;
                    let em_ms = unix_de_rfc3339_ou(reg.get("hora").and_then(Value::as_str), agora)
                        .saturating_mul(1000);
                    sqlx::query(
                        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                         VALUES (?1, 'servico', ?2, ?3, ?4, ?5)",
                    )
                    .bind(email)
                    .bind(acao)
                    .bind(alvo)
                    .bind(&detalhe)
                    .bind(em_ms)
                    .execute(&mut *conn_e)
                    .await
                    .map_err(|e| format!("inserir registro auditoria: {e}"))?;
                }

                let detalhe_fim = json!({
                    "tipo": "migracao.redb_concluida",
                    "hora": util::agora(),
                    "contas": dados.contas.len(),
                    "nos": dados.nos.len(),
                    "sessoes": dados.sessoes.len(),
                    "permissoes": dados.permissoes.len(),
                    "idempotencia": dados.idem.len(),
                    "credenciais": dados.credenciais.len(),
                    "eventos": qtd_eventos,
                    "auditoria": qtd_auditoria,
                    "consolidou_n2": consolidou_n2,
                })
                .to_string();
                sqlx::query(
                    "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                     VALUES ('sistema', 'servico', 'migracao.redb_concluida', 'bancos', ?1, ?2)",
                )
                .bind(&detalhe_fim)
                .bind(agora.saturating_mul(1000))
                .execute(&mut *conn_e)
                .await
                .map_err(|e| format!("gravar auditoria migracao.redb_concluida: {e}"))?;
            }

            Ok(())
        }
        .await;

        match r {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn_e)
                    .await
                    .map_err(|e| format!("COMMIT eventos.db: {e}"))?;
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn_e).await;
                drop(conn_e);
                bancos.fechar().await;
                return Err(e);
            }
        }
    }

    // 3. Marca final idempotente em `nucleo.db` somente após `nucleo.db` e `eventos.db` commitados.
    let qtd_pendentes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auth_contas WHERE estado = 'convite_pendente'")
            .fetch_one(&bancos.nucleo.pool)
            .await
            .map_err(|e| format!("contar convite_pendente: {e}"))?;
    sqlx::query(
        "INSERT INTO servico_migracao_redb \
         (id, origem_dir, concluida_em, contas_migradas, contas_convite_pendente, \
          nos_migrados, sessoes_migradas, permissoes_migradas, credenciais_migradas, \
          idempotencia_migradas, auditoria_migrada, eventos_migrados, ultimo_seq_global, detalhe_json) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(pasta_bancos.display().to_string())
    .bind(agora)
    .bind(dados.contas.len() as i64)
    .bind(qtd_pendentes)
    .bind(dados.nos.len() as i64)
    .bind(dados.sessoes.len() as i64)
    .bind(dados.permissoes.len() as i64)
    .bind(dados.credenciais.len() as i64)
    .bind(dados.idem.len() as i64)
    .bind(qtd_auditoria as i64)
    .bind(qtd_eventos as i64)
    .bind(piso_outbox.max(0))
    .bind(resumo_gravacao.to_string())
    .execute(&bancos.nucleo.pool)
    .await
    .map_err(|e| format!("gravar servico_migracao_redb: {e}"))?;

    verificar_integridade_pool("nucleo.db", &bancos.nucleo.pool).await?;
    verificar_integridade_pool("eventos.db", &bancos.eventos.pool).await?;

    let contas_convite_pendente = listar_convites_pendentes(&bancos.nucleo.pool).await?;
    bancos.fechar().await;

    // 4. Renomeia `.redb` (e `nucleo-n2/bancos` se consolidado) guardando por 7 dias (CM-2.3).
    let _ = (tem_estado, tem_eventos);
    let renomeados = arquivar_legados_guardar_7d(&pasta_bancos, &pasta_n2_bancos, consolidou_n2)?;

    Ok(json!({
        "ok": true,
        "ja_migrado": false,
        "bancos": pasta_bancos.display().to_string(),
        "consolidou_n2": consolidou_n2,
        "contas_importadas": dados.contas.len(),
        "contas_promovidas_ativas": contas_promovidas,
        "contas_convite_pendente": contas_convite_pendente,
        "nos": dados.nos.len(),
        "sessoes": dados.sessoes.len(),
        "permissoes": dados.permissoes.len(),
        "idempotencia": dados.idem.len(),
        "credenciais": dados.credenciais.len(),
        "equipe_filhas": dados.equipe_filhas.len(),
        "eventos": qtd_eventos,
        "auditoria": qtd_auditoria,
        "ultimo_seq_global": ultimo_seq_global,
        "ultimo_evento_id": ultimo_ev_id,
        "piso_outbox": piso_outbox,
        "arquivos_guardados_7d": renomeados,
    }))
}

/// Renomeia idempotentemente `estado.redb`, `eventos.redb` e `nucleo-n2/bancos` remanescentes
/// para `*.migrado-<ts>.guardar-7d` (`CM-2.3` + M1 da revisão `2208`).
fn arquivar_legados_guardar_7d(
    pasta_bancos: &Path,
    pasta_n2_bancos: &Path,
    arquivar_n2: bool,
) -> Result<Vec<String>, String> {
    let arq_estado = pasta_bancos.join("estado.redb");
    let arq_eventos = pasta_bancos.join("eventos.redb");
    let precisa =
        arq_estado.exists() || arq_eventos.exists() || (arquivar_n2 && pasta_n2_bancos.exists());
    if !precisa {
        return Ok(Vec::new());
    }
    let sufixo = format!(".migrado-{}.guardar-7d", timestamp_utc_arquivo());
    let mut renomeados: Vec<String> = Vec::new();
    for arq in [&arq_estado, &arq_eventos] {
        if arq.exists() {
            let novo = PathBuf::from(format!("{}{sufixo}", arq.display()));
            fs::rename(arq, &novo)
                .map_err(|e| format!("renomear {} -> {}: {e}", arq.display(), novo.display()))?;
            renomeados.push(novo.display().to_string());
        }
    }
    if arquivar_n2 && pasta_n2_bancos.exists() {
        let novo = PathBuf::from(format!("{}{sufixo}", pasta_n2_bancos.display()));
        fs::rename(pasta_n2_bancos, &novo).map_err(|e| {
            format!(
                "renomear {} -> {}: {e}",
                pasta_n2_bancos.display(),
                novo.display()
            )
        })?;
        renomeados.push(novo.display().to_string());
    }
    Ok(renomeados)
}

pub fn cli_importar_redb(args: &[String]) -> Result<String, String> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| USO_IMPORTAR_REDB.to_owned())?;
                cfg_path = Some(PathBuf::from(v));
                i += 2;
            }
            outro => {
                return Err(format!(
                    "argumento desconhecido: {outro}\n{USO_IMPORTAR_REDB}"
                ));
            }
        }
    }
    let caminho = cfg_path.ok_or_else(|| USO_IMPORTAR_REDB.to_owned())?;
    let cfg = Config::ler(&caminho)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime importar-redb: {e}"))?;
    let resumo = rt.block_on(executar_importar_redb(&cfg))?;
    serde_json::to_string_pretty(&resumo).map_err(|e| e.to_string())
}

fn resolver_estado_e_desativado_conta(
    v: &Value,
    tem_senha_efetiva: bool,
    desativado_existente: Option<i64>,
    atualizado: i64,
) -> (&'static str, Option<i64>) {
    let estado = match v["estado"].as_str().map(str::trim) {
        Some("convite_pendente") => "convite_pendente",
        Some("suspensa") if tem_senha_efetiva => "suspensa",
        Some("ativa") if tem_senha_efetiva => "ativa",
        Some("suspensa" | "ativa") => "convite_pendente",
        _ if tem_senha_efetiva => "ativa",
        _ => "convite_pendente",
    };
    if estado != "suspensa" {
        return (estado, None);
    }
    let desativado_json = v["desativado_em"].as_i64().filter(|t| *t > 0).or_else(|| {
        v["desativado_em"]
            .as_str()
            .map(|s| unix_de_rfc3339_ou(Some(s), 0))
            .filter(|t| *t > 0)
    });
    (
        "suspensa",
        desativado_existente
            .or(desativado_json)
            .or(Some(atualizado)),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    #[test]
    fn bf11_mapeia_estado_e_preserva_desativado_em() {
        assert_eq!(
            resolver_estado_e_desativado_conta(
                &json!({ "estado": "convite_pendente" }),
                true,
                Some(1_600_000_000),
                1_700_000_000,
            ),
            ("convite_pendente", None)
        );
        assert_eq!(
            resolver_estado_e_desativado_conta(
                &json!({ "estado": "suspensa", "desativado_em": 1_650_000_000 }),
                true,
                Some(1_600_000_000),
                1_700_000_000,
            ),
            ("suspensa", Some(1_600_000_000))
        );
        assert_eq!(
            resolver_estado_e_desativado_conta(
                &json!({ "estado": "suspensa" }),
                true,
                None,
                1_700_000_000,
            ),
            ("suspensa", Some(1_700_000_000))
        );
        assert_eq!(
            resolver_estado_e_desativado_conta(
                &json!({ "estado": "ativa" }),
                true,
                Some(1_600_000_000),
                1_700_000_000,
            ),
            ("ativa", None)
        );
        // Sem senha efetiva, `suspensa`/`ativa` cai para `convite_pendente` respeitando CHECK do banco.
        assert_eq!(
            resolver_estado_e_desativado_conta(
                &json!({ "estado": "suspensa" }),
                false,
                None,
                1_700_000_000
            ),
            ("convite_pendente", None)
        );
    }
}
