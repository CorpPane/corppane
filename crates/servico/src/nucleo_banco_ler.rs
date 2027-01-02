//! Ferramenta MCP `orq_banco_ler`: consulta SQLite estritamente somente leitura nos bancos do
//! núcleo (`nucleo`, `eventos`, `busca`), com lista de bloqueio para tabelas e colunas sensíveis,
//! validação de comando único e teto de linhas/bytes.

use std::collections::HashSet;
use std::path::PathBuf;

use futures_util::TryStreamExt;
use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{ContextoChamadaMcp, FutMcp, PortaFerramentaMcp};
use serde_json::{Map, Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteRow};
use sqlx::{Column, Connection, Row, SqlitePool, TypeInfo, ValueRef};

const MAX_LINHAS: usize = 200;
const PADRAO_LINHAS: usize = 50;
const MAX_JSON_BYTES: usize = 32 * 1024;
const MAX_TEXTO_CELULA_CHARS: usize = 1_500;

/// Tabelas (ou prefixos/nomes) cujo acesso é bloqueado nesta ferramenta de leitura.
const TABELAS_BLOQUEADAS: &[&str] = &[
    "cofre",
    "chaves_api",
    "tokens",
    "credenciais",
    "passkeys",
    "webauthn",
    "sessoes_http",
    "mcp_externo_tokens",
    "mcp_tokens_externos",
    "roteador_tokens_externos",
    "agentes_contas_logins",
    "auth_passkeys",
    "auth_sessoes",
    "auth_desafios",
    "auth_tokens",
    "cofre_itens",
    "cofre_versoes",
    "nuvem_chaves",
    "proxies_credenciais",
];

/// Trechos proibidos no SQL (escrita, metadados mutáveis ou nomes sensíveis).
const TRECHOS_SQL_PROIBIDOS: &[&str] = &[
    "segredo",
    "senha",
    "password",
    "ciphertext",
    "nonce",
    "token_hash",
    "chave_cifrada",
    "chave_api",
    "writable_schema",
    "sqlite_master",
    "sqlite_schema",
    "sqlite_temp_schema",
];

/// Verbos SQL que jamais podem aparecer fora de literais entre aspas simples.
const VERBOS_BLOQUEADOS: &[&str] = &[
    "insert",
    "update",
    "delete",
    "replace",
    "drop",
    "alter",
    "create",
    "attach",
    "detach",
    "vacuum",
    "reindex",
    "begin",
    "commit",
    "rollback",
    "savepoint",
    "release",
    "load_extension",
];

pub(crate) struct PortaBancoLerMcp {
    pub nucleo: SqlitePool,
    pub eventos: SqlitePool,
    pub busca: SqlitePool,
}

impl PortaFerramentaMcp for PortaBancoLerMcp {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            if ctx.externo.is_some() {
                return Err(Recusa::proibido(
                    "orq_banco_ler é restrita a conversas internas autenticadas.",
                ));
            }
            let banco = args
                .get("banco")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("nucleo");
            let pool = match banco {
                "nucleo" => &self.nucleo,
                "eventos" => &self.eventos,
                "busca" => &self.busca,
                outro => {
                    return Err(Recusa::entrada_invalida(format!(
                        "Banco inválido \"{outro}\". Use: nucleo, eventos ou busca."
                    )));
                }
            };
            let sql_raw = args
                .get("sql")
                .and_then(Value::as_str)
                .ok_or_else(|| Recusa::entrada_invalida("Informe a consulta em `sql`."))?;
            let limite = args
                .get("limite")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, MAX_LINHAS))
                .unwrap_or(PADRAO_LINHAS);

            let sql = validar_sql_somente_leitura(sql_raw)?;
            executar_leitura_segura(pool, banco, &sql, limite).await
        })
    }
}

/// Extrai os tokens alfanuméricos/`_` minúsculos fora de strings SQL entre aspas simples,
/// recusando comentários (`--`, `/*`), múltiplas instruções (`;`) e comandos fora de leitura.
fn formatar_erro_sql(e: impl std::fmt::Display) -> Recusa {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no such table") || lower.contains("no such column") {
        Recusa::entrada_invalida(format!(
            "Erro SQL: {msg}. Dica: consulte o schema com SELECT name FROM pragma_table_list WHERE name LIKE '%...' e SELECT name, type FROM pragma_table_info('tabela')."
        ))
    } else {
        Recusa::entrada_invalida(format!("Erro SQL: {msg}"))
    }
}

pub fn validar_sql_somente_leitura(sql_raw: &str) -> Result<String, Recusa> {
    let trimmed = sql_raw.trim();
    if trimmed.is_empty() {
        return Err(Recusa::entrada_invalida("`sql` não pode ser vazio."));
    }
    if trimmed.chars().count() > 4000 {
        return Err(Recusa::entrada_invalida("`sql` excede 4000 caracteres."));
    }

    // Remove no máximo um `;` final após espaços.
    let sem_ponto_virgula_final = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();
    if sem_ponto_virgula_final.is_empty() {
        return Err(Recusa::entrada_invalida("`sql` não pode ser vazio."));
    }

    let bytes = sem_ponto_virgula_final.as_bytes();
    let mut tokens: Vec<String> = Vec::new();
    let mut atual = String::new();
    let mut i = 0usize;
    let mut em_aspas_simples = false;

    while i < bytes.len() {
        let b = bytes[i];
        if em_aspas_simples {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                em_aspas_simples = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            if !atual.is_empty() {
                tokens.push(std::mem::take(&mut atual));
            }
            em_aspas_simples = true;
            i += 1;
            continue;
        }
        if b == b';' {
            return Err(Recusa::proibido(
                "Apenas uma instrução SQL por chamada é permitida.",
            ));
        }
        if (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
            || (b == b'/' && bytes.get(i + 1) == Some(&b'*'))
        {
            return Err(Recusa::proibido(
                "Comentários SQL (-- ou /* */) não são permitidos em orq_banco_ler.",
            ));
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            atual.push((b as char).to_ascii_lowercase());
        } else if !atual.is_empty() {
            tokens.push(std::mem::take(&mut atual));
        }
        i += 1;
    }
    if em_aspas_simples {
        return Err(Recusa::entrada_invalida("String SQL não fechada."));
    }
    if !atual.is_empty() {
        tokens.push(atual);
    }

    let primeiro = tokens
        .first()
        .map(String::as_str)
        .ok_or_else(|| Recusa::entrada_invalida("Consulta SQL sem comando inicial."))?;

    match primeiro {
        "select" | "with" => {}
        "explain" => {
            let segundo = tokens.get(1).map(String::as_str);
            let terceiro = tokens.get(2).map(String::as_str);
            if !(segundo == Some("query") && terceiro == Some("plan")) {
                return Err(Recusa::proibido(
                    "Em EXPLAIN só `EXPLAIN QUERY PLAN ...` é permitido.",
                ));
            }
        }
        "pragma" => {
            let alvo = tokens.get(1).map(String::as_str).unwrap_or("");
            if !matches!(alvo, "table_list" | "table_info" | "index_list") {
                return Err(Recusa::proibido(
                    "Em PRAGMA só `table_list`, `table_info(...)` e `index_list(...)` são permitidos.",
                ));
            }
            if sem_ponto_virgula_final.contains('=') {
                return Err(Recusa::proibido("PRAGMA com atribuição (=) bloqueado."));
            }
        }
        outro => {
            return Err(Recusa::proibido(format!(
                "Comando SQL \"{outro}\" bloqueado: apenas SELECT, WITH, EXPLAIN QUERY PLAN ou PRAGMA de catálogo."
            )));
        }
    }

    let set_tokens: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    for verbo in VERBOS_BLOQUEADOS {
        if set_tokens.contains(verbo) {
            return Err(Recusa::proibido(format!(
                "Palavra-chave SQL \"{verbo}\" bloqueada em consulta somente leitura."
            )));
        }
    }
    for tab in TABELAS_BLOQUEADAS {
        if set_tokens.contains(tab) {
            return Err(Recusa::proibido(format!(
                "Tabela sensível \"{tab}\" bloqueada em orq_banco_ler."
            )));
        }
    }
    for t in &tokens {
        if TABELAS_BLOQUEADAS.iter().any(|b| t.contains(b))
            || TRECHOS_SQL_PROIBIDOS.iter().any(|p| t.contains(p))
        {
            if matches!(
                t.as_str(),
                "sqlite_master" | "sqlite_schema" | "sqlite_temp_schema"
            ) {
                return Err(Recusa::proibido(format!(
                    "Identificador \"{t}\" bloqueado em orq_banco_ler. Use `SELECT name FROM pragma_table_list WHERE name LIKE '%...'` (o banco tem >200 tabelas) e `SELECT name, type FROM pragma_table_info('tabela')`."
                )));
            }
            return Err(Recusa::proibido(format!(
                "Identificador sensível \"{t}\" bloqueado em orq_banco_ler."
            )));
        }
    }

    Ok(sem_ponto_virgula_final.to_owned())
}

fn coluna_sensivel(nome: &str) -> bool {
    let min = nome.to_ascii_lowercase();
    [
        "secret",
        "segredo",
        "token",
        "senha",
        "password",
        "chave",
        "hash",
        "cipher",
        "nonce",
        "cookie",
        "credencial",
    ]
    .iter()
    .any(|p| min.contains(p))
}

fn valor_celula(row: &SqliteRow, idx: usize, sensivel: bool) -> Value {
    if sensivel {
        return json!("[REDIGIDO]");
    }
    // Em SQLite (`sqlx`), `row.column(idx).type_info()` olha o tipo declarado da coluna
    // (`sqlite3_column_decltype`), que vem `"NULL"` em colunas calculadas, literais (`SELECT 1`),
    // agregados (`COUNT(*)`) e pragmas virtuais (`pragma_table_list`). O tipo real da célula vem
    // do valor em execução (`try_get_raw`).
    let raw = match row.try_get_raw(idx) {
        Ok(r) => r,
        Err(_) => return Value::Null,
    };
    if raw.is_null() {
        return Value::Null;
    }
    let tipo = raw.type_info().name().to_ascii_uppercase();
    match tipo.as_str() {
        "INTEGER" => row
            .try_get::<Option<i64>, _>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |n| json!(n)),
        "REAL" => row
            .try_get::<Option<f64>, _>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |n| json!(n)),
        "BLOB" => row
            .try_get::<Option<Vec<u8>>, _>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |b| json!(format!("[blob {} bytes]", b.len()))),
        _ => {
            if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                return json!(cortar_chars(&s, MAX_TEXTO_CELULA_CHARS, true));
            }
            if let Ok(Some(n)) = row.try_get::<Option<i64>, _>(idx) {
                return json!(n);
            }
            if let Ok(Some(f)) = row.try_get::<Option<f64>, _>(idx) {
                return json!(f);
            }
            if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
                return json!(format!("[blob {} bytes]", b.len()));
            }
            Value::Null
        }
    }
}

async fn arquivo_sqlite(pool: &SqlitePool) -> Option<PathBuf> {
    let rows = sqlx::query("PRAGMA database_list")
        .fetch_all(pool)
        .await
        .ok()?;
    for r in rows {
        let name: String = r.try_get("name").unwrap_or_default();
        let file: String = r.try_get("file").unwrap_or_default();
        if name == "main" && !file.trim().is_empty() {
            return Some(PathBuf::from(file));
        }
    }
    None
}

async fn executar_leitura_segura(
    pool: &SqlitePool,
    banco: &str,
    sql: &str,
    limite: usize,
) -> Result<String, Recusa> {
    let teto_stream = limite.saturating_add(1);
    let mut linhas: Vec<SqliteRow> = Vec::with_capacity(teto_stream);
    if let Some(caminho) = arquivo_sqlite(pool).await {
        let opts = SqliteConnectOptions::new()
            .filename(caminho)
            .read_only(true);
        let mut conn = SqliteConnection::connect_with(&opts)
            .await
            .map_err(|e| Recusa::erro_interno(format!("Falha ao abrir banco em read-only: {e}")))?;
        let _ = sqlx::query("PRAGMA query_only = ON")
            .execute(&mut conn)
            .await;
        let mut fluxo = sqlx::query(sql).fetch(&mut conn);
        while let Some(r) = fluxo
            .try_next()
            .await
            .map_err(formatar_erro_sql)?
        {
            linhas.push(r);
            if linhas.len() >= teto_stream {
                break;
            }
        }
    } else {
        let mut fluxo = sqlx::query(sql).fetch(pool);
        while let Some(r) = fluxo
            .try_next()
            .await
            .map_err(formatar_erro_sql)?
        {
            linhas.push(r);
            if linhas.len() >= teto_stream {
                break;
            }
        }
    };

    let truncado_linhas = linhas.len() > limite;
    let total_retornado = linhas.len().min(limite);
    let mut colunas: Vec<String> = Vec::new();
    let mut registros: Vec<Value> = Vec::new();
    let mut truncado_bytes = false;
    let mut bytes_acumulados = 128usize;

    for r in linhas.into_iter().take(limite) {
        if colunas.is_empty() {
            colunas = r.columns().iter().map(|c| c.name().to_owned()).collect();
        }
        let mut obj = Map::new();
        for (idx, col) in r.columns().iter().enumerate() {
            let nome = col.name();
            let val = valor_celula(&r, idx, coluna_sensivel(nome));
            obj.insert(nome.to_owned(), val);
        }
        let item = Value::Object(obj);
        let tam = item.to_string().len() + 2;
        if bytes_acumulados + tam > MAX_JSON_BYTES {
            truncado_bytes = true;
            break;
        }
        bytes_acumulados += tam;
        registros.push(item);
    }

    let saida = json!({
        "banco": banco,
        "colunas": colunas,
        "linhas": registros,
        "total_lido": total_retornado,
        "truncado": truncado_linhas || truncado_bytes,
    });
    Ok(serde_json::to_string_pretty(&saida).unwrap_or_else(|_| "{}".to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn valida_comandos_seguros_e_bloqueia_mutacao_e_segredos() {
        assert!(validar_sql_somente_leitura("SELECT id, titulo FROM conversas LIMIT 10;").is_ok());
        assert!(validar_sql_somente_leitura("WITH x AS (SELECT 1 AS a) SELECT a FROM x").is_ok());
        assert!(validar_sql_somente_leitura("PRAGMA table_info(conversas)").is_ok());

        assert!(validar_sql_somente_leitura("DELETE FROM conversas").is_err());
        assert!(validar_sql_somente_leitura("UPDATE conversas SET titulo='x'").is_err());
        assert!(validar_sql_somente_leitura("DROP TABLE conversas").is_err());
        assert!(validar_sql_somente_leitura("ATTACH DATABASE '/tmp/x' AS x").is_err());
        assert!(validar_sql_somente_leitura("PRAGMA writable_schema = ON").is_err());
        assert!(validar_sql_somente_leitura("SELECT * FROM mcp_externo_tokens").is_err());
        assert!(validar_sql_somente_leitura("SELECT * FROM cofre_itens").is_err());
        assert!(validar_sql_somente_leitura("SELECT 1; SELECT 2").is_err());
        assert!(validar_sql_somente_leitura("SELECT 1 -- comentario").is_err());
    }

    #[tokio::test]
    async fn retorna_valores_em_colunas_calculadas_e_pragma_table_list() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE exemplo (id INTEGER PRIMARY KEY, nome TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO exemplo (id, nome) VALUES (1, 'ok')")
            .execute(&pool)
            .await
            .unwrap();

        let bruto = executar_leitura_segura(
            &pool,
            "nucleo",
            "SELECT 1 AS um, 'texto' AS s, 2.5 AS r, NULL AS vazio, (SELECT COUNT(*) FROM exemplo) AS total",
            10,
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&bruto).unwrap();
        assert_eq!(v["linhas"][0]["um"], json!(1));
        assert_eq!(v["linhas"][0]["s"], json!("texto"));
        assert_eq!(v["linhas"][0]["r"], json!(2.5));
        assert_eq!(v["linhas"][0]["vazio"], Value::Null);
        assert_eq!(v["linhas"][0]["total"], json!(1));

        let tabs = executar_leitura_segura(
            &pool,
            "nucleo",
            "SELECT name FROM pragma_table_list WHERE name = 'exemplo'",
            10,
        )
        .await
        .unwrap();
        let vt: Value = serde_json::from_str(&tabs).unwrap();
        assert_eq!(vt["linhas"][0]["name"], json!("exemplo"));
    }

    #[tokio::test]
    async fn executa_select_real_em_banco_read_only_e_redige_colunas_sensiveis() {
        let dir = tempfile::tempdir().unwrap();
        let caminho = dir.path().join("teste.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&caminho)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE items (id INTEGER PRIMARY KEY, nome TEXT, api_token TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO items (id, nome, api_token) VALUES (1, 'alpha', 'seg-123')")
            .execute(&pool)
            .await
            .unwrap();

        let porta = PortaBancoLerMcp {
            nucleo: pool.clone(),
            eventos: pool.clone(),
            busca: pool.clone(),
        };
        let ctx = ContextoChamadaMcp {
            email: "ana@exemplo.com".to_owned(),
            nome: "Ana".to_owned(),
            usuario: "ana".to_owned(),
            conversa_id: 1,
            funcionario_id: 0,
            externo: None,
            ferramentas_permitidas: None,
        };
        let out = porta
            .chamar(
                "banco_ler",
                &ctx,
                json!({ "banco": "nucleo", "sql": "SELECT id, nome, api_token FROM items" }),
            )
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["linhas"][0]["id"], 1);
        assert_eq!(v["linhas"][0]["nome"], "alpha");
        assert_eq!(v["linhas"][0]["api_token"], "[REDIGIDO]");

        let err = porta
            .chamar(
                "banco_ler",
                &ctx,
                json!({ "banco": "nucleo", "sql": "INSERT INTO items (id, nome) VALUES (2, 'x')" }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status, 403);

        let err_meta = porta
            .chamar(
                "banco_ler",
                &ctx,
                json!({ "banco": "nucleo", "sql": "SELECT name FROM sqlite_master WHERE type='table'" }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_meta.status, 403);
        assert!(err_meta.mensagem.contains("pragma_table_list"), "{}", err_meta.mensagem);
        assert!(err_meta.mensagem.contains("pragma_table_info"), "{}", err_meta.mensagem);
    }
}
