//! Migrações SQLite dos Clientes Nativos (`CADERNO-9`): a `057` de `nucleo.db` e a `009` de
//! `eventos.db`, oficiais desde o M1-WIRE-0.
//!
//! O SQL mora em `crates/fundacao/migracoes/` (`nucleo/057-clientes-nativos.sql` e
//! `eventos/009-clientes-nativos-seguranca.sql`) e entra nas listas oficiais `MIGRACOES_NUCLEO` e
//! `MIGRACOES_EVENTOS` de `nucleo_fundacao::esquema`; este módulo só abre os bancos pela cadeia
//! oficial inteira e reaplica a `057`/`009` para as provas de idempotência. Executa sempre sob:
//! - `PRAGMA foreign_keys = ON;`
//! - `PRAGMA recursive_triggers = ON;`
//!
//! Mapeamento canônico entre conceitos do `CADERNO-9` e o banco único `049` + `051` + `057` / `003` + `009`:
//! - **Aparelhos**: `sessoes_dispositivo` (`049`) + triggers de bloqueio de conta suspensa/`so_apps` (`057`).
//! - **Pareamentos**: `aparelhos_pareamento_desafios` (`049`) + `aparelhos_pareamento_meta` (`057`) + trigger de estado terminal (`057`).
//! - **Tokens de aparelho**: `aparelhos_tokens_acesso`, `aparelhos_tokens_refresh`, `aparelhos_tokens_avisos` (`049`) + `aparelhos_refresh_graca` e trigger de revogação irreversível (`057`).
//! - **DPoP anti-replay**: `dpop_jti_usados` (`057`).
//! - **Desafios Nível 3**: `auth_desafios` (`049`) + `desafios_nivel3_itens` + triggers de elegibilidade e de estado terminal (`057`; `consumido` -> `queimado` segue aberto para o anti-replay de C6/C7, mudando só `estado`).
//! - **Delta & Guarda A4**: `eventos_consumo` (`003`) + `a4_entregas_cursor` com trigger monotônico (`057`).
//! - **Uploads & Mídia Range 206**: `uploads_sessoes` (`049`) com `ultimo_patch_em` e `idx_uploads_estado_patch` (`051`) + `midias_objetos` e trigger de offset monotônico (`057`). O SHA-256 conferido fica em `midias_objetos.sha256`.
//! - **Push neutro **: `push_inscricoes`, `push_preferencias`, `estados_leitura` (`049`) + `avisos_refs_push`, `push_inscricoes_estado`, `push_foco_ativo`, `push_dedup_chaves` (`057`) + `push_entregas` (`003`) e trilha imutável `eventos_seguranca_aparelhos` + triggers append-only (`009`).

use nucleo_fundacao::banco::{Banco, MigracaoSql, abrir_banco_com_migracoes};
use nucleo_fundacao::esquema;
use sqlx::SqlitePool;

use super::ErroClienteNativo;

/// Versão (`user_version`) da migração de Clientes Nativos em `nucleo.db` (`057`).
pub const VERSAO_MIGRACAO_NUCLEO_CLIENTES_NATIVOS: u32 =
    esquema::VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO;

/// Versão (`user_version`) da trilha de segurança de aparelhos em `eventos.db` (`009`).
pub const VERSAO_MIGRACAO_EVENTOS_CLIENTES_NATIVOS: u32 =
    esquema::VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS;

/// SQL oficial da `057` (`nucleo.db`).
pub const SQL_MIGRACAO_057_NUCLEO: &str = esquema::SQL_NUCLEO_CLIENTES_NATIVOS;

/// SQL oficial da `009` (`eventos.db`).
pub const SQL_MIGRACAO_009_EVENTOS: &str = esquema::SQL_EVENTOS_CLIENTES_NATIVOS;

/// Cadeia oficial inteira de `nucleo.db` (`046`..`060`).
pub const MIGRACOES_NUCLEO_CLIENTES_NATIVOS: &[MigracaoSql<'static>] = esquema::MIGRACOES_NUCLEO;

/// Cadeia oficial inteira de `eventos.db` (`001`..`011`).
pub const MIGRACOES_EVENTOS_CLIENTES_NATIVOS: &[MigracaoSql<'static>] = esquema::MIGRACOES_EVENTOS;

/// Abre `nucleo.db` pela cadeia oficial (`046`..`060`) com `WAL`, `foreign_keys = ON` e `recursive_triggers = ON`.
pub async fn abrir_nucleo_clientes_nativos(
    arquivo: &str,
    max_conexoes: u32,
) -> Result<Banco, ErroClienteNativo> {
    abrir_banco_com_migracoes(arquivo, max_conexoes, MIGRACOES_NUCLEO_CLIENTES_NATIVOS)
        .await
        .map_err(ErroClienteNativo::from)
}

/// Abre `eventos.db` pela cadeia oficial (`001`..`011`) com `WAL`, `foreign_keys = ON` e `recursive_triggers = ON`.
pub async fn abrir_eventos_clientes_nativos(
    arquivo: &str,
    max_conexoes: u32,
) -> Result<Banco, ErroClienteNativo> {
    abrir_banco_com_migracoes(arquivo, max_conexoes, MIGRACOES_EVENTOS_CLIENTES_NATIVOS)
        .await
        .map_err(ErroClienteNativo::from)
}

/// Reaplica o SQL `sql` (`rotulo` nas mensagens) dentro de `BEGIN IMMEDIATE`, sob
/// `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON`, para provar idempotência.
async fn reaplicar_idempotente(
    pool: &SqlitePool,
    sql: &str,
    rotulo: &str,
) -> Result<(), ErroClienteNativo> {
    let mut conn = pool.acquire().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_conexao", format!("falha ao adquirir conexão: {e}"))
    })?;
    sqlx::raw_sql("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_pragma",
                format!("falha ao aplicar PRAGMAs: {e}"),
            )
        })?;
    sqlx::raw_sql("BEGIN IMMEDIATE;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_tx",
                format!("falha ao iniciar transação {rotulo}: {e}"),
            )
        })?;
    if let Err(e) = sqlx::raw_sql(sql).execute(&mut *conn).await {
        let _ = sqlx::raw_sql("ROLLBACK;").execute(&mut *conn).await;
        return Err(ErroClienteNativo::erro_interno(
            "migracao_clientes_nativos_falha",
            format!("falha ao aplicar migração {rotulo}: {e}"),
        ));
    }
    sqlx::raw_sql("COMMIT;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_commit",
                format!("falha ao commitar {rotulo}: {e}"),
            )
        })?;
    Ok(())
}

/// Reaplica explicitamente a migração `057` (`nucleo.db`) numa transação `BEGIN IMMEDIATE`.
pub async fn aplicar_migracao_057_idempotente(pool: &SqlitePool) -> Result<(), ErroClienteNativo> {
    reaplicar_idempotente(pool, SQL_MIGRACAO_057_NUCLEO, "057").await
}

/// Reaplica explicitamente a migração `009` (`eventos.db`) numa transação `BEGIN IMMEDIATE`.
pub async fn aplicar_migracao_009_idempotente(pool: &SqlitePool) -> Result<(), ErroClienteNativo> {
    reaplicar_idempotente(pool, SQL_MIGRACAO_009_EVENTOS, "009").await
}
