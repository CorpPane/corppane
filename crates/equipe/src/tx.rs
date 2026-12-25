//! Transação `BEGIN IMMEDIATE` protegida por [`nucleo_fundacao::banco::GuardaTxImediata`]
//! (`Send`-safe sob `tokio::spawn` e resiliente a cancelamento/`Drop` no `sqlx-sqlite 0.8.6`).

use nucleo_fundacao::recusa::Recusa;

/// Executa um bloco assíncrono em transação exclusiva `BEGIN IMMEDIATE` sobre `pool`,
/// evitando `SQLITE_BUSY_SNAPSHOT` (517) em upgrades `SELECT -> WRITE` sob WAL concorrente
/// e protegendo a conexão contra vazamento de transação em cancelamento/`Drop`.
///
/// - `Ok(valor)`: confirma com `COMMIT`, marca a guarda limpa se `!is_in_transaction()` e devolve `Ok(valor)`.
/// - `Err(recusa)`: executa `ROLLBACK` explícito, marca a guarda limpa somente se o rollback concluiu e
///   `!is_in_transaction()`, e devolve `Err(recusa)`.
/// - Cancelamento/`Drop`: [`nucleo_fundacao::banco::GuardaTxImediata::drop`] fecha a conexão com
///   `close_on_drop()` sem devolvê-la ao pool.
macro_rules! tx_imediata {
    ($pool:expr, |$tx:ident| $corpo:expr) => {{
        match nucleo_fundacao::banco::adquirir_conexao_tx_limpa($pool).await {
            Err(__e) => Err(nucleo_fundacao::recusa::Recusa::erro_interno(
                __e.to_string(),
            )),
            Ok(mut __guarda) => {
                let mut __tx_fechada_ok = false;
                let __res: Result<_, nucleo_fundacao::recusa::Recusa> =
                    match sqlx::Connection::begin_with(&mut *__guarda, "BEGIN IMMEDIATE").await {
                        Err(__e) => Err(nucleo_fundacao::recusa::Recusa::erro_interno(
                            __e.to_string(),
                        )),
                        Ok(mut __tx) => {
                            let __res_corpo: Result<_, nucleo_fundacao::recusa::Recusa> = async {
                                let $tx: &mut sqlx::SqliteConnection = &mut __tx;
                                $corpo
                            }
                            .await;
                            match __res_corpo {
                                Ok(__valor) => match __tx.commit().await {
                                    Ok(()) => {
                                        __tx_fechada_ok = true;
                                        Ok(__valor)
                                    }
                                    Err(__e) => Err(nucleo_fundacao::recusa::Recusa::erro_interno(
                                        __e.to_string(),
                                    )),
                                },
                                Err(__erro) => {
                                    if __tx.rollback().await.is_ok() {
                                        __tx_fechada_ok = true;
                                    }
                                    Err(__erro)
                                }
                            }
                        }
                    };
                if __tx_fechada_ok {
                    __guarda.marcar_limpa_se_fora_tx();
                }
                drop(__guarda);
                __res
            }
        }
    }};
}

pub(crate) use tx_imediata;

/// Mapeia erro de escrita SQLite convertendo violação de unicidade
/// (`UNIQUE` / `SQLITE_CONSTRAINT_UNIQUE` 2067) em `409 Conflict` (`Recusa::conflito`)
/// em vez de `500 Internal Server Error`.
pub(crate) fn erro_escrita_unicidade(e: sqlx::Error, mensagem_conflito: &str) -> Recusa {
    if let sqlx::Error::Database(ref db) = e
        && (db.is_unique_violation() || db.code().as_deref() == Some("2067"))
    {
        return Recusa::conflito(mensagem_conflito);
    }
    Recusa::erro_interno(e.to_string())
}
