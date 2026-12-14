#![forbid(unsafe_code)]
//! Provas adversariais da Frente 23 (Blindagem Transversal `sqlx-sqlite 0.8.6` em `nucleo-fundacao`):
//! - Poll-stepping determinístico + `60× tokio::spawn + abort()` em `abrir_banco` (`pool=1`) e
//!   `abrir_banco_com_migracoes` (`pool=1`), provando `0` falhas `database is locked` /
//!   `non-zero transaction depth` e integridade OK;
//! - Poll-stepping (com prova explícita de interceptação em transação) + `60× tokio::spawn + abort()`
//!   com [`GuardaTxImediata`] + [`adquirir_conexao_tx_limpa`] em pool externo cru SEM `.after_release`;
//! - Cancelamento durante migrações `048 -> 049` (`reconstruir_048_em_codigo`) e `050`
//!   (`reconstruir_agenda_esperas_limite_c8_26_4`) em arquivos reais (`tempdir`), provando
//!   retomada idempotente e integridade do arquivo após cancelamentos até `is_ready()` (a prova no
//!   mesmo `pool=1` de que `PRAGMA foreign_keys = 0` jamais vaza fica no teste unitário
//!   `banco::testes::cancelamento_executar_migracoes_048_e_050_em_pool_1_jamais_vaza_foreign_keys_0`);
//! - Blindagem do `.after_release` com `ping`: preserva `:memory:` sob `pool.begin() + drop`
//!   (rollback ainda na fila da worker thread) e continua descartando `begin_with("BEGIN IMMEDIATE")`
//!   cancelado sem rollback enfileirado.

use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use nucleo_fundacao::banco::{
    GuardaTxImediata, MigracaoSql, OpcoesBanco, abrir_banco, abrir_banco_com_migracoes,
    abrir_banco_com_migracoes_e_raiz, adquirir_conexao_tx_limpa,
};
use nucleo_fundacao::esquema::{MIGRACOES_NUCLEO, VERSAO_ESQUEMA_NUCLEO, conferir_integridade};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

type Res<T = ()> = Result<T, Box<dyn Error>>;

struct WakerNotificacao(tokio::sync::Notify);

impl Wake for WakerNotificacao {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

/// Avança `fut` por até `passo_limite` polls acordando pelo `Waker` real e descarta o future
/// se ainda estiver `Poll::Pending` (com pequena pausa no passo final para a worker thread do
/// SQLite executar o comando em voo antes do `Drop`). Retorna `Some(saida)` se `is_ready()`.
async fn avancar_e_cancelar<F: std::future::Future>(
    fut: F,
    passo_limite: usize,
) -> Option<F::Output> {
    let mut fut = Box::pin(fut);
    let notif = Arc::new(WakerNotificacao(tokio::sync::Notify::new()));
    let waker = Waker::from(Arc::clone(&notif));
    let mut cx = Context::from_waker(&waker);
    for passo in 0..passo_limite {
        if let std::task::Poll::Ready(saida) = fut.as_mut().poll(&mut cx) {
            return Some(saida);
        }
        if passo + 1 < passo_limite {
            let _ = tokio::time::timeout(Duration::from_secs(2), notif.0.notified()).await;
        } else {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    drop(fut);
    None
}

struct SondaGuarda<'a> {
    guarda: GuardaTxImediata,
    drops_em_tx: Option<&'a AtomicUsize>,
}

impl Drop for SondaGuarda<'_> {
    fn drop(&mut self) {
        if let Some(contador) = self.drops_em_tx
            && self.guarda.esta_em_transacao()
        {
            contador.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn gravar_em_begin_immediate_pool(
    pool: &SqlitePool,
    chave: &str,
    valor: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO registros_f23 (chave, valor) VALUES (?1, ?2) \
         ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor",
    )
    .bind(chave)
    .bind(valor)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn gravar_em_guarda_raii_com_sonda(
    pool: &SqlitePool,
    chave: &str,
    valor: i64,
    drops_em_tx: Option<&AtomicUsize>,
) -> Result<(), sqlx::Error> {
    let mut sonda = SondaGuarda {
        guarda: adquirir_conexao_tx_limpa(pool).await?,
        drops_em_tx,
    };
    let mut tx_fechada_ok = false;
    let res: Result<(), sqlx::Error> = {
        let mut tx = sqlx::Connection::begin_with(&mut *sonda.guarda, "BEGIN IMMEDIATE").await?;
        let corpo: Result<(), sqlx::Error> = async {
            sqlx::query(
                "INSERT INTO registros_f23 (chave, valor) VALUES (?1, ?2) \
         ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor",
            )
            .bind(chave)
            .bind(valor)
            .execute(&mut *tx)
            .await?;
            Ok(())
        }
        .await;
        match corpo {
            Ok(()) => {
                tx.commit().await?;
                tx_fechada_ok = true;
                Ok(())
            }
            Err(err) => {
                if tx.rollback().await.is_ok() {
                    tx_fechada_ok = true;
                }
                Err(err)
            }
        }
    };
    if tx_fechada_ok {
        sonda.guarda.marcar_limpa_se_fora_tx();
    }
    drop(sonda);
    res
}

async fn gravar_em_guarda_raii(
    pool: &SqlitePool,
    chave: &str,
    valor: i64,
) -> Result<(), sqlx::Error> {
    gravar_em_guarda_raii_com_sonda(pool, chave, valor, None).await
}

#[tokio::test]
async fn f23_abrir_banco_pool_1_poll_step_e_60_aborts_sem_lock_nem_depth() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir_migs = tmp.path().join("migracoes");
    fs::create_dir_all(&dir_migs)?;
    fs::write(
        dir_migs.join("001-inicial.sql"),
        "CREATE TABLE registros_f23 (chave TEXT PRIMARY KEY, valor INTEGER NOT NULL);",
    )?;
    let arq = tmp.path().join("abrir_banco_p1.db");
    let arq_s = arq.to_str().ok_or("utf8")?;

    let banco = abrir_banco(
        arq_s,
        OpcoesBanco {
            migracoes_dir: Some(dir_migs),
            max_conexoes: 1,
        },
    )
    .await?;

    // 1. Poll-stepping determinístico cancelando `pool.begin_with("BEGIN IMMEDIATE")` em `pool=1`.
    let mut cancelamentos_step = 0usize;
    let mut concluiu_step = false;
    for passo_limite in 1..=24usize {
        let chave_step = format!("step-{passo_limite}");
        let concluiu = match avancar_e_cancelar(
            gravar_em_begin_immediate_pool(
                &banco.pool,
                &chave_step,
                i64::try_from(passo_limite).unwrap_or(0),
            ),
            passo_limite,
        )
        .await
        {
            Some(res) => {
                res?;
                true
            }
            None => {
                cancelamentos_step += 1;
                false
            }
        };

        // A escrita real seguinte no mesmo `pool=1` DEVE passar sem `database is locked` nem `non-zero transaction depth`.
        gravar_em_begin_immediate_pool(
            &banco.pool,
            &format!("ok-step-{passo_limite}"),
            i64::try_from(passo_limite).unwrap_or(0),
        )
        .await?;
        if concluiu {
            concluiu_step = true;
            break;
        }
    }
    assert!(concluiu_step);
    assert!(cancelamentos_step >= 1);

    // 2. Rajada de 60× `tokio::spawn + abort()` no mesmo `pool=1`.
    for rodada in 0..60i64 {
        let pool_abort = banco.pool.clone();
        let handle = tokio::spawn(async move {
            let _ = gravar_em_begin_immediate_pool(&pool_abort, &format!("abort-{rodada}"), rodada)
                .await;
        });
        tokio::time::sleep(Duration::from_micros(
            50 + u64::try_from(rodada % 7).unwrap_or(0) * 120,
        ))
        .await;
        handle.abort();
        let _ = handle.await;

        gravar_em_begin_immediate_pool(&banco.pool, &format!("ok-abort-{rodada}"), rodada).await?;
    }

    // 3. Conexão limpa, PRAGMAs preservados e integridade OK.
    let mut conn = banco.pool.acquire().await?;
    assert!(
        !sqlx::Connection::is_in_transaction(&*conn),
        "única conexão de abrir_banco(pool=1) não pode ficar em transação"
    );
    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await?;
    assert_eq!(fk, 1);
    let rec: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(&mut *conn)
        .await?;
    assert_eq!(rec, 1);
    drop(conn);

    conferir_integridade(&banco.pool).await?;
    banco.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn f23_abrir_banco_com_migracoes_pool_1_poll_step_e_60_aborts_e_guarda_raii() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("migracoes_p1.db");
    let arq_s = arq.to_str().ok_or("utf8")?;

    let banco = abrir_banco_com_migracoes(arq_s, 1, MIGRACOES_NUCLEO).await?;
    sqlx::raw_sql("CREATE TABLE registros_f23 (chave TEXT PRIMARY KEY, valor INTEGER NOT NULL);")
        .execute(&banco.pool)
        .await?;

    // 1. Poll-stepping + 60× `tokio::spawn + abort()` no pool de `abrir_banco_com_migracoes` (`pool=1`).
    let mut cancelamentos_mig = 0usize;
    let mut concluiu_mig = false;
    for passo_limite in 1..=24usize {
        let chave_step = format!("mig-step-{passo_limite}");
        let concluiu = match avancar_e_cancelar(
            gravar_em_begin_immediate_pool(
                &banco.pool,
                &chave_step,
                i64::try_from(passo_limite).unwrap_or(0),
            ),
            passo_limite,
        )
        .await
        {
            Some(res) => {
                res?;
                true
            }
            None => {
                cancelamentos_mig += 1;
                false
            }
        };

        gravar_em_begin_immediate_pool(
            &banco.pool,
            &format!("mig-ok-step-{passo_limite}"),
            i64::try_from(passo_limite).unwrap_or(0),
        )
        .await?;
        if concluiu {
            concluiu_mig = true;
            break;
        }
    }
    assert!(concluiu_mig);
    assert!(cancelamentos_mig >= 1);

    for rodada in 0..60i64 {
        let pool_abort = banco.pool.clone();
        let handle = tokio::spawn(async move {
            let _ =
                gravar_em_begin_immediate_pool(&pool_abort, &format!("mig-abort-{rodada}"), rodada)
                    .await;
        });
        tokio::time::sleep(Duration::from_micros(
            50 + u64::try_from(rodada % 7).unwrap_or(0) * 120,
        ))
        .await;
        handle.abort();
        let _ = handle.await;

        gravar_em_begin_immediate_pool(&banco.pool, &format!("mig-ok-abort-{rodada}"), rodada)
            .await?;
    }

    let conn = banco.pool.acquire().await?;
    assert!(!sqlx::Connection::is_in_transaction(&*conn));
    drop(conn);
    conferir_integridade(&banco.pool).await?;
    banco.pool.close().await;

    // 2. Pool externo cru SEM `.after_release` (`pool=1`) protegido apenas por `GuardaTxImediata`.
    let arq_cru = tmp.path().join("pool_cru_raii.db");
    let opts_cru = SqliteConnectOptions::new()
        .filename(&arq_cru)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool_cru = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts_cru)
        .await?;
    sqlx::raw_sql("CREATE TABLE registros_f23 (chave TEXT PRIMARY KEY, valor INTEGER NOT NULL);")
        .execute(&pool_cru)
        .await?;

    let drops_em_tx = AtomicUsize::new(0);
    let mut concluiu_cru = false;
    for passo_limite in 1..=24usize {
        let chave_step = format!("cru-step-{passo_limite}");
        let concluiu = match avancar_e_cancelar(
            gravar_em_guarda_raii_com_sonda(
                &pool_cru,
                &chave_step,
                i64::try_from(passo_limite).unwrap_or(0),
                Some(&drops_em_tx),
            ),
            passo_limite,
        )
        .await
        {
            Some(res) => {
                res?;
                true
            }
            None => false,
        };

        gravar_em_guarda_raii(
            &pool_cru,
            &format!("cru-ok-step-{passo_limite}"),
            i64::try_from(passo_limite).unwrap_or(0),
        )
        .await?;
        if concluiu {
            concluiu_cru = true;
            break;
        }
    }
    assert!(
        concluiu_cru,
        "poll-stepping da GuardaTxImediata deve concluir"
    );
    assert!(
        drops_em_tx.load(Ordering::SeqCst) >= 1,
        "poll-stepping da GuardaTxImediata deve interceptar a janela em transação (observado {})",
        drops_em_tx.load(Ordering::SeqCst)
    );

    for rodada in 0..60i64 {
        let pool_abort = pool_cru.clone();
        let handle = tokio::spawn(async move {
            let _ =
                gravar_em_guarda_raii(&pool_abort, &format!("cru-abort-{rodada}"), rodada).await;
        });
        tokio::time::sleep(Duration::from_micros(
            50 + u64::try_from(rodada % 7).unwrap_or(0) * 120,
        ))
        .await;
        handle.abort();
        let _ = handle.await;

        gravar_em_guarda_raii(&pool_cru, &format!("cru-ok-abort-{rodada}"), rodada).await?;
    }

    let conn_cru = pool_cru.acquire().await?;
    assert!(
        !sqlx::Connection::is_in_transaction(&*conn_cru),
        "GuardaTxImediata deve impedir vazamento de transação mesmo em pool cru sem after_release"
    );
    drop(conn_cru);
    conferir_integridade(&pool_cru).await?;
    pool_cru.close().await;
    Ok(())
}

/// Prova de integração de retomada e integridade de arquivo após cancelamentos mid-flight durante
/// as reconstruções `048 -> 049` (`reconstruir_048_em_codigo`) e `050`
/// (`reconstruir_agenda_esperas_limite_c8_26_4`).
///
/// Nota: como `abrir_banco_com_migracoes*` possui internamente seu próprio `SqlitePool` (que é
/// descartado quando o future é cancelado), a prova no **mesmo `pool=1`** de que
/// `PRAGMA foreign_keys = 0` jamais vaza após cancelamento dentro da janela `FK=OFF` é feita no
/// teste unitário `banco::testes::cancelamento_executar_migracoes_048_e_050_em_pool_1_jamais_vaza_foreign_keys_0`.
#[tokio::test]
async fn f23_cancelamento_migracao_048_e_050_arquivo_real_preserva_foreign_keys_1() -> Res {
    let tmp = tempfile::tempdir()?;
    let raiz = tmp.path().join("areas");
    fs::create_dir_all(raiz.join("trabalho"))?;
    let raiz_real = fs::canonicalize(&raiz)?;

    // --- Cenário A: migração 048 -> 049 (`reconstruir_048_em_codigo` com `PRAGMA foreign_keys = OFF`) ---
    let base_048 = tmp.path().join("base_048.db");
    let base_048_s = base_048.to_str().ok_or("utf8")?;
    let b48 = abrir_banco_com_migracoes(base_048_s, 1, &MIGRACOES_NUCLEO[..3]).await?;
    sqlx::query(
        "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, arquivada_em, etag, criada_por, criada_em, atualizada_em) \
         VALUES ('trabalho', 'Trabalho', 'Principal', ?1, 'ouro', 'pasta_existente', 0, NULL, 'e1', 'leo', 1700000000000, 1700000010000)",
    )
    .bind(raiz_real.join("trabalho").to_string_lossy().as_ref())
    .execute(&b48.pool)
    .await?;
    sqlx::query(
        "INSERT INTO pessoa_identidades (pessoa_casca, email, usuario, atualizado_em) \
         VALUES ('leo', 'leo@empresa.invalid', 'leo', 1700000050000)",
    )
    .execute(&b48.pool)
    .await?;
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) \
         VALUES ('trabalho', 'leo', 'administrador', 1700000000000)",
    )
    .execute(&b48.pool)
    .await?;
    b48.pool.close().await;

    let dir_048 = tmp.path().join("run_048");
    fs::create_dir_all(&dir_048)?;
    let arq_048 = dir_048.join("nucleo.db");
    fs::copy(&base_048, &arq_048)?;
    let arq_048_s = arq_048.to_str().ok_or("utf8")?;

    // Estende o poll-stepping até `is_ready()`, atravessando todas as fases da reconstrução 048 -> 049.
    let mut cancelamentos_048 = 0usize;
    let mut concluiu_048 = false;
    for passo_limite in 1..=1024usize {
        if let Some(res) = avancar_e_cancelar(
            abrir_banco_com_migracoes_e_raiz(
                arq_048_s,
                1,
                &MIGRACOES_NUCLEO[..4],
                Some(&raiz_real),
            ),
            passo_limite,
        )
        .await
        {
            let banco_ok = res?;
            banco_ok.pool.close().await;
            concluiu_048 = true;
            break;
        }
        cancelamentos_048 += 1;
    }
    assert!(
        concluiu_048,
        "048: poll-stepping deve avançar até is_ready()"
    );
    assert!(
        cancelamentos_048 >= 10,
        "048: deve exercitar cancelamentos em múltiplos passos da migração (observado {cancelamentos_048})"
    );

    // Rajada de `10× tokio::spawn + abort()` em cópia dedicada v48 para garantir ataques antes do commit.
    let dir_048_abort = tmp.path().join("run_048_abort");
    fs::create_dir_all(&dir_048_abort)?;
    let arq_048_abort = dir_048_abort.join("nucleo.db");
    fs::copy(&base_048, &arq_048_abort)?;
    let arq_048_abort_s = arq_048_abort.to_str().ok_or("utf8")?;

    for rodada in 0..10u64 {
        let arq_owned = arq_048_abort_s.to_owned();
        let raiz_owned = raiz_real.clone();
        let handle = tokio::spawn(async move {
            let _ = abrir_banco_com_migracoes_e_raiz(
                &arq_owned,
                1,
                &MIGRACOES_NUCLEO[..4],
                Some(&raiz_owned),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_micros(100 + (rodada % 5) * 200)).await;
        handle.abort();
        let _ = handle.await;
    }

    // Reabertura/retomada de ambos os arquivos deve concluir v50 íntegra, com dados preservados
    // e PRAGMAs de abertura (`foreign_keys = 1`, `recursive_triggers = 1`) saudáveis.
    for caminho_048 in [arq_048_s, arq_048_abort_s] {
        let b_final_048 =
            abrir_banco_com_migracoes_e_raiz(caminho_048, 1, MIGRACOES_NUCLEO, Some(&raiz_real))
                .await?;
        let uv_048: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&b_final_048.pool)
            .await?;
        assert_eq!(uv_048, i64::from(VERSAO_ESQUEMA_NUCLEO));
        let mut conn_048 = b_final_048.pool.acquire().await?;
        assert!(!sqlx::Connection::is_in_transaction(&*conn_048));
        let fk_048: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn_048)
            .await?;
        assert_eq!(
            fk_048, 1,
            "reabertura pós-048 deve operar com PRAGMA foreign_keys = 1"
        );
        let rec_048: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
            .fetch_one(&mut *conn_048)
            .await?;
        assert_eq!(rec_048, 1);
        drop(conn_048);
        let area_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM areas WHERE id = 'trabalho'")
                .fetch_one(&b_final_048.pool)
                .await?;
        assert_eq!(area_count, 1);
        conferir_integridade(&b_final_048.pool).await?;
        b_final_048.pool.close().await;
    }

    // --- Cenário B: migração 050 (`reconstruir_agenda_esperas_limite_c8_26_4` com `PRAGMA foreign_keys = OFF`) ---
    let base_050 = tmp.path().join("base_050.db");
    let base_050_s = base_050.to_str().ok_or("utf8")?;
    let ate_49: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 49)
        .collect();
    let b49 = abrir_banco_com_migracoes(base_050_s, 1, &ate_49).await?;
    sqlx::raw_sql(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@empresa.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', \
                 '$argon2id$v=19$m=19456,t=2,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI', \
                 1700000000, 1700000000); \
         CREATE TABLE agenda_esperas_limite ( \
             id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64), \
             pessoa TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE, \
             sessao_id TEXT, \
             item_id TEXT, \
             provedor TEXT NOT NULL, \
             conta_id TEXT NOT NULL, \
             grupo_cota TEXT NOT NULL DEFAULT 'padrao', \
             motivo_limite TEXT NOT NULL CHECK (motivo_limite IN ('limitado_5h', 'limitado_semanal', 'todos_grupos_limitados')), \
             volta_em INTEGER NOT NULL, \
             retomar_em INTEGER NOT NULL, \
             tentativas INTEGER NOT NULL DEFAULT 0, \
             max_tentativas INTEGER NOT NULL DEFAULT 5, \
             fencing_token INTEGER NOT NULL DEFAULT 0, \
             estado TEXT NOT NULL DEFAULT 'aguardando', \
             ultimo_disparo_em INTEGER, \
             criado_em INTEGER NOT NULL, \
             atualizado_em INTEGER NOT NULL, \
             cancelado_em INTEGER \
         ); \
         INSERT INTO agenda_esperas_limite \
             (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esp_legada_01', 'ana', 'ses_1', 'claude', 'ct_1', 'padrao', 'limitado_5h', 1700001000, 1700001120, 1700000000, 1700000000);",
    )
    .execute(&b49.pool)
    .await?;
    b49.pool.close().await;

    let dir_050 = tmp.path().join("run_050");
    fs::create_dir_all(&dir_050)?;
    let arq_050 = dir_050.join("nucleo.db");
    fs::copy(&base_050, &arq_050)?;
    let arq_050_s = arq_050.to_str().ok_or("utf8")?;

    // Cancelamento só até a 050: a consolidada dos cadernos (051) monta um banco rascunho na guarda
    // de forma e multiplicaria os passos de poll sem tocar o caminho da 050 sob teste; a reabertura
    // final com a lista inteira leva os dois arquivos até a versão atual.
    let ate_50: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 50)
        .collect();
    let mut cancelamentos_050 = 0usize;
    let mut concluiu_050 = false;
    for passo_limite in 1..=1024usize {
        if let Some(res) = avancar_e_cancelar(
            abrir_banco_com_migracoes(arq_050_s, 1, &ate_50),
            passo_limite,
        )
        .await
        {
            let banco_ok = res?;
            banco_ok.pool.close().await;
            concluiu_050 = true;
            break;
        }
        cancelamentos_050 += 1;
    }
    assert!(
        concluiu_050,
        "050: poll-stepping deve avançar até is_ready()"
    );
    assert!(
        cancelamentos_050 >= 5,
        "050: deve exercitar cancelamentos em múltiplos passos da migração (observado {cancelamentos_050})"
    );

    let dir_050_abort = tmp.path().join("run_050_abort");
    fs::create_dir_all(&dir_050_abort)?;
    let arq_050_abort = dir_050_abort.join("nucleo.db");
    fs::copy(&base_050, &arq_050_abort)?;
    let arq_050_abort_s = arq_050_abort.to_str().ok_or("utf8")?;

    for rodada in 0..10u64 {
        let arq_owned = arq_050_abort_s.to_owned();
        let lista = ate_50.clone();
        let handle = tokio::spawn(async move {
            let _ = abrir_banco_com_migracoes(&arq_owned, 1, &lista).await;
        });
        tokio::time::sleep(Duration::from_micros(100 + (rodada % 5) * 200)).await;
        handle.abort();
        let _ = handle.await;
    }

    for caminho_050 in [arq_050_s, arq_050_abort_s] {
        let b_final_050 = abrir_banco_com_migracoes(caminho_050, 1, MIGRACOES_NUCLEO).await?;
        let uv_050: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&b_final_050.pool)
            .await?;
        assert_eq!(uv_050, i64::from(VERSAO_ESQUEMA_NUCLEO));
        let mut conn_050 = b_final_050.pool.acquire().await?;
        assert!(!sqlx::Connection::is_in_transaction(&*conn_050));
        let fk_050: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn_050)
            .await?;
        assert_eq!(
            fk_050, 1,
            "reabertura pós-050 deve operar com PRAGMA foreign_keys = 1"
        );
        let rec_050: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
            .fetch_one(&mut *conn_050)
            .await?;
        assert_eq!(rec_050, 1);
        drop(conn_050);

        let (mot, modelo): (String, Option<String>) = sqlx::query_as(
            "SELECT motivo_limite, modelo FROM agenda_esperas_limite WHERE id = 'esp_legada_01'",
        )
        .fetch_one(&b_final_050.pool)
        .await?;
        assert_eq!(mot, "limitado_5h");
        assert!(modelo.is_none());
        conferir_integridade(&b_final_050.pool).await?;
        b_final_050.pool.close().await;
    }

    Ok(())
}

#[tokio::test]
async fn f23_after_release_com_ping_preserva_memoria_e_descarta_begin_immediate_vazado() -> Res {
    // (a) `pool.begin()` + `drop` em `:memory:` enfileira `ROLLBACK` na worker thread do
    // `sqlx-sqlite 0.8.6`. Com `ping` antes de checar `is_in_transaction`, `.after_release`
    // drena o rollback e preserva a única conexão `:memory:` sem `"no such table"`.
    let banco_mem = abrir_banco(
        ":memory:",
        OpcoesBanco {
            migracoes_dir: None,
            max_conexoes: 1,
        },
    )
    .await?;
    sqlx::raw_sql("CREATE TABLE mem_f23 (id INTEGER PRIMARY KEY, val TEXT NOT NULL);")
        .execute(&banco_mem.pool)
        .await?;
    sqlx::query("INSERT INTO mem_f23 (id, val) VALUES (1, 'confirmado')")
        .execute(&banco_mem.pool)
        .await?;

    for rodada in 0..32i64 {
        let mut tx = banco_mem.pool.begin().await?;
        sqlx::query("INSERT INTO mem_f23 (id, val) VALUES (?1, 'abortado')")
            .bind(100 + rodada)
            .execute(&mut *tx)
            .await?;
        // Simula retorno antecipado com `?`: `Transaction::drop` enfileira `ROLLBACK`.
        drop(tx);

        // Consulta imediata (sem sleep): a tabela `:memory:` permanece viva e o rollback surtiu efeito.
        let qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mem_f23")
            .fetch_one(&banco_mem.pool)
            .await?;
        assert_eq!(
            qtd, 1,
            "rodada {rodada}: :memory: deve preservar a tabela e concluir rollback após pool.begin() + drop"
        );
    }
    banco_mem.pool.close().await;

    // (b) `begin_with("BEGIN IMMEDIATE")` cancelado antes de construir `Transaction` (sem
    // `ROLLBACK` enfileirado) mantém `is_in_transaction == true` mesmo após `ping` e continua
    // sendo descartado pelo `.after_release`.
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("after_release_descarte.db");
    let arq_s = arq.to_str().ok_or("utf8")?;
    let banco_arq = abrir_banco(
        arq_s,
        OpcoesBanco {
            migracoes_dir: None,
            max_conexoes: 1,
        },
    )
    .await?;

    {
        let mut conn = banco_arq.pool.acquire().await?;
        sqlx::raw_sql("CREATE TEMP TABLE marcador_sessao_f23 (x INTEGER);")
            .execute(&mut *conn)
            .await?;
        let existe_antes: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM temp.sqlite_master WHERE type = 'table' AND name = 'marcador_sessao_f23'",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert_eq!(existe_antes, 1);

        let mut vazou_sem_rollback = false;
        'reproduzir_vazamento: for _tentativa in 0..32usize {
            for passo_limite in 1..=3usize {
                let concluiu = avancar_e_cancelar(
                    sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE"),
                    passo_limite,
                )
                .await
                .is_some();
                // Drena a fila da worker thread: sem `Transaction::drop`, `is_in_transaction` segue `true`.
                sqlx::Connection::ping(&mut *conn).await?;
                if !concluiu && sqlx::Connection::is_in_transaction(&*conn) {
                    vazou_sem_rollback = true;
                    break 'reproduzir_vazamento;
                }
            }
        }
        assert!(
            vazou_sem_rollback,
            "deve reproduzir begin_with(\"BEGIN IMMEDIATE\") cancelado sem rollback enfileirado"
        );
        // Devolve `conn` ao pool -> `.after_release` executa `ping`, vê `is_in_transaction == true`
        // e descarta esta conexão física.
        drop(conn);
    }

    let mut conn_nova = banco_arq.pool.acquire().await?;
    assert!(
        !sqlx::Connection::is_in_transaction(&*conn_nova),
        "conexão adquirida após descarte no .after_release deve vir fora de transação"
    );
    let marcador_restante: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM temp.sqlite_master WHERE type = 'table' AND name = 'marcador_sessao_f23'",
    )
    .fetch_one(&mut *conn_nova)
    .await?;
    assert_eq!(
        marcador_restante, 0,
        ".after_release deve ter descartado a conexão física com transação vazada (TEMP TABLE ausente)"
    );
    drop(conn_nova);

    let mut tx_ok = banco_arq.pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::raw_sql("CREATE TABLE pos_descarte (id INTEGER PRIMARY KEY);")
        .execute(&mut *tx_ok)
        .await?;
    tx_ok.commit().await?;
    banco_arq.pool.close().await;

    Ok(())
}
