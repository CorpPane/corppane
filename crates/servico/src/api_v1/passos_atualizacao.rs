//! Persistência SQLite de passos únicos pós-atualização (`instalacao_passos_aplicados`,
//! migração `089-instalacao-passos.sql`, CADERNO-8 P11).
//!
//! Executa passos idempotentes pendentes numa atualização (`N-1 -> N`):
//! - Cada passo roda dentro de uma transação `BEGIN IMMEDIATE` própria;
//! - Se `passo_id` já está registrado em `instalacao_passos_aplicados`, o passo é pulado (no-op);
//! - Se o passo falha, a transação sofre rollback e `passo_id` NÃO é gravado, permitindo nova
//!   tentativa limpa na próxima inicialização.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use nucleo_fundacao::Recusa;
use nucleo_redesenho::atualizacao_p11::troca_rollback::RegistroPassosPosAtualizacao;
use sqlx::Row;
use sqlx::sqlite::{SqliteConnection, SqlitePool};

use crate::i2_comum::agora_ms;

/// Passo idempotente de 0.17.1: garante a linha singleton padrão em `aparencia_instancia`
/// preservando qualquer personalização já salva pelo administrador (`INSERT OR IGNORE`).
const PASSO_0171_APARENCIA_PADRAO: PassoSql = PassoSql {
    id: "0171.aparencia.garantir_padrao",
    sql: "INSERT OR IGNORE INTO aparencia_instancia \
          (id, paleta, matiz, atualizado_por, atualizado_em) \
          VALUES (1, 'grade', 268, '', 0)",
};

/// Lista oficial de passos únicos pós-atualização executados no boot pós-migração do
/// `NucleoDominio` (ver [`crate::nucleo::estado::NucleoDominio`]).
pub const PASSOS_POS_ATUALIZACAO: &[&dyn PassoAtualizacao] = &[&PASSO_0171_APARENCIA_PADRAO];

/// Futuro retornado por [`PassoAtualizacao::executar`].
pub type FutPasso<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// Passo único pós-atualização executado dentro de uma transação `BEGIN IMMEDIATE`.
pub trait PassoAtualizacao: Send + Sync {
    /// Identificador único e estável do passo (`1..=128` caracteres).
    fn id(&self) -> &str;

    /// Executa a transformação sobre a transação já aberta pelo runner.
    fn executar<'a>(&'a self, tx: &'a mut SqliteConnection) -> FutPasso<'a>;
}

/// Passo pós-atualização definido por um bloco SQL executado atomicamente.
#[derive(Debug, Clone, Copy)]
pub struct PassoSql {
    pub id: &'static str,
    pub sql: &'static str,
}

impl PassoAtualizacao for PassoSql {
    fn id(&self) -> &str {
        self.id
    }

    fn executar<'a>(&'a self, tx: &'a mut SqliteConnection) -> FutPasso<'a> {
        let sql = self.sql;
        Box::pin(async move {
            sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(sql))
                .await
                .map(|_| ())
                .map_err(|e| format!("falha ao executar SQL do passo: {e}"))
        })
    }
}

/// Registro persistido em `instalacao_passos_aplicados`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassoAplicado {
    pub passo_id: String,
    pub aplicado_em: i64,
    pub versao: String,
}

/// Resultado de [`executar_passos_pendentes`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelatorioPassos {
    pub aplicados: Vec<String>,
    pub pulados: Vec<String>,
}

/// Erro retornado quando a validação ou execução de um passo falha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroPassoAtualizacao {
    pub passo_id: String,
    pub mensagem: String,
}

impl fmt::Display for ErroPassoAtualizacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.passo_id.is_empty() {
            write!(f, "{}", self.mensagem)
        } else {
            write!(f, "passo '{}': {}", self.passo_id, self.mensagem)
        }
    }
}

impl std::error::Error for ErroPassoAtualizacao {}

fn validar_versao(versao: &str) -> Result<&str, ErroPassoAtualizacao> {
    let v = versao.trim();
    if v.is_empty() || v.chars().count() > 64 {
        return Err(ErroPassoAtualizacao {
            passo_id: String::new(),
            mensagem: "versão da atualização deve ter entre 1 e 64 caracteres.".to_owned(),
        });
    }
    Ok(v)
}

fn validar_passos(passos: &[&dyn PassoAtualizacao]) -> Result<(), ErroPassoAtualizacao> {
    let mut vistos = HashSet::with_capacity(passos.len());
    for passo in passos {
        let id = passo.id().trim();
        if id.is_empty() || id.chars().count() > 128 || id != passo.id() {
            return Err(ErroPassoAtualizacao {
                passo_id: passo.id().to_owned(),
                mensagem: "passo_id deve ter entre 1 e 128 caracteres sem espaços nas pontas."
                    .to_owned(),
            });
        }
        if !vistos.insert(id) {
            return Err(ErroPassoAtualizacao {
                passo_id: id.to_owned(),
                mensagem: "passo_id duplicado na lista de passos pendentes.".to_owned(),
            });
        }
    }
    Ok(())
}

/// Executa em ordem todos os `passos` ainda ausentes de `instalacao_passos_aplicados`.
///
/// Cada passo roda numa transação `BEGIN IMMEDIATE` própria:
/// - se já constar em `instalacao_passos_aplicados`, é pulado sem rodar;
/// - se concluir com `Ok(())`, grava `(passo_id, aplicado_em, versao)` e faz `COMMIT`;
/// - se falhar, faz `ROLLBACK` (não marca como aplicado) e interrompe a sequência devolvendo o erro.
pub async fn executar_passos_pendentes(
    pool: &SqlitePool,
    versao: &str,
    passos: &[&dyn PassoAtualizacao],
) -> Result<RelatorioPassos, ErroPassoAtualizacao> {
    let versao_limpa = validar_versao(versao)?;
    validar_passos(passos)?;

    let mut relatorio = RelatorioPassos::default();
    for passo in passos {
        let passo_id = passo.id();
        let mut tx =
            pool.begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| ErroPassoAtualizacao {
                    passo_id: passo_id.to_owned(),
                    mensagem: format!("falha ao abrir transação BEGIN IMMEDIATE: {e}"),
                })?;

        let ja_aplicado: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM instalacao_passos_aplicados WHERE passo_id = ?1 LIMIT 1",
        )
        .bind(passo_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroPassoAtualizacao {
            passo_id: passo_id.to_owned(),
            mensagem: format!("falha ao consultar instalacao_passos_aplicados: {e}"),
        })?;

        if ja_aplicado.is_some() {
            let _ = tx.rollback().await;
            relatorio.pulados.push(passo_id.to_owned());
            continue;
        }

        if let Err(motivo) = passo.executar(&mut tx).await {
            let _ = tx.rollback().await;
            return Err(ErroPassoAtualizacao {
                passo_id: passo_id.to_owned(),
                mensagem: motivo,
            });
        }

        let aplicado_em = agora_ms();
        if let Err(e) = sqlx::query(
            "INSERT INTO instalacao_passos_aplicados (passo_id, aplicado_em, versao) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(passo_id)
        .bind(aplicado_em)
        .bind(versao_limpa)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            return Err(ErroPassoAtualizacao {
                passo_id: passo_id.to_owned(),
                mensagem: format!("falha ao registrar passo aplicado: {e}"),
            });
        }

        tx.commit().await.map_err(|e| ErroPassoAtualizacao {
            passo_id: passo_id.to_owned(),
            mensagem: format!("falha ao confirmar transação do passo: {e}"),
        })?;

        relatorio.aplicados.push(passo_id.to_owned());
    }

    Ok(relatorio)
}

/// Lista todos os passos já registrados em `instalacao_passos_aplicados`, do mais antigo ao mais
/// recente.
pub async fn listar_passos_aplicados(pool: &SqlitePool) -> Result<Vec<PassoAplicado>, String> {
    let rows = sqlx::query(
        "SELECT passo_id, aplicado_em, versao \
           FROM instalacao_passos_aplicados \
          ORDER BY aplicado_em ASC, passo_id ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("falha ao listar instalacao_passos_aplicados: {e}"))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(PassoAplicado {
            passo_id: r
                .try_get("passo_id")
                .map_err(|e| format!("passo_id inválido: {e}"))?,
            aplicado_em: r
                .try_get("aplicado_em")
                .map_err(|e| format!("aplicado_em inválido: {e}"))?,
            versao: r
                .try_get("versao")
                .map_err(|e| format!("versao inválida: {e}"))?,
        });
    }
    Ok(out)
}

/// Adaptador SQLite do contrato síncrono [`RegistroPassosPosAtualizacao`] (P11) sobre a tabela
/// `instalacao_passos_aplicados` em `nucleo.db`.
#[derive(Clone)]
pub struct RegistroPassosSqlite {
    pool: SqlitePool,
    handle: tokio::runtime::Handle,
}

impl fmt::Debug for RegistroPassosSqlite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistroPassosSqlite")
            .finish_non_exhaustive()
    }
}

impl RegistroPassosSqlite {
    /// Cria o adaptador usando o `SqlitePool` do núcleo e o handle Tokio atual/explicitado.
    pub fn novo(pool: SqlitePool, handle: tokio::runtime::Handle) -> Self {
        Self { pool, handle }
    }

    fn executar_sync<R, F>(&self, fut_fn: F) -> Result<R, Recusa>
    where
        R: Send,
        F: FnOnce(SqlitePool) -> Pin<Box<dyn Future<Output = Result<R, Recusa>> + Send>> + Send,
    {
        let pool = self.pool.clone();
        if let Ok(cur) = tokio::runtime::Handle::try_current() {
            if matches!(
                cur.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return tokio::task::block_in_place(|| self.handle.block_on(fut_fn(pool)));
            }
            let h = self.handle.clone();
            return std::thread::scope(|s| {
                let fio = std::thread::Builder::new()
                    .name("passos-p11-ct".to_owned())
                    .spawn_scoped(s, move || h.block_on(fut_fn(pool)))
                    .map_err(|e| {
                        Recusa::erro_interno(format!("passos P11: fio auxiliar indisponível: {e}"))
                    })?;
                fio.join().unwrap_or_else(|_| {
                    Err(Recusa::erro_interno(
                        "passos P11: tarefa auxiliar interrompida.",
                    ))
                })
            });
        }
        self.handle.block_on(fut_fn(pool))
    }
}

impl RegistroPassosPosAtualizacao for RegistroPassosSqlite {
    fn ja_aplicado(&self, passo_id: &str) -> Result<bool, Recusa> {
        let id = passo_id.trim();
        if id.is_empty() || id.chars().count() > 128 || id != passo_id {
            return Err(Recusa::entrada_invalida(
                "passo_id deve ter entre 1 e 128 caracteres sem espaços nas pontas.",
            ));
        }
        let id_owned = id.to_owned();
        self.executar_sync(move |pool| {
            Box::pin(async move {
                let achou: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM instalacao_passos_aplicados WHERE passo_id = ?1 LIMIT 1",
                )
                .bind(&id_owned)
                .fetch_optional(&pool)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "falha ao consultar instalacao_passos_aplicados: {e}"
                    ))
                })?;
                Ok(achou.is_some())
            })
        })
    }

    fn registrar_aplicado(
        &self,
        passo_id: &str,
        _versao_origem: &str,
        versao_alvo: &str,
    ) -> Result<(), Recusa> {
        let id = passo_id.trim();
        if id.is_empty() || id.chars().count() > 128 || id != passo_id {
            return Err(Recusa::entrada_invalida(
                "passo_id deve ter entre 1 e 128 caracteres sem espaços nas pontas.",
            ));
        }
        let versao = validar_versao(versao_alvo)
            .map_err(|e| Recusa::entrada_invalida(e.mensagem))?
            .to_owned();
        let id_owned = id.to_owned();
        let aplicado_em = agora_ms();
        self.executar_sync(move |pool| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT OR IGNORE INTO instalacao_passos_aplicados \
                     (passo_id, aplicado_em, versao) VALUES (?1, ?2, ?3)",
                )
                .bind(&id_owned)
                .bind(aplicado_em)
                .bind(&versao)
                .execute(&pool)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "falha ao registrar passo aplicado em instalacao_passos_aplicados: {e}"
                    ))
                })?;
                Ok(())
            })
        })
    }

    fn reverter_passos(&self, passos_aplicados: &[String]) -> Result<(), Recusa> {
        if passos_aplicados.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = passos_aplicados.to_vec();
        self.executar_sync(move |pool| {
            Box::pin(async move {
                let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|e| {
                    Recusa::erro_interno(format!(
                        "falha ao abrir transação para reverter passos P11: {e}"
                    ))
                })?;
                for id in &ids {
                    sqlx::query("DELETE FROM instalacao_passos_aplicados WHERE passo_id = ?1")
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!(
                                "falha ao reverter passo '{id}' em instalacao_passos_aplicados: {e}"
                            ))
                        })?;
                }
                tx.commit().await.map_err(|e| {
                    Recusa::erro_interno(format!("falha ao confirmar reversão de passos P11: {e}"))
                })?;
                Ok(())
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use nucleo_fundacao::esquema::abrir_conjunto_bancos;

    use super::*;

    struct PassoContador {
        id: &'static str,
        execucoes: AtomicUsize,
        falhar: AtomicBool,
    }

    impl PassoContador {
        fn novo(id: &'static str, falhar: bool) -> Self {
            Self {
                id,
                execucoes: AtomicUsize::new(0),
                falhar: AtomicBool::new(falhar),
            }
        }
    }

    impl PassoAtualizacao for PassoContador {
        fn id(&self) -> &str {
            self.id
        }

        fn executar<'a>(&'a self, tx: &'a mut SqliteConnection) -> FutPasso<'a> {
            Box::pin(async move {
                let n = self.execucoes.fetch_add(1, Ordering::SeqCst) + 1;
                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) \
                     VALUES (?1, ?2, 1) \
                     ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor",
                )
                .bind(format!("teste_passo_{}", self.id))
                .bind(n.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                if self.falhar.load(Ordering::SeqCst) {
                    return Err("falha simulada no passo".to_owned());
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn n_menos_1_para_n_roda_uma_vez_reexecucao_e_noop()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
        let pool = &conj.nucleo.pool;

        let p1 = PassoContador::novo("p11.0171.migrar-a", false);
        let p2 = PassoSql {
            id: "p11.0171.migrar-b",
            sql: "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES ('sql_b', 'ok', 1)",
        };
        let lista: [&dyn PassoAtualizacao; 2] = [&p1, &p2];

        // 1ª execução (N-1 -> N): ambos aplicados exatamente 1x.
        let r1 = executar_passos_pendentes(pool, "0.17.1", &lista).await?;
        assert_eq!(r1.aplicados, vec!["p11.0171.migrar-a", "p11.0171.migrar-b"]);
        assert!(r1.pulados.is_empty());
        assert_eq!(p1.execucoes.load(Ordering::SeqCst), 1);

        // 2ª execução (mesma ou versão seguinte): no-op completo.
        let r2 = executar_passos_pendentes(pool, "0.17.2", &lista).await?;
        assert!(r2.aplicados.is_empty());
        assert_eq!(r2.pulados, vec!["p11.0171.migrar-a", "p11.0171.migrar-b"]);
        assert_eq!(p1.execucoes.load(Ordering::SeqCst), 1);

        let gravados = listar_passos_aplicados(pool).await?;
        assert_eq!(gravados.len(), 2);
        assert!(
            gravados
                .iter()
                .all(|g| g.versao == "0.17.1" && g.aplicado_em > 0)
        );

        conj.fechar().await;
        Ok(())
    }

    #[tokio::test]
    async fn falha_desfaz_transacao_nao_marca_aplicado_e_permite_retentativa()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
        let pool = &conj.nucleo.pool;

        let p1 = PassoContador::novo("p11.0171.ok", false);
        let p2 = PassoContador::novo("p11.0171.instavel", true);
        let lista: [&dyn PassoAtualizacao; 2] = [&p1, &p2];

        let err = executar_passos_pendentes(pool, "0.17.1", &lista)
            .await
            .err()
            .ok_or("passo 2 deveria falhar")?;
        assert_eq!(err.passo_id, "p11.0171.instavel");

        // p1 ficou aplicado; p2 sofreu rollback e NÃO entrou em instalacao_passos_aplicados.
        let gravados = listar_passos_aplicados(pool).await?;
        assert_eq!(gravados.len(), 1);
        assert_eq!(gravados[0].passo_id, "p11.0171.ok");
        let efeito_p2: Option<String> = sqlx::query_scalar(
            "SELECT valor FROM empresa_config WHERE chave = 'teste_passo_p11.0171.instavel'",
        )
        .fetch_optional(pool)
        .await?;
        assert!(
            efeito_p2.is_none(),
            "rollback deve desfazer escrita do passo falho"
        );

        // Retentativa depois de corrigir a condição: p1 é pulado e p2 aplica 1x.
        p2.falhar.store(false, Ordering::SeqCst);
        let r2 = executar_passos_pendentes(pool, "0.17.1", &lista).await?;
        assert_eq!(r2.pulados, vec!["p11.0171.ok"]);
        assert_eq!(r2.aplicados, vec!["p11.0171.instavel"]);
        assert_eq!(p1.execucoes.load(Ordering::SeqCst), 1);
        assert_eq!(p2.execucoes.load(Ordering::SeqCst), 2);

        let gravados2 = listar_passos_aplicados(pool).await?;
        assert_eq!(gravados2.len(), 2);

        conj.fechar().await;
        Ok(())
    }

    #[tokio::test]
    async fn registro_passos_sqlite_implementa_contrato_p11()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
        let reg =
            RegistroPassosSqlite::novo(conj.nucleo.pool.clone(), tokio::runtime::Handle::current());

        assert!(!reg.ja_aplicado("p11.adaptador.a")?);
        reg.registrar_aplicado("p11.adaptador.a", "0.17.0", "0.17.1")?;
        assert!(reg.ja_aplicado("p11.adaptador.a")?);
        reg.reverter_passos(&["p11.adaptador.a".to_owned()])?;
        assert!(!reg.ja_aplicado("p11.adaptador.a")?);

        conj.fechar().await;
        Ok(())
    }
}
