//! Trava anti-downgrade monotônica (`maior_versao_seq_vista`), revogação irreversível de chaves,
//! quarentena automática de versões falhas e repositório SQLite tipado de `atualizacao_*` (`C8-07`, `C8-08`, `C8-14`).

use std::cmp::Ordering;

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::manifesto::{
    ArtefatoRelease, CanalAtualizacao, ChavesPublicasPinadas, CompatibilidadeHost,
    ManifestoRelease, VerificadorAssinaturaMinisign, comparar_semver_nucleo, conferir_sha256_bytes,
    sanitizar_notas_resumo, selecionar_artefato_compativel, validar_feed_url_sintaxe_estrita,
    validar_janela_temporal, verificar_manifesto_assinado_offline,
};
use super::{eh_hex_exato, validar_semver_estrito};

pub const MAX_VERSOES_RETIDAS_ROLLBACK: usize = 3;

/// Espelho da linha singleton `atualizacao_estado (id = 1)` em `nucleo.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoAtualizacao {
    pub canal: CanalAtualizacao,
    pub feed_url: String,
    pub versao_atual: String,
    pub versao_seq_atual: i64,
    pub maior_versao_seq_vista: i64,
    pub versao_anterior: Option<String>,
    pub versao_seq_anterior: Option<i64>,
    pub versao_disponivel: Option<String>,
    pub versao_seq_disponivel: Option<i64>,
    pub rollback_disponivel: bool,
    pub estado_ciclo: String,
    pub ultima_verificacao_em: Option<i64>,
    pub ultima_troca_em: Option<i64>,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoHistoricoAtualizacao {
    Atualizar,
    RollbackAuto30s,
    RollbackManual,
}

impl ModoHistoricoAtualizacao {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Atualizar => "atualizar",
            Self::RollbackAuto30s => "rollback_auto_30s",
            Self::RollbackManual => "rollback_manual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoHistoricoAtualizacao {
    Iniciada,
    Baixada,
    Verificada,
    Drenando,
    Aplicando,
    ValidandoSaude,
    Concluida,
    RevertidaAuto,
    Falhou,
}

impl EstadoHistoricoAtualizacao {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Iniciada => "iniciada",
            Self::Baixada => "baixada",
            Self::Verificada => "verificada",
            Self::Drenando => "drenando",
            Self::Aplicando => "aplicando",
            Self::ValidandoSaude => "validando_saude",
            Self::Concluida => "concluida",
            Self::RevertidaAuto => "revertida_auto",
            Self::Falhou => "falhou",
        }
    }
}

/// Entrada para criação de uma linha de `atualizacao_historico`.
#[derive(Debug, Clone)]
pub struct NovoHistoricoAtualizacao {
    pub id: String,
    pub modo: ModoHistoricoAtualizacao,
    pub versao_origem: String,
    pub versao_seq_origem: i64,
    pub versao_alvo: String,
    pub versao_seq_alvo: i64,
    pub manifesto_sha256: String,
    pub minisign_key_id: String,
    pub artefato_sha256: String,
    pub backup_pre_id: Option<String>,
    pub ajudante_operacao_id: Option<String>,
    pub solicitante_pessoa: Option<String>,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub iniciada_em: i64,
}

/// Resultado da validação integral (`C8-08.2..5`) cruzando assinatura offline e estado persistido no SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoValidacaoManifesto {
    pub manifesto: ManifestoRelease,
    pub artefato: ArtefatoRelease,
    pub minisign_key_id: String,
    pub manifesto_sha256: String,
    pub chaves_revogadas_gravadas: Vec<String>,
}

/// Representação de uma versão residente em `releases/<versao>/` elegível para rollback manual (`C8-07.4`).
#[derive(Debug, Clone)]
pub struct VersaoResidenteDisco {
    pub versao: String,
    pub versao_seq: i64,
    pub manifesto_bytes: Vec<u8>,
    pub assinatura_minisig: String,
    pub artefato_bytes: Vec<u8>,
}

/// Entrada de gravação de sonda pós-troca em `eventos.db` (`atualizacao_sondas_saude`).
#[derive(Debug, Clone)]
pub struct RegistroSondaSaude {
    pub atualizacao_id: String,
    pub versao_alvo: String,
    pub tentativa_num: i64,
    pub decorrido_ms: i64,
    pub http_status: Option<i64>,
    pub sqlite_ok: bool,
    pub motor_canal_ok: bool,
    pub saudavel: bool,
    pub erro_sanitizado: String,
    pub em: i64,
}

/// Entrada de gravação append-only em `eventos.db` (`atualizacao_auditoria_ext`).
#[derive(Debug, Clone)]
pub struct RegistroAuditoriaExt {
    pub subsistema: String,
    pub acao: String,
    pub ator: String,
    pub alvo: String,
    pub resultado: String,
    pub detalhe: String,
    pub em: i64,
}

/// Par de pools SQLite (`nucleo.db` + `eventos.db`) do domínio `atualizacao_p11`.
#[derive(Debug, Clone)]
pub struct RepositorioAtualizacaoP11 {
    pub nucleo: SqlitePool,
    pub eventos: SqlitePool,
}

pub(crate) fn mapear_erro_sqlite(err: sqlx::Error, contexto: &str) -> Recusa {
    let msg = err.to_string();
    if msg.contains("atualizacao.downgrade_recusado")
        || msg.contains("atualizacao.maior_seq_nao_pode_regredir")
    {
        return Recusa::conflito(format!("atualizacao.downgrade_recusado: {msg}"));
    }
    if msg.contains("atualizacao.versao_em_quarentena") {
        return Recusa::conflito(format!("atualizacao.versao_em_quarentena: {msg}"));
    }
    if msg.contains("atualizacao.chave_revogada") {
        return Recusa::nova(422, format!("atualizacao.chave_revogada: {msg}"));
    }
    if msg.contains("atualizacao.requer_administrador")
        || msg.contains("receita.requer_administrador")
        || msg.contains("endereco.requer_administrador")
        || msg.contains("cli.requer_administrador")
        || msg.contains("diagnostico.requer_administrador")
    {
        return Recusa::proibido(msg);
    }
    if msg.contains("idx_atu_hist_unica_ativa") {
        return Recusa::conflito("atualizacao.em_andamento");
    }
    if msg.contains("idx_infra_rec_unica_exec") {
        return Recusa::conflito("receita.em_andamento");
    }
    if msg.contains("idx_endereco_trocas_unica_ativa") {
        return Recusa::conflito("endereco.troca_em_andamento");
    }
    if msg.contains("hospedagem.colisao_dominio_publicado") {
        return Recusa::conflito("hospedagem.colisao_dominio_publicado");
    }
    if msg.contains("auditoria.segredo_proibido") || msg.contains("auditoria.append_only") {
        return Recusa::proibido(msg);
    }
    Recusa::erro_interno(format!("{contexto}: {msg}"))
}

impl RepositorioAtualizacaoP11 {
    pub fn novo(nucleo: SqlitePool, eventos: SqlitePool) -> Self {
        Self { nucleo, eventos }
    }

    /// Inicializa a linha singleton `atualizacao_estado (id = 1)` com `ON CONFLICT DO NOTHING`
    /// validando `feed_url` (`https://`, sem `@`/espaços/controles/query/fragmento/`host_interno`, `#10`).
    pub async fn inicializar_estado_atualizacao(
        &self,
        canal: CanalAtualizacao,
        feed_url: &str,
        versao_atual: &str,
        versao_seq_atual: i64,
        agora_s: i64,
    ) -> Result<(), Recusa> {
        if !validar_semver_estrito(versao_atual, 5) || versao_seq_atual < 1 {
            return Err(Recusa::entrada_invalida(
                "atualizacao.estado_inicial_invalido",
            ));
        }
        validar_feed_url_sintaxe_estrita(feed_url)?;
        sqlx::query(
            "INSERT INTO atualizacao_estado (
                id, canal, feed_url, versao_atual, versao_seq_atual, maior_versao_seq_vista,
                rollback_disponivel, estado_ciclo, atualizado_em, etag
            ) VALUES (1, ?1, ?2, ?3, ?4, ?4, 0, 'estavel', ?5, ?6)
            ON CONFLICT(id) DO NOTHING",
        )
        .bind(canal.como_str())
        .bind(feed_url)
        .bind(versao_atual)
        .bind(versao_seq_atual)
        .bind(agora_s)
        .bind(format!("v{versao_seq_atual}-{agora_s}"))
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao inicializar atualizacao_estado"))?;
        Ok(())
    }

    /// Sincroniza `atualizacao_estado.estado_ciclo` (ex.: `'aplicando'`, `'validando_saude'`, `'erro_quarentena'`, `#16`).
    pub async fn atualizar_estado_ciclo(
        &self,
        estado_ciclo: &str,
        agora_s: i64,
    ) -> Result<(), Recusa> {
        let res = sqlx::query(
            "UPDATE atualizacao_estado
                SET estado_ciclo = ?1,
                    atualizado_em = ?2
              WHERE id = 1",
        )
        .bind(estado_ciclo)
        .bind(agora_s)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao atualizar estado_ciclo"))?;
        if res.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("atualizacao.estado_ausente"));
        }
        Ok(())
    }

    /// Lê a linha singleton `atualizacao_estado (id = 1)` usando apenas `try_get`.
    pub async fn obter_estado_atualizacao(&self) -> Result<EstadoAtualizacao, Recusa> {
        let row = sqlx::query(
            "SELECT canal, feed_url, versao_atual, versao_seq_atual, maior_versao_seq_vista,
                    versao_anterior, versao_seq_anterior, versao_disponivel, versao_seq_disponivel,
                    rollback_disponivel, estado_ciclo, ultima_verificacao_em, ultima_troca_em, atualizado_em
             FROM atualizacao_estado WHERE id = 1",
        )
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao ler atualizacao_estado"))?
        .ok_or_else(|| Recusa::nao_encontrado("atualizacao.estado_ausente"))?;

        let canal_str: String = row
            .try_get("canal")
            .map_err(|e| Recusa::erro_interno(format!("coluna canal: {e}")))?;
        let canal = CanalAtualizacao::de_str(&canal_str)
            .ok_or_else(|| Recusa::erro_interno("valor inválido em atualizacao_estado.canal"))?;
        let rollback_int: i64 = row
            .try_get("rollback_disponivel")
            .map_err(|e| Recusa::erro_interno(format!("coluna rollback_disponivel: {e}")))?;

        Ok(EstadoAtualizacao {
            canal,
            feed_url: row
                .try_get("feed_url")
                .map_err(|e| Recusa::erro_interno(format!("coluna feed_url: {e}")))?,
            versao_atual: row
                .try_get("versao_atual")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_atual: {e}")))?,
            versao_seq_atual: row
                .try_get("versao_seq_atual")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_seq_atual: {e}")))?,
            maior_versao_seq_vista: row
                .try_get("maior_versao_seq_vista")
                .map_err(|e| Recusa::erro_interno(format!("coluna maior_versao_seq_vista: {e}")))?,
            versao_anterior: row
                .try_get("versao_anterior")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_anterior: {e}")))?,
            versao_seq_anterior: row
                .try_get("versao_seq_anterior")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_seq_anterior: {e}")))?,
            versao_disponivel: row
                .try_get("versao_disponivel")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_disponivel: {e}")))?,
            versao_seq_disponivel: row
                .try_get("versao_seq_disponivel")
                .map_err(|e| Recusa::erro_interno(format!("coluna versao_seq_disponivel: {e}")))?,
            rollback_disponivel: rollback_int == 1,
            estado_ciclo: row
                .try_get("estado_ciclo")
                .map_err(|e| Recusa::erro_interno(format!("coluna estado_ciclo: {e}")))?,
            ultima_verificacao_em: row
                .try_get("ultima_verificacao_em")
                .map_err(|e| Recusa::erro_interno(format!("coluna ultima_verificacao_em: {e}")))?,
            ultima_troca_em: row
                .try_get("ultima_troca_em")
                .map_err(|e| Recusa::erro_interno(format!("coluna ultima_troca_em: {e}")))?,
            atualizado_em: row
                .try_get("atualizado_em")
                .map_err(|e| Recusa::erro_interno(format!("coluna atualizado_em: {e}")))?,
        })
    }

    /// Grava uma chave Minisign revogada de forma irreversível (`ON CONFLICT DO NOTHING`).
    pub async fn registrar_chave_revogada(
        &self,
        key_id: &str,
        motivo: &str,
        origem: &str,
        revogada_em: i64,
    ) -> Result<(), Recusa> {
        let key_norm = key_id.to_ascii_lowercase();
        if !eh_hex_exato(&key_norm, 16, true) {
            return Err(Recusa::entrada_invalida(
                "atualizacao.key_id_invalido: esperado 16 hex",
            ));
        }
        sqlx::query(
            "INSERT INTO atualizacao_chaves_revogadas (key_id, motivo, origem, revogada_em)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(key_id) DO NOTHING",
        )
        .bind(&key_norm)
        .bind(motivo)
        .bind(origem)
        .bind(revogada_em)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao registrar chave revogada"))?;
        Ok(())
    }

    /// Verifica se um `key_id` Minisign consta na lista irreversível de revogação.
    pub async fn chave_esta_revogada(&self, key_id: &str) -> Result<bool, Recusa> {
        let key_norm = key_id.to_ascii_lowercase();
        let row = sqlx::query(
            "SELECT 1 AS rev FROM atualizacao_chaves_revogadas WHERE lower(key_id) = ?1 LIMIT 1",
        )
        .bind(&key_norm)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao consultar atualizacao_chaves_revogadas"))?;
        Ok(row.is_some())
    }

    /// Coloca (ou reativa) uma versão falha em quarentena (`ativa = 1`).
    pub async fn colocar_em_quarentena(
        &self,
        versao: &str,
        versao_seq: i64,
        motivo: &str,
        erro_sanitizado: &str,
        bloqueada_em: i64,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO atualizacao_quarentena (
                versao, versao_seq, motivo, erro_sanitizado, ativa, bloqueada_em
             ) VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT(versao) DO UPDATE SET
                versao_seq = excluded.versao_seq,
                motivo = excluded.motivo,
                erro_sanitizado = excluded.erro_sanitizado,
                ativa = 1,
                bloqueada_em = excluded.bloqueada_em,
                liberada_em = NULL,
                liberada_por = NULL,
                desafio_n3_liberacao_id = NULL,
                desafio_n3_liberacao_hash = NULL",
        )
        .bind(versao)
        .bind(versao_seq)
        .bind(motivo)
        .bind(erro_sanitizado)
        .bind(bloqueada_em)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao colocar versão em quarentena"))?;
        Ok(())
    }

    /// Libera uma versão da quarentena sob autorização de administrador ativo + hash Nível 3 (`C8-07.5`).
    pub async fn liberar_quarentena(
        &self,
        versao: &str,
        admin_pessoa: &str,
        desafio_n3_id: Option<&str>,
        desafio_n3_hash: &str,
        liberada_em: i64,
    ) -> Result<(), Recusa> {
        if !eh_hex_exato(desafio_n3_hash, 64, true) {
            return Err(Recusa::entrada_invalida(
                "atualizacao.desafio_n3_hash_invalido",
            ));
        }
        let res = sqlx::query(
            "UPDATE atualizacao_quarentena
                SET ativa = 0,
                    liberada_em = ?1,
                    liberada_por = ?2,
                    desafio_n3_liberacao_id = ?3,
                    desafio_n3_liberacao_hash = ?4
              WHERE versao = ?5 AND ativa = 1",
        )
        .bind(liberada_em)
        .bind(admin_pessoa)
        .bind(desafio_n3_id)
        .bind(desafio_n3_hash)
        .bind(versao)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao liberar quarentena"))?;

        if res.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado(
                "atualizacao.quarentena_nao_encontrada",
            ));
        }
        Ok(())
    }

    pub async fn versao_em_quarentena(&self, versao: &str) -> Result<bool, Recusa> {
        let row = sqlx::query(
            "SELECT 1 AS q FROM atualizacao_quarentena WHERE versao = ?1 AND ativa = 1 LIMIT 1",
        )
        .bind(versao)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao consultar atualizacao_quarentena"))?;
        Ok(row.is_some())
    }

    /// Executa a validação fail-closed combinada (`C8-08.2..5` + `C8-07.3`, `#9`):
    /// 1. Assinatura Minisign offline + `trusted comment`;
    /// 2. Janela temporal anti-freeze (`422 atualizacao.manifesto_expirado`) e compatibilidade de alvo/contrato;
    /// 3. Dentro de **uma única transação `BEGIN IMMEDIATE`** (eliminando TOCTOU):
    ///    - checa revogação da chave assinante (`422 atualizacao.chave_revogada`);
    ///    - grava novas chaves em `manifesto.chaves_revogadas` e recheca auto-revogação;
    ///    - lê `atualizacao_estado`, confere SemVer `versao_atual >= min_versao_upgrade` (`422 atualizacao.alvo_incompativel`),
    ///      confere anti-downgrade (`409 atualizacao.downgrade_recusado`) e quarentena (`409 atualizacao.versao_em_quarentena`);
    ///    - sanitiza `notas_resumo` contra `M-73` e atualiza `maior_versao_seq_vista = MAX(maior_versao_seq_vista, ?1)`.
    pub async fn validar_manifesto_com_banco(
        &self,
        manifesto_bytes: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
        verificador: &dyn VerificadorAssinaturaMinisign,
        host: &CompatibilidadeHost,
        agora_s: i64,
    ) -> Result<ResultadoValidacaoManifesto, Recusa> {
        let (manifesto, key_id, manifesto_sha256) = verificar_manifesto_assinado_offline(
            manifesto_bytes,
            assinatura_minisig,
            chaves_pinadas,
            verificador,
        )?;

        validar_janela_temporal(&manifesto, agora_s)?;
        let artefato = selecionar_artefato_compativel(&manifesto, host)?.clone();
        let notas_sanitizadas = sanitizar_notas_resumo(&manifesto.notas_resumo);

        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão nucleo.db"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar BEGIN IMMEDIATE"))?;

        let key_norm = key_id.to_ascii_lowercase();
        let mut comitar_revogacoes_antes_de_err = false;
        let resultado: Result<Vec<String>, Recusa> = async {
            // 1. Verifica se o assinante já estava revogado
            let rev_atual = sqlx::query(
                "SELECT 1 AS rev FROM atualizacao_chaves_revogadas WHERE lower(key_id) = ?1 LIMIT 1",
            )
            .bind(&key_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao consultar atualizacao_chaves_revogadas"))?;
            if rev_atual.is_some() {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.chave_revogada: key_id assinante consta na lista de revogação",
                ));
            }

            // 2. Persiste todas as revogações declaradas no manifesto assinado
            let mut revogadas_novas = Vec::new();
            for rev in &manifesto.chaves_revogadas {
                let rev_norm = rev.to_ascii_lowercase();
                sqlx::query(
                    "INSERT INTO atualizacao_chaves_revogadas (key_id, motivo, origem, revogada_em)
                     VALUES (?1, 'revogada pelo manifesto assinado', 'manifesto', ?2)
                     ON CONFLICT(key_id) DO NOTHING",
                )
                .bind(&rev_norm)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "falha ao gravar chave revogada"))?;
                revogadas_novas.push(rev_norm);
            }

            // 3. Recheca se o próprio assinante acabou de ser auto-revogado
            let auto_rev = sqlx::query(
                "SELECT 1 AS rev FROM atualizacao_chaves_revogadas WHERE lower(key_id) = ?1 LIMIT 1",
            )
            .bind(&key_norm)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao rechecar revogação do assinante"))?;
            if auto_rev.is_some() {
                comitar_revogacoes_antes_de_err = true;
                return Err(Recusa::nova(
                    422,
                    "atualizacao.chave_revogada: key_id foi revogado pelo próprio manifesto",
                ));
            }

            // 4. Lê atualizacao_estado dentro da mesma transação (zero TOCTOU)
            let row_est = sqlx::query(
                "SELECT versao_atual, versao_seq_atual, maior_versao_seq_vista
                 FROM atualizacao_estado WHERE id = 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao ler atualizacao_estado"))?
            .ok_or_else(|| Recusa::nao_encontrado("atualizacao.estado_ausente"))?;

            let versao_atual: String = row_est
                .try_get("versao_atual")
                .map_err(|e| Recusa::erro_interno(format!("versao_atual: {e}")))?;
            let versao_seq_atual: i64 = row_est
                .try_get("versao_seq_atual")
                .map_err(|e| Recusa::erro_interno(format!("versao_seq_atual: {e}")))?;
            let maior_versao_seq_vista: i64 = row_est
                .try_get("maior_versao_seq_vista")
                .map_err(|e| Recusa::erro_interno(format!("maior_versao_seq_vista: {e}")))?;

            // 5. Checagem obrigatória `estado.versao_atual >= manifesto.min_versao_upgrade` (`#9`)
            if comparar_semver_nucleo(&versao_atual, &manifesto.min_versao_upgrade)?
                == Ordering::Less
            {
                return Err(Recusa::nova(
                    422,
                    format!(
                        "atualizacao.alvo_incompativel: versao_atual ({versao_atual}) abaixo de min_versao_upgrade ({})",
                        manifesto.min_versao_upgrade
                    ),
                ));
            }

            // 6. Trava anti-downgrade monotônica (`C8-07.3`)
            if manifesto.versao_seq <= versao_seq_atual
                || manifesto.versao_seq < maior_versao_seq_vista
            {
                return Err(Recusa::conflito(format!(
                    "atualizacao.downgrade_recusado: versao_seq={} <= atual={} ou < maior_vista={}",
                    manifesto.versao_seq, versao_seq_atual, maior_versao_seq_vista
                )));
            }

            // 7. Quarentena ativa (`C8-07.5`)
            let em_quar = sqlx::query(
                "SELECT 1 AS q FROM atualizacao_quarentena WHERE versao = ?1 AND ativa = 1 LIMIT 1",
            )
            .bind(&manifesto.versao)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao consultar atualizacao_quarentena"))?;
            if em_quar.is_some() {
                return Err(Recusa::conflito(format!(
                    "atualizacao.versao_em_quarentena: versao {}",
                    manifesto.versao
                )));
            }

            // 8. Atualização monotônica atômica com `MAX(maior_versao_seq_vista, ?1)` e changelog sanitizado
            sqlx::query(
                "UPDATE atualizacao_estado
                    SET maior_versao_seq_vista = MAX(maior_versao_seq_vista, ?1),
                        versao_disponivel = ?2,
                        versao_seq_disponivel = ?1,
                        changelog_disponivel_sanitizado = ?3,
                        ultima_verificacao_em = ?4,
                        atualizado_em = ?4
                  WHERE id = 1",
            )
            .bind(manifesto.versao_seq)
            .bind(&manifesto.versao)
            .bind(&notas_sanitizadas)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao atualizar marca d'água"))?;

            Ok(revogadas_novas)
        }
        .await;

        match resultado {
            Ok(revogadas_novas) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar verificação"))?;
                Ok(ResultadoValidacaoManifesto {
                    manifesto,
                    artefato,
                    minisign_key_id: key_norm,
                    manifesto_sha256,
                    chaves_revogadas_gravadas: revogadas_novas,
                })
            }
            Err(e) => {
                if comitar_revogacoes_antes_de_err {
                    let _ = sqlx::raw_sql("COMMIT").execute(&mut *conn).await;
                } else {
                    let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                }
                Err(e)
            }
        }
    }

    /// Registra o início de uma operação em `atualizacao_historico` (protegido por `idx_atu_hist_unica_ativa` e triggers).
    pub async fn iniciar_historico_atualizacao(
        &self,
        entrada: &NovoHistoricoAtualizacao,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO atualizacao_historico (
                id, modo, versao_origem, versao_seq_origem, versao_alvo, versao_seq_alvo,
                manifesto_sha256, minisign_key_id, artefato_sha256, estado,
                backup_pre_id, ajudante_operacao_id, solicitante_pessoa,
                desafio_n3_id, desafio_n3_hash, iniciada_em
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, 'iniciada',
                ?10, ?11, ?12,
                ?13, ?14, ?15
             )",
        )
        .bind(&entrada.id)
        .bind(entrada.modo.como_str())
        .bind(&entrada.versao_origem)
        .bind(entrada.versao_seq_origem)
        .bind(&entrada.versao_alvo)
        .bind(entrada.versao_seq_alvo)
        .bind(&entrada.manifesto_sha256)
        .bind(entrada.minisign_key_id.to_ascii_lowercase())
        .bind(&entrada.artefato_sha256)
        .bind(&entrada.backup_pre_id)
        .bind(&entrada.ajudante_operacao_id)
        .bind(&entrada.solicitante_pessoa)
        .bind(&entrada.desafio_n3_id)
        .bind(&entrada.desafio_n3_hash)
        .bind(entrada.iniciada_em)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao iniciar atualizacao_historico"))?;
        Ok(())
    }

    /// Atualiza etapa/métricas de uma operação ativa em `atualizacao_historico`.
    pub async fn avancar_historico_atualizacao(
        &self,
        id: &str,
        estado: EstadoHistoricoAtualizacao,
        sondas_saude_ok: i64,
        tempo_saude_ms: Option<i64>,
        erro_sanitizado: &str,
        concluida_em: Option<i64>,
    ) -> Result<(), Recusa> {
        let res = sqlx::query(
            "UPDATE atualizacao_historico
                SET estado = ?1,
                    sondas_saude_ok = ?2,
                    tempo_saude_ms = ?3,
                    erro_sanitizado = ?4,
                    concluida_em = ?5
              WHERE id = ?6",
        )
        .bind(estado.como_str())
        .bind(sondas_saude_ok)
        .bind(tempo_saude_ms)
        .bind(erro_sanitizado)
        .bind(concluida_em)
        .bind(id)
        .execute(&self.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao atualizar atualizacao_historico"))?;

        if res.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("atualizacao.historico_ausente"));
        }
        Ok(())
    }

    /// Promove atomicamente `atualizacao_estado` para a nova versão estável após `3` sondas verdes
    /// e encerra `atualizacao_historico` como `'concluida'` (`C8-14.3`).
    pub async fn promover_estado_concluido_atomico(
        &self,
        atualizacao_id: &str,
        versao_nova: &str,
        versao_seq_nova: i64,
        sondas_saude_ok: i64,
        tempo_saude_ms: i64,
        agora_s: i64,
    ) -> Result<(), Recusa> {
        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão nucleo.db"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao abrir transação de promoção"))?;

        let resultado: Result<(), Recusa> = async {
            let row = sqlx::query(
                "SELECT versao_atual, versao_seq_atual, maior_versao_seq_vista
                 FROM atualizacao_estado WHERE id = 1",
            )
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao ler estado na promoção"))?;

            let versao_prev: String = row
                .try_get("versao_atual")
                .map_err(|e| Recusa::erro_interno(format!("versao_atual: {e}")))?;
            let seq_prev: i64 = row
                .try_get("versao_seq_atual")
                .map_err(|e| Recusa::erro_interno(format!("versao_seq_atual: {e}")))?;
            let maior_vista: i64 = row
                .try_get("maior_versao_seq_vista")
                .map_err(|e| Recusa::erro_interno(format!("maior_versao_seq_vista: {e}")))?;

            let nova_maior = maior_vista.max(versao_seq_nova);
            sqlx::query(
                "UPDATE atualizacao_estado
                    SET versao_anterior = ?1,
                        versao_seq_anterior = ?2,
                        versao_atual = ?3,
                        versao_seq_atual = ?4,
                        maior_versao_seq_vista = ?5,
                        versao_disponivel = NULL,
                        versao_seq_disponivel = NULL,
                        rollback_disponivel = 1,
                        estado_ciclo = 'estavel',
                        ultima_troca_em = ?6,
                        atualizado_em = ?6
                  WHERE id = 1",
            )
            .bind(&versao_prev)
            .bind(seq_prev)
            .bind(versao_nova)
            .bind(versao_seq_nova)
            .bind(nova_maior)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao promover atualizacao_estado"))?;

            let res_hist = sqlx::query(
                "UPDATE atualizacao_historico
                    SET estado = 'concluida',
                        sondas_saude_ok = ?1,
                        tempo_saude_ms = ?2,
                        concluida_em = ?3
                  WHERE id = ?4",
            )
            .bind(sondas_saude_ok)
            .bind(tempo_saude_ms)
            .bind(agora_s)
            .bind(atualizacao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao encerrar atualizacao_historico"))?;
            if res_hist.rows_affected() != 1 {
                return Err(Recusa::nao_encontrado("atualizacao.historico_ausente"));
            }
            Ok(())
        }
        .await;

        match resultado {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar promoção"))?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Executa transacionalmente (`BEGIN IMMEDIATE`) o recuo controlado de `atualizacao_estado` sob
    /// `estado_ciclo = 'revertendo'`, ajustando simultaneamente `(versao_anterior, versao_seq_anterior, rollback_disponivel)`
    /// para satisfazer o `CHECK` do esquema `053`, preservando `maior_versao_seq_vista` intacta,
    /// colocando opcionalmente `versao_falha` em quarentena e encerrando `atualizacao_historico` (`C8-14.4.4`).
    #[allow(clippy::too_many_arguments)]
    pub async fn aplicar_recuo_estado_atomico(
        &self,
        atualizacao_id: &str,
        versao_destino: &str,
        versao_seq_destino: i64,
        proxima_versao_anterior: Option<(&str, i64)>,
        quarentena_falha: Option<(&str, i64, &str, &str)>,
        estado_final_historico: EstadoHistoricoAtualizacao,
        tempo_saude_ms: Option<i64>,
        erro_sanitizado: &str,
        agora_s: i64,
    ) -> Result<(), Recusa> {
        if let Some((_, seq_ant)) = proxima_versao_anterior
            && (seq_ant < 1 || seq_ant >= versao_seq_destino)
        {
            return Err(Recusa::entrada_invalida(
                "atualizacao.versao_anterior_invalida_no_recuo",
            ));
        }

        let mut conn = self
            .nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao adquirir conexão nucleo.db"))?;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao abrir transação de recuo"))?;

        let resultado: Result<(), Recusa> = async {
            let (ant_v, ant_seq, rb_disp): (Option<&str>, Option<i64>, i64) =
                match proxima_versao_anterior {
                    Some((v, s)) => (Some(v), Some(s), 1),
                    None => (None, None, 0),
                };

            // 1. Recuo controlado sob estado_ciclo = 'revertendo' (preserva maior_versao_seq_vista).
            sqlx::query(
                "UPDATE atualizacao_estado
                    SET estado_ciclo = 'revertendo',
                        versao_atual = ?1,
                        versao_seq_atual = ?2,
                        versao_anterior = ?3,
                        versao_seq_anterior = ?4,
                        rollback_disponivel = ?5,
                        ultima_troca_em = ?6,
                        atualizado_em = ?6
                  WHERE id = 1",
            )
            .bind(versao_destino)
            .bind(versao_seq_destino)
            .bind(ant_v)
            .bind(ant_seq)
            .bind(rb_disp)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao recuar atualizacao_estado"))?;

            // 2. Caso haja versão falha (rollback automático), grava quarentena ativa = 1.
            let proximo_ciclo = if let Some((v_falha, seq_falha, motivo, err_q)) = quarentena_falha
            {
                sqlx::query(
                    "INSERT INTO atualizacao_quarentena (
                        versao, versao_seq, motivo, erro_sanitizado, ativa, bloqueada_em
                     ) VALUES (?1, ?2, ?3, ?4, 1, ?5)
                     ON CONFLICT(versao) DO UPDATE SET
                        versao_seq = excluded.versao_seq,
                        motivo = excluded.motivo,
                        erro_sanitizado = excluded.erro_sanitizado,
                        ativa = 1,
                        bloqueada_em = excluded.bloqueada_em,
                        liberada_em = NULL,
                        liberada_por = NULL,
                        desafio_n3_liberacao_id = NULL,
                        desafio_n3_liberacao_hash = NULL",
                )
                .bind(v_falha)
                .bind(seq_falha)
                .bind(motivo)
                .bind(err_q)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite(e, "falha ao gravar quarentena no recuo"))?;
                "erro_quarentena"
            } else {
                "estavel"
            };

            // 3. Conclui transição de ciclo e fecha atualizacao_historico.
            sqlx::query(
                "UPDATE atualizacao_estado
                    SET estado_ciclo = ?1,
                        atualizado_em = ?2
                  WHERE id = 1",
            )
            .bind(proximo_ciclo)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao finalizar estado_ciclo após recuo"))?;

            let res_hist = sqlx::query(
                "UPDATE atualizacao_historico
                    SET estado = ?1,
                        tempo_saude_ms = ?2,
                        erro_sanitizado = ?3,
                        concluida_em = ?4
                  WHERE id = ?5",
            )
            .bind(estado_final_historico.como_str())
            .bind(tempo_saude_ms)
            .bind(erro_sanitizado)
            .bind(agora_s)
            .bind(atualizacao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite(e, "falha ao fechar atualizacao_historico no recuo"))?;
            if res_hist.rows_affected() != 1 {
                return Err(Recusa::nao_encontrado("atualizacao.historico_ausente"));
            }

            Ok(())
        }
        .await;

        match resultado {
            Ok(()) => {
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite(e, "falha ao commitar recuo atômico"))?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Valida a elegibilidade e integridade criptográfica de um rollback manual explícito Nível 3
    /// para uma das últimas `3` versões mantidas em disco (`C8-07.4`), sem reduzir `maior_versao_seq_vista`.
    pub async fn validar_candidato_rollback_manual(
        &self,
        versao_destino: &str,
        residentes: &[VersaoResidenteDisco],
        chaves_pinadas: &ChavesPublicasPinadas,
        verificador: &dyn VerificadorAssinaturaMinisign,
        host: &CompatibilidadeHost,
    ) -> Result<(ManifestoRelease, ArtefatoRelease, String, String), Recusa> {
        let estado = self.obter_estado_atualizacao().await?;

        let mut ordenadas: Vec<&VersaoResidenteDisco> = residentes
            .iter()
            .filter(|v| v.versao_seq < estado.versao_seq_atual)
            .collect();
        ordenadas.sort_by_key(|a| std::cmp::Reverse(a.versao_seq));
        ordenadas.truncate(MAX_VERSOES_RETIDAS_ROLLBACK);

        let candidato = ordenadas
            .into_iter()
            .find(|v| v.versao == versao_destino)
            .ok_or_else(|| {
                Recusa::conflito(
                    "atualizacao.rollback_indisponivel: versão fora das últimas 3 mantidas em disco",
                )
            })?;

        let (manifesto, key_id, manifesto_sha256) = verificar_manifesto_assinado_offline(
            &candidato.manifesto_bytes,
            &candidato.assinatura_minisig,
            chaves_pinadas,
            verificador,
        )?;
        if manifesto.versao != candidato.versao || manifesto.versao_seq != candidato.versao_seq {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: versão do manifesto em disco diverge do diretório",
            ));
        }
        if self.chave_esta_revogada(&key_id).await? {
            return Err(Recusa::nova(
                422,
                "atualizacao.chave_revogada: versão residente assinada por chave revogada",
            ));
        }
        let artefato = selecionar_artefato_compativel(&manifesto, host)?.clone();
        conferir_sha256_bytes(&candidato.artefato_bytes, &artefato.sha256)?;

        Ok((manifesto, artefato, key_id, manifesto_sha256))
    }

    /// Grava uma tentativa de sonda pós-troca em `eventos.db` (`atualizacao_sondas_saude`).
    pub async fn registrar_sonda_saude(&self, sonda: &RegistroSondaSaude) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO atualizacao_sondas_saude (
                atualizacao_id, versao_alvo, tentativa_num, decorrido_ms,
                http_status, sqlite_ok, motor_canal_ok, saudavel, erro_sanitizado, em
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&sonda.atualizacao_id)
        .bind(&sonda.versao_alvo)
        .bind(sonda.tentativa_num)
        .bind(sonda.decorrido_ms)
        .bind(sonda.http_status)
        .bind(i64::from(sonda.sqlite_ok))
        .bind(i64::from(sonda.motor_canal_ok))
        .bind(i64::from(sonda.saudavel))
        .bind(&sonda.erro_sanitizado)
        .bind(sonda.em)
        .execute(&self.eventos)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao gravar atualizacao_sondas_saude"))?;
        Ok(())
    }

    /// Grava uma entrada append-only em `eventos.db` (`atualizacao_auditoria_ext`).
    pub async fn registrar_auditoria_ext(&self, reg: &RegistroAuditoriaExt) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO atualizacao_auditoria_ext (
                subsistema, acao, ator, alvo, resultado, detalhe, em
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&reg.subsistema)
        .bind(&reg.acao)
        .bind(&reg.ator)
        .bind(&reg.alvo)
        .bind(&reg.resultado)
        .bind(&reg.detalhe)
        .bind(reg.em)
        .execute(&self.eventos)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao gravar atualizacao_auditoria_ext"))?;
        Ok(())
    }

    /// Grava evento operacional na tabela `registro` de `eventos.db` (protegida pelos triggers `006`).
    pub async fn registrar_evento_registro(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        em: i64,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(detalhe)
        .bind(em)
        .execute(&self.eventos)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao gravar registro em eventos.db"))?;
        Ok(())
    }
}
