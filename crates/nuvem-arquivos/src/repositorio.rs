//! Repositório `sqlx` sobre `nucleo.db` para `nuvem_destinos`, `nuvem_vinculos`, `nuvem_politicas`
//! e `nuvem_trabalhos` (migração 092).
//!
//! Todas as consultas usam parâmetros vinculados (`?`), jamais interpolam SQL e nunca devolvem
//! credenciais em texto puro (o destino guarda apenas `cofre_ref`).

use std::collections::HashMap;

use nucleo_fundacao::Recusa;
use sqlx::{Row, SqlitePool};

use crate::dominio::{
    ConfigDestino, DestinoNuvem, EstadoLocalVinculo, EstadoTrabalhoNuvem, ModoPolitica,
    OrigemVinculo, PastaVirtualNuvem, PoliticaNuvem, ProvedorNuvem, ResumoUsoNuvem,
    SeloNuvemArquivo, TipoTrabalhoNuvem, TrabalhoNuvem, VinculoNuvem, gerar_id_opaco,
    normalizar_prefixo, pasta_pai_de, sintetizar_pastas_virtuais, validar_caminho_relativo,
    validar_cofre_ref, validar_config_destino, validar_id_destino, validar_md5_hex,
    validar_sha256_hex,
};

/// Entrada para criação ou atualização de destino de nuvem.
#[derive(Debug, Clone)]
pub struct EntradaDestinoNuvem {
    pub id: String,
    pub area_id: Option<String>,
    pub nome: String,
    pub config: ConfigDestino,
    pub cofre_ref: String,
    pub somente_leitura: bool,
    pub ativo: bool,
    pub criado_por: String,
}

/// Entrada para registrar ou atualizar um vínculo de arquivo na nuvem.
#[derive(Debug, Clone)]
pub struct EntradaVinculoNuvem {
    pub origem: OrigemVinculo,
    pub area_id: String,
    pub caminho_rel: String,
    pub drive_arquivo_id: Option<i64>,
    pub drive_versao: Option<i64>,
    pub destino_id: String,
    pub chave_remota: String,
    pub id_remoto: Option<String>,
    pub etag_remoto: Option<String>,
    pub sha256: String,
    pub md5: Option<String>,
    pub tamanho_bytes: u64,
    pub mime_seguro: String,
    pub mtime_ms: i64,
    pub estado_local: EstadoLocalVinculo,
    pub miniatura_chave: Option<String>,
}

/// Entrada para criação ou atualização de política automática.
#[derive(Debug, Clone)]
pub struct EntradaPoliticaNuvem {
    pub id: Option<String>,
    pub area_id: String,
    pub origem: OrigemVinculo,
    pub prefixo_caminho: String,
    pub destino_id: String,
    pub modo: ModoPolitica,
    pub dias_inativo: i64,
    pub tamanho_min_bytes: u64,
    pub habilitada: bool,
    pub pausada: bool,
    pub criado_por: String,
}

/// Entrada para enfileirar trabalho durável em `nuvem_trabalhos`.
#[derive(Debug, Clone)]
pub struct EntradaTrabalhoNuvem {
    pub tipo: TipoTrabalhoNuvem,
    pub area_id: String,
    pub destino_id: String,
    pub origem: OrigemVinculo,
    pub caminho_rel: String,
    pub vinculo_id: Option<String>,
    pub bytes_total: u64,
    pub arquivos_total: i64,
    pub pedido_por: String,
}

/// Resultado da consulta de uma pasta na árvore (vínculos diretos + subpastas virtuais).
#[derive(Debug, Clone, Default)]
pub struct ConteudoPastaNuvem {
    pub arquivos: Vec<(VinculoNuvem, SeloNuvemArquivo)>,
    pub pastas_virtuais: Vec<PastaVirtualNuvem>,
}

/// Repositório de sincronização em nuvem sobre o pool de `nucleo.db`.
#[derive(Debug, Clone)]
pub struct RepositorioNuvem {
    pool: SqlitePool,
}

impl RepositorioNuvem {
    pub fn novo(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    // -------------------------------------------------------- Destinos

    pub async fn salvar_destino(
        &self,
        ent: &EntradaDestinoNuvem,
        agora_ms: i64,
    ) -> Result<DestinoNuvem, Recusa> {
        let id = validar_id_destino(&ent.id)?;
        let nome = ent.nome.trim();
        if nome.is_empty() || nome.chars().count() > 120 {
            return Err(Recusa::entrada_invalida(
                "Nome do destino deve ter entre 1 e 120 caracteres.",
            ));
        }
        validar_config_destino(&ent.config)?;
        let config_json = ent.config.para_json()?;
        let cofre_ref = validar_cofre_ref(&ent.cofre_ref)?;
        let provedor = ent.config.provedor();

        let existe: Option<i64> =
            sqlx::query_scalar("SELECT criado_em FROM nuvem_destinos WHERE id = ?1")
                .bind(&id)
                .fetch_optional(&self.pool)
                .await
                .map_err(err_banco)?;

        if let Some(criado_em) = existe {
            sqlx::query(
                "UPDATE nuvem_destinos \
                 SET area_id = ?2, nome = ?3, provedor = ?4, config_json = ?5, cofre_ref = ?6, \
                     somente_leitura = ?7, ativo = ?8, atualizado_em = ?9 \
                 WHERE id = ?1",
            )
            .bind(&id)
            .bind(&ent.area_id)
            .bind(nome)
            .bind(provedor.as_str())
            .bind(&config_json)
            .bind(&cofre_ref)
            .bind(i64::from(ent.somente_leitura))
            .bind(i64::from(ent.ativo))
            .bind(agora_ms)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
            let _ = criado_em;
        } else {
            sqlx::query(
                "INSERT INTO nuvem_destinos \
                 (id, area_id, nome, provedor, config_json, cofre_ref, somente_leitura, ativo, \
                  criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            )
            .bind(&id)
            .bind(&ent.area_id)
            .bind(nome)
            .bind(provedor.as_str())
            .bind(&config_json)
            .bind(&cofre_ref)
            .bind(i64::from(ent.somente_leitura))
            .bind(i64::from(ent.ativo))
            .bind(ent.criado_por.trim())
            .bind(agora_ms)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
        }

        self.obter_destino(&id)
            .await?
            .ok_or_else(|| Recusa::erro_interno("destino não encontrado após salvar"))
    }

    pub async fn obter_destino(&self, id: &str) -> Result<Option<DestinoNuvem>, Recusa> {
        let row = sqlx::query(
            "SELECT id, area_id, nome, provedor, config_json, cofre_ref, somente_leitura, ativo, \
                    ultimo_teste_em, ultimo_erro, criado_por, criado_em, atualizado_em \
             FROM nuvem_destinos WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(err_banco)?;
        row.as_ref().map(ler_destino).transpose()
    }

    /// Lista destinos visíveis para `area_id` (da própria área + compartilhados com `area_id IS NULL`).
    pub async fn listar_destinos(
        &self,
        area_id: Option<&str>,
    ) -> Result<Vec<DestinoNuvem>, Recusa> {
        let rows = match area_id {
            Some(a) => {
                sqlx::query(
                    "SELECT id, area_id, nome, provedor, config_json, cofre_ref, somente_leitura, ativo, \
                            ultimo_teste_em, ultimo_erro, criado_por, criado_em, atualizado_em \
                     FROM nuvem_destinos \
                     WHERE area_id IS NULL OR area_id = ?1 \
                     ORDER BY nome COLLATE NOCASE, id",
                )
                .bind(a)
                .fetch_all(&self.pool)
                .await
                .map_err(err_banco)?
            }
            None => {
                sqlx::query(
                    "SELECT id, area_id, nome, provedor, config_json, cofre_ref, somente_leitura, ativo, \
                            ultimo_teste_em, ultimo_erro, criado_por, criado_em, atualizado_em \
                     FROM nuvem_destinos \
                     ORDER BY nome COLLATE NOCASE, id",
                )
                .fetch_all(&self.pool)
                .await
                .map_err(err_banco)?
            }
        };
        rows.iter().map(ler_destino).collect()
    }

    pub async fn marcar_teste_destino(
        &self,
        id: &str,
        agora_ms: i64,
        erro: Option<&str>,
    ) -> Result<(), Recusa> {
        let erro_limpo = erro.map(|e| e.chars().take(480).collect::<String>());
        let r = sqlx::query(
            "UPDATE nuvem_destinos \
             SET ultimo_teste_em = ?2, ultimo_erro = ?3, atualizado_em = ?2 \
             WHERE id = ?1",
        )
        .bind(id)
        .bind(agora_ms)
        .bind(erro_limpo)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        if r.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("Destino de nuvem não encontrado."));
        }
        Ok(())
    }

    pub async fn remover_destino(&self, id: &str) -> Result<(), Recusa> {
        let qtd_vinculos: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nuvem_vinculos WHERE destino_id = ?1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(err_banco)?;
        if qtd_vinculos > 0 {
            return Err(Recusa::conflito(format!(
                "Destino ainda possui {qtd_vinculos} arquivo(s) vinculado(s). Desvincule ou traga antes de remover."
            )));
        }
        let qtd_politicas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nuvem_politicas WHERE destino_id = ?1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(err_banco)?;
        if qtd_politicas > 0 {
            return Err(Recusa::conflito(format!(
                "Destino ainda possui {qtd_politicas} política(s) configurada(s). Remova as políticas antes de excluir o destino."
            )));
        }
        let qtd_ativos: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nuvem_trabalhos WHERE destino_id = ?1 AND estado IN ('pendente', 'rodando')",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(err_banco)?;
        if qtd_ativos > 0 {
            return Err(Recusa::conflito(format!(
                "Destino possui {qtd_ativos} transferência(s) em andamento. Aguarde concluir antes de remover."
            )));
        }
        let r = sqlx::query("DELETE FROM nuvem_destinos WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
        if r.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("Destino de nuvem não encontrado."));
        }
        Ok(())
    }

    // -------------------------------------------------------- Vínculos

    pub async fn salvar_vinculo(
        &self,
        ent: &EntradaVinculoNuvem,
        agora_ms: i64,
    ) -> Result<VinculoNuvem, Recusa> {
        let caminho = validar_caminho_relativo(&ent.caminho_rel, false)?;
        let pasta_pai = pasta_pai_de(&caminho);
        let chave_remota = ent.chave_remota.trim().trim_start_matches('/');
        if chave_remota.is_empty() || chave_remota.len() > 1024 {
            return Err(Recusa::entrada_invalida("chave_remota inválida."));
        }
        let sha256 = validar_sha256_hex(&ent.sha256)?;
        let md5 = ent.md5.as_deref().map(validar_md5_hex).transpose()?;
        let tamanho_i64 = i64::try_from(ent.tamanho_bytes)
            .map_err(|_| Recusa::entrada_invalida("tamanho_bytes inválido."))?;

        let existente = match ent.origem {
            OrigemVinculo::Area => self.obter_vinculo_area(&ent.area_id, &caminho).await?,
            OrigemVinculo::Drive => {
                let did = ent.drive_arquivo_id.ok_or_else(|| {
                    Recusa::entrada_invalida("drive_arquivo_id obrigatório para origem drive.")
                })?;
                self.obter_vinculo_drive(did, ent.drive_versao).await?
            }
        };

        self.validar_posse_chave_remota(
            &ent.destino_id,
            chave_remota,
            ent.origem,
            &ent.area_id,
            &caminho,
            ent.drive_arquivo_id,
            ent.drive_versao,
            existente.as_ref().map(|v| v.id.as_str()),
        )
        .await?;

        let id = if let Some(prev) = existente {
            sqlx::query(
                "UPDATE nuvem_vinculos \
                 SET caminho_rel = ?2, pasta_pai = ?3, destino_id = ?4, chave_remota = ?5, \
                     id_remoto = ?6, etag_remoto = ?7, sha256 = ?8, md5 = ?9, tamanho_bytes = ?10, \
                     mime_seguro = ?11, mtime_ms = ?12, estado_local = ?13, miniatura_chave = COALESCE(?14, miniatura_chave), \
                     sincronizado_em = ?15, verificado_em = ?15, ultimo_erro = NULL, atualizado_em = ?15 \
                 WHERE id = ?1",
            )
            .bind(&prev.id)
            .bind(&caminho)
            .bind(&pasta_pai)
            .bind(&ent.destino_id)
            .bind(chave_remota)
            .bind(&ent.id_remoto)
            .bind(&ent.etag_remoto)
            .bind(&sha256)
            .bind(&md5)
            .bind(tamanho_i64)
            .bind(ent.mime_seguro.trim())
            .bind(ent.mtime_ms)
            .bind(ent.estado_local.as_str())
            .bind(&ent.miniatura_chave)
            .bind(agora_ms)
            .execute(&self.pool)
            .await
            .map_err(err_salvar_vinculo)?;
            prev.id
        } else {
            let novo_id = gerar_id_opaco("nv")?;
            sqlx::query(
                "INSERT INTO nuvem_vinculos \
                 (id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                  destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                  mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                  verificado_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                         ?17, ?18, ?19, ?19, ?19, ?19)",
            )
            .bind(&novo_id)
            .bind(ent.origem.as_str())
            .bind(&ent.area_id)
            .bind(&caminho)
            .bind(&pasta_pai)
            .bind(ent.drive_arquivo_id)
            .bind(ent.drive_versao)
            .bind(&ent.destino_id)
            .bind(chave_remota)
            .bind(&ent.id_remoto)
            .bind(&ent.etag_remoto)
            .bind(&sha256)
            .bind(&md5)
            .bind(tamanho_i64)
            .bind(ent.mime_seguro.trim())
            .bind(ent.mtime_ms)
            .bind(ent.estado_local.as_str())
            .bind(&ent.miniatura_chave)
            .bind(agora_ms)
            .execute(&self.pool)
            .await
            .map_err(err_salvar_vinculo)?;
            novo_id
        };

        self.obter_vinculo(&id)
            .await?
            .ok_or_else(|| Recusa::erro_interno("vínculo não encontrado após salvar"))
    }

    pub async fn obter_vinculo(&self, id: &str) -> Result<Option<VinculoNuvem>, Recusa> {
        let row = sqlx::query(
            "SELECT id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                    destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                    mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                    verificado_em, ultimo_erro, criado_em, atualizado_em \
             FROM nuvem_vinculos WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(err_banco)?;
        row.as_ref().map(ler_vinculo).transpose()
    }

    pub async fn obter_vinculos_por_destino_e_chave(
        &self,
        destino_id: &str,
        chave_remota: &str,
    ) -> Result<Vec<VinculoNuvem>, Recusa> {
        let chave_norm = chave_remota.trim().trim_start_matches('/');
        let rows = sqlx::query(
            "SELECT id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                    destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                    mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                    verificado_em, ultimo_erro, criado_em, atualizado_em \
             FROM nuvem_vinculos \
             WHERE destino_id = ?1 AND chave_remota = ?2",
        )
        .bind(destino_id)
        .bind(chave_norm)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;
        rows.iter().map(ler_vinculo).collect()
    }

    /// Valida posse e unicidade de `(destino_id, chave_remota)` antes de sobrescrever no envio ou
    /// remover objeto no remoto. Recusa com `409 Conflict` caso outro vínculo de área/origem ou
    /// item distinto já ocupe a mesma `(destino_id, chave_remota)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn validar_posse_chave_remota(
        &self,
        destino_id: &str,
        chave_remota: &str,
        origem: OrigemVinculo,
        area_id: &str,
        caminho_rel: &str,
        drive_arquivo_id: Option<i64>,
        drive_versao: Option<i64>,
        vinculo_id_esperado: Option<&str>,
    ) -> Result<(), Recusa> {
        let caminho_norm = validar_caminho_relativo(caminho_rel, false)?;
        let existentes = self
            .obter_vinculos_por_destino_e_chave(destino_id, chave_remota)
            .await?;
        for ex in existentes {
            let mesmo_id = vinculo_id_esperado.is_none_or(|id| ex.id == id);
            let mesmo_dono = ex.origem == origem
                && ex.area_id == area_id
                && match origem {
                    OrigemVinculo::Area => ex.caminho_rel == caminho_norm,
                    OrigemVinculo::Drive => {
                        ex.drive_arquivo_id == drive_arquivo_id && ex.drive_versao == drive_versao
                    }
                };
            if !mesmo_id || !mesmo_dono {
                return Err(Recusa::conflito(
                    "Chave remota já está vinculada a outro arquivo ou área neste destino.",
                ));
            }
        }
        Ok(())
    }

    pub async fn obter_vinculo_area(
        &self,
        area_id: &str,
        caminho_rel: &str,
    ) -> Result<Option<VinculoNuvem>, Recusa> {
        let row = sqlx::query(
            "SELECT id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                    destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                    mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                    verificado_em, ultimo_erro, criado_em, atualizado_em \
             FROM nuvem_vinculos WHERE origem = 'area' AND area_id = ?1 AND caminho_rel = ?2",
        )
        .bind(area_id)
        .bind(caminho_rel)
        .fetch_optional(&self.pool)
        .await
        .map_err(err_banco)?;
        row.as_ref().map(ler_vinculo).transpose()
    }

    pub async fn obter_vinculo_drive(
        &self,
        drive_arquivo_id: i64,
        drive_versao: Option<i64>,
    ) -> Result<Option<VinculoNuvem>, Recusa> {
        let row = match drive_versao {
            Some(v) => {
                sqlx::query(
                    "SELECT id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                            destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                            mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                            verificado_em, ultimo_erro, criado_em, atualizado_em \
                     FROM nuvem_vinculos \
                     WHERE origem = 'drive' AND drive_arquivo_id = ?1 AND drive_versao = ?2",
                )
                .bind(drive_arquivo_id)
                .bind(v)
                .fetch_optional(&self.pool)
                .await
                .map_err(err_banco)?
            }
            None => {
                sqlx::query(
                    "SELECT id, origem, area_id, caminho_rel, pasta_pai, drive_arquivo_id, drive_versao, \
                            destino_id, chave_remota, id_remoto, etag_remoto, sha256, md5, tamanho_bytes, \
                            mime_seguro, mtime_ms, estado_local, miniatura_chave, sincronizado_em, \
                            verificado_em, ultimo_erro, criado_em, atualizado_em \
                     FROM nuvem_vinculos \
                     WHERE origem = 'drive' AND drive_arquivo_id = ?1 AND drive_versao IS NULL",
                )
                .bind(drive_arquivo_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(err_banco)?
            }
        };
        row.as_ref().map(ler_vinculo).transpose()
    }

    pub async fn atualizar_estado_vinculo(
        &self,
        id: &str,
        estado: EstadoLocalVinculo,
        miniatura_chave: Option<&str>,
        erro: Option<&str>,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let erro_limpo = erro.map(|e| e.chars().take(480).collect::<String>());
        let r = sqlx::query(
            "UPDATE nuvem_vinculos \
             SET estado_local = ?2, miniatura_chave = COALESCE(?3, miniatura_chave), \
                 ultimo_erro = ?4, verificado_em = CASE WHEN ?4 IS NULL THEN ?5 ELSE verificado_em END, \
                 atualizado_em = ?5 \
             WHERE id = ?1",
        )
        .bind(id)
        .bind(estado.as_str())
        .bind(miniatura_chave)
        .bind(erro_limpo)
        .bind(agora_ms)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        if r.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("Vínculo de nuvem não encontrado."));
        }
        Ok(())
    }

    pub async fn remover_vinculo(&self, id: &str) -> Result<(), Recusa> {
        let r = sqlx::query("DELETE FROM nuvem_vinculos WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
        if r.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("Vínculo de nuvem não encontrado."));
        }
        Ok(())
    }

    /// Retorna vínculos diretamente em `pasta` + subpastas virtuais sintetizadas de vínculos mais
    /// profundos (para mesclar na árvore de Arquivos da Área ou do Drive).
    pub async fn listar_pasta_e_virtuais(
        &self,
        origem: OrigemVinculo,
        area_id: &str,
        pasta: &str,
    ) -> Result<ConteudoPastaNuvem, Recusa> {
        let pasta_norm = validar_caminho_relativo(pasta, true)?;
        let rows = sqlx::query(
            "SELECT v.id, v.origem, v.area_id, v.caminho_rel, v.pasta_pai, v.drive_arquivo_id, \
                    v.drive_versao, v.destino_id, v.chave_remota, v.id_remoto, v.etag_remoto, \
                    v.sha256, v.md5, v.tamanho_bytes, v.mime_seguro, v.mtime_ms, v.estado_local, \
                    v.miniatura_chave, v.sincronizado_em, v.verificado_em, v.ultimo_erro, \
                    v.criado_em, v.atualizado_em, d.nome AS destino_nome, d.provedor AS destino_provedor \
             FROM nuvem_vinculos v \
             JOIN nuvem_destinos d ON d.id = v.destino_id \
             WHERE v.origem = ?1 AND v.area_id = ?2 AND v.pasta_pai = ?3 AND v.drive_versao IS NULL \
             ORDER BY v.caminho_rel COLLATE NOCASE",
        )
        .bind(origem.as_str())
        .bind(area_id)
        .bind(&pasta_norm)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;

        let mut arquivos = Vec::with_capacity(rows.len());
        for row in &rows {
            let v = ler_vinculo(row)?;
            let destino_nome: String = row.try_get("destino_nome").map_err(err_banco)?;
            let prov_s: String = row.try_get("destino_provedor").map_err(err_banco)?;
            let provedor = ProvedorNuvem::parse(&prov_s)?;
            let selo = SeloNuvemArquivo {
                vinculo_id: v.id.clone(),
                destino_id: v.destino_id.clone(),
                destino_nome,
                provedor,
                estado_local: v.estado_local,
                chave_remota: v.chave_remota.clone(),
                tamanho_bytes: v.tamanho_bytes,
                sha256: v.sha256.clone(),
                sincronizado_em: v.sincronizado_em,
            };
            arquivos.push((v, selo));
        }

        // Busca descendentes em subpastas para sintetizar pastas virtuais.
        let like_pat = if pasta_norm.is_empty() {
            "%/%".to_owned()
        } else {
            format!("{pasta_norm}/%/%")
        };
        let sub_rows = sqlx::query(
            "SELECT v.caminho_rel, v.tamanho_bytes, d.provedor \
             FROM nuvem_vinculos v \
             JOIN nuvem_destinos d ON d.id = v.destino_id \
             WHERE v.origem = ?1 AND v.area_id = ?2 AND v.drive_versao IS NULL \
               AND v.caminho_rel LIKE ?3",
        )
        .bind(origem.as_str())
        .bind(area_id)
        .bind(&like_pat)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;

        let mut sub_tuplas = Vec::with_capacity(sub_rows.len());
        for row in &sub_rows {
            let cam: String = row.try_get("caminho_rel").map_err(err_banco)?;
            let tam: i64 = row.try_get("tamanho_bytes").map_err(err_banco)?;
            let prov_s: String = row.try_get("provedor").map_err(err_banco)?;
            sub_tuplas.push((
                cam,
                u64::try_from(tam).unwrap_or(0),
                ProvedorNuvem::parse(&prov_s)?,
            ));
        }
        let pastas_virtuais = sintetizar_pastas_virtuais(&pasta_norm, &sub_tuplas);

        Ok(ConteudoPastaNuvem {
            arquivos,
            pastas_virtuais,
        })
    }

    /// Lista vínculos de uma área filtrando por termo (para mesclar em `arquivos/buscar` e na tela).
    pub async fn buscar_vinculos(
        &self,
        origem: Option<OrigemVinculo>,
        area_id: &str,
        termo: &str,
        destino_id: Option<&str>,
        limite: i64,
    ) -> Result<Vec<(VinculoNuvem, SeloNuvemArquivo)>, Recusa> {
        let lim = limite.clamp(1, 500);
        let padrao = format!("%{}%", termo.trim().to_ascii_lowercase());
        let rows = sqlx::query(
            "SELECT v.id, v.origem, v.area_id, v.caminho_rel, v.pasta_pai, v.drive_arquivo_id, \
                    v.drive_versao, v.destino_id, v.chave_remota, v.id_remoto, v.etag_remoto, \
                    v.sha256, v.md5, v.tamanho_bytes, v.mime_seguro, v.mtime_ms, v.estado_local, \
                    v.miniatura_chave, v.sincronizado_em, v.verificado_em, v.ultimo_erro, \
                    v.criado_em, v.atualizado_em, d.nome AS destino_nome, d.provedor AS destino_provedor \
             FROM nuvem_vinculos v \
             JOIN nuvem_destinos d ON d.id = v.destino_id \
             WHERE v.area_id = ?1 \
               AND (?2 IS NULL OR v.origem = ?2) \
               AND (?3 IS NULL OR v.destino_id = ?3) \
               AND (?4 = '%%' OR lower(v.caminho_rel) LIKE ?4) \
               AND v.drive_versao IS NULL \
             ORDER BY v.atualizado_em DESC, v.caminho_rel \
             LIMIT ?5",
        )
        .bind(area_id)
        .bind(origem.map(OrigemVinculo::as_str))
        .bind(destino_id)
        .bind(&padrao)
        .bind(lim)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let v = ler_vinculo(row)?;
            let destino_nome: String = row.try_get("destino_nome").map_err(err_banco)?;
            let prov_s: String = row.try_get("destino_provedor").map_err(err_banco)?;
            let provedor = ProvedorNuvem::parse(&prov_s)?;
            let selo = SeloNuvemArquivo {
                vinculo_id: v.id.clone(),
                destino_id: v.destino_id.clone(),
                destino_nome,
                provedor,
                estado_local: v.estado_local,
                chave_remota: v.chave_remota.clone(),
                tamanho_bytes: v.tamanho_bytes,
                sha256: v.sha256.clone(),
                sincronizado_em: v.sincronizado_em,
            };
            out.push((v, selo));
        }
        Ok(out)
    }

    /// Mapa `drive_arquivo_id -> SeloNuvemArquivo` para anotar listagens do Drive sem N+1.
    pub async fn selos_drive_da_area(
        &self,
        area_id: &str,
    ) -> Result<HashMap<i64, SeloNuvemArquivo>, Recusa> {
        let rows = sqlx::query(
            "SELECT v.id, v.drive_arquivo_id, v.destino_id, v.chave_remota, v.tamanho_bytes, \
                    v.sha256, v.estado_local, v.sincronizado_em, d.nome AS destino_nome, \
                    d.provedor AS destino_provedor \
             FROM nuvem_vinculos v \
             JOIN nuvem_destinos d ON d.id = v.destino_id \
             WHERE v.origem = 'drive' AND v.area_id = ?1 AND v.drive_versao IS NULL \
               AND v.drive_arquivo_id IS NOT NULL",
        )
        .bind(area_id)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;

        let mut mapa = HashMap::with_capacity(rows.len());
        for row in &rows {
            let did: i64 = row.try_get("drive_arquivo_id").map_err(err_banco)?;
            let prov_s: String = row.try_get("destino_provedor").map_err(err_banco)?;
            let est_s: String = row.try_get("estado_local").map_err(err_banco)?;
            let tam: i64 = row.try_get("tamanho_bytes").map_err(err_banco)?;
            mapa.insert(
                did,
                SeloNuvemArquivo {
                    vinculo_id: row.try_get("id").map_err(err_banco)?,
                    destino_id: row.try_get("destino_id").map_err(err_banco)?,
                    destino_nome: row.try_get("destino_nome").map_err(err_banco)?,
                    provedor: ProvedorNuvem::parse(&prov_s)?,
                    estado_local: EstadoLocalVinculo::parse(&est_s)?,
                    chave_remota: row.try_get("chave_remota").map_err(err_banco)?,
                    tamanho_bytes: u64::try_from(tam).unwrap_or(0),
                    sha256: row.try_get("sha256").map_err(err_banco)?,
                    sincronizado_em: row.try_get("sincronizado_em").map_err(err_banco)?,
                },
            );
        }
        Ok(mapa)
    }

    /// Selos do Drive para um conjunto de áreas legíveis (`None` = todas as áreas, admin).
    pub async fn selos_drive_das_areas(
        &self,
        areas: Option<&[String]>,
    ) -> Result<HashMap<i64, SeloNuvemArquivo>, Recusa> {
        let rows = if let Some(lista) = areas {
            if lista.is_empty() {
                return Ok(HashMap::new());
            }
            let mut qb = sqlx::QueryBuilder::new(
                "SELECT v.id, v.drive_arquivo_id, v.destino_id, v.chave_remota, v.tamanho_bytes, \
                        v.sha256, v.estado_local, v.sincronizado_em, d.nome AS destino_nome, \
                        d.provedor AS destino_provedor \
                 FROM nuvem_vinculos v \
                 JOIN nuvem_destinos d ON d.id = v.destino_id \
                 WHERE v.origem = 'drive' AND v.drive_versao IS NULL \
                   AND v.drive_arquivo_id IS NOT NULL AND v.area_id IN (",
            );
            let mut sep = qb.separated(", ");
            for a in lista {
                sep.push_bind(a);
            }
            qb.push(")");
            qb.build().fetch_all(&self.pool).await.map_err(err_banco)?
        } else {
            sqlx::query(
                "SELECT v.id, v.drive_arquivo_id, v.destino_id, v.chave_remota, v.tamanho_bytes, \
                        v.sha256, v.estado_local, v.sincronizado_em, d.nome AS destino_nome, \
                        d.provedor AS destino_provedor \
                 FROM nuvem_vinculos v \
                 JOIN nuvem_destinos d ON d.id = v.destino_id \
                 WHERE v.origem = 'drive' AND v.drive_versao IS NULL \
                   AND v.drive_arquivo_id IS NOT NULL",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(err_banco)?
        };

        let mut mapa = HashMap::with_capacity(rows.len());
        for row in &rows {
            let did: i64 = row.try_get("drive_arquivo_id").map_err(err_banco)?;
            let prov_s: String = row.try_get("destino_provedor").map_err(err_banco)?;
            let est_s: String = row.try_get("estado_local").map_err(err_banco)?;
            let tam: i64 = row.try_get("tamanho_bytes").map_err(err_banco)?;
            mapa.insert(
                did,
                SeloNuvemArquivo {
                    vinculo_id: row.try_get("id").map_err(err_banco)?,
                    destino_id: row.try_get("destino_id").map_err(err_banco)?,
                    destino_nome: row.try_get("destino_nome").map_err(err_banco)?,
                    provedor: ProvedorNuvem::parse(&prov_s)?,
                    estado_local: EstadoLocalVinculo::parse(&est_s)?,
                    chave_remota: row.try_get("chave_remota").map_err(err_banco)?,
                    tamanho_bytes: u64::try_from(tam).unwrap_or(0),
                    sha256: row.try_get("sha256").map_err(err_banco)?,
                    sincronizado_em: row.try_get("sincronizado_em").map_err(err_banco)?,
                },
            );
        }
        Ok(mapa)
    }

    /// Uso em nuvem do Drive somando todas as áreas legíveis (`None` = todas as áreas, admin).
    pub async fn uso_nuvem_drive_das_areas(
        &self,
        areas: Option<&[String]>,
    ) -> Result<ResumoUsoNuvem, Recusa> {
        let row = if let Some(lista) = areas {
            if lista.is_empty() {
                return Ok(ResumoUsoNuvem::default());
            }
            let mut qb = sqlx::QueryBuilder::new(
                "SELECT \
                    COUNT(*) AS total, \
                    COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN 1 ELSE 0 END), 0) AS sn_arq, \
                    COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS sn_bytes, \
                    COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN 1 ELSE 0 END), 0) AS loc_arq, \
                    COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS loc_bytes \
                 FROM nuvem_vinculos \
                 WHERE origem = 'drive' AND drive_versao IS NULL AND area_id IN (",
            );
            let mut sep = qb.separated(", ");
            for a in lista {
                sep.push_bind(a);
            }
            qb.push(")");
            qb.build().fetch_one(&self.pool).await.map_err(err_banco)?
        } else {
            sqlx::query(
                "SELECT \
                    COUNT(*) AS total, \
                    COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN 1 ELSE 0 END), 0) AS sn_arq, \
                    COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS sn_bytes, \
                    COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN 1 ELSE 0 END), 0) AS loc_arq, \
                    COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS loc_bytes \
                 FROM nuvem_vinculos \
                 WHERE origem = 'drive' AND drive_versao IS NULL",
            )
            .fetch_one(&self.pool)
            .await
            .map_err(err_banco)?
        };

        Ok(ResumoUsoNuvem {
            total_vinculos: row.try_get("total").map_err(err_banco)?,
            somente_nuvem_arquivos: row.try_get("sn_arq").map_err(err_banco)?,
            somente_nuvem_bytes: u64::try_from(
                row.try_get::<i64, _>("sn_bytes").map_err(err_banco)?,
            )
            .unwrap_or(0),
            sincronizados_arquivos: row.try_get("loc_arq").map_err(err_banco)?,
            sincronizados_bytes: u64::try_from(
                row.try_get::<i64, _>("loc_bytes").map_err(err_banco)?,
            )
            .unwrap_or(0),
        })
    }

    pub async fn uso_nuvem_area(
        &self,
        area_id: &str,
        origem: Option<OrigemVinculo>,
    ) -> Result<ResumoUsoNuvem, Recusa> {
        let row = sqlx::query(
            "SELECT \
                COUNT(*) AS total, \
                COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN 1 ELSE 0 END), 0) AS sn_arq, \
                COALESCE(SUM(CASE WHEN estado_local = 'somente_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS sn_bytes, \
                COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN 1 ELSE 0 END), 0) AS loc_arq, \
                COALESCE(SUM(CASE WHEN estado_local = 'local_e_nuvem' THEN tamanho_bytes ELSE 0 END), 0) AS loc_bytes \
             FROM nuvem_vinculos \
             WHERE area_id = ?1 AND (?2 IS NULL OR origem = ?2) AND drive_versao IS NULL",
        )
        .bind(area_id)
        .bind(origem.map(OrigemVinculo::as_str))
        .fetch_one(&self.pool)
        .await
        .map_err(err_banco)?;

        Ok(ResumoUsoNuvem {
            total_vinculos: row.try_get("total").map_err(err_banco)?,
            somente_nuvem_arquivos: row.try_get("sn_arq").map_err(err_banco)?,
            somente_nuvem_bytes: u64::try_from(
                row.try_get::<i64, _>("sn_bytes").map_err(err_banco)?,
            )
            .unwrap_or(0),
            sincronizados_arquivos: row.try_get("loc_arq").map_err(err_banco)?,
            sincronizados_bytes: u64::try_from(
                row.try_get::<i64, _>("loc_bytes").map_err(err_banco)?,
            )
            .unwrap_or(0),
        })
    }

    // -------------------------------------------------------- Políticas

    pub async fn salvar_politica(
        &self,
        ent: &EntradaPoliticaNuvem,
        agora_ms: i64,
    ) -> Result<PoliticaNuvem, Recusa> {
        let prefixo = normalizar_prefixo(&ent.prefixo_caminho)?;
        if !(0..=3650).contains(&ent.dias_inativo) {
            return Err(Recusa::entrada_invalida(
                "dias_inativo deve estar entre 0 e 3650.",
            ));
        }
        let tam_min = i64::try_from(ent.tamanho_min_bytes)
            .map_err(|_| Recusa::entrada_invalida("tamanho_min_bytes inválido."))?;
        let id = match &ent.id {
            Some(i) if !i.trim().is_empty() => i.trim().to_owned(),
            _ => gerar_id_opaco("np")?,
        };

        let area_existente: Option<String> =
            sqlx::query_scalar("SELECT area_id FROM nuvem_politicas WHERE id = ?1")
                .bind(&id)
                .fetch_optional(&self.pool)
                .await
                .map_err(err_banco)?;

        if let Some(area_dona) = area_existente {
            if area_dona != ent.area_id {
                return Err(Recusa::nao_encontrado(
                    "Política de nuvem não encontrada nesta área.",
                ));
            }
            let r = sqlx::query(
                "UPDATE nuvem_politicas \
                 SET prefixo_caminho = ?2, destino_id = ?3, modo = ?4, dias_inativo = ?5, \
                     tamanho_min_bytes = ?6, habilitada = ?7, pausada = ?8, atualizado_em = ?9 \
                 WHERE id = ?1 AND area_id = ?10",
            )
            .bind(&id)
            .bind(&prefixo)
            .bind(&ent.destino_id)
            .bind(ent.modo.as_str())
            .bind(ent.dias_inativo)
            .bind(tam_min)
            .bind(i64::from(ent.habilitada))
            .bind(i64::from(ent.pausada))
            .bind(agora_ms)
            .bind(&ent.area_id)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
            if r.rows_affected() == 0 {
                return Err(Recusa::nao_encontrado(
                    "Política de nuvem não encontrada nesta área.",
                ));
            }
        } else {
            sqlx::query(
                "INSERT INTO nuvem_politicas \
                 (id, area_id, origem, prefixo_caminho, destino_id, modo, dias_inativo, \
                  tamanho_min_bytes, habilitada, pausada, criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
            )
            .bind(&id)
            .bind(&ent.area_id)
            .bind(ent.origem.as_str())
            .bind(&prefixo)
            .bind(&ent.destino_id)
            .bind(ent.modo.as_str())
            .bind(ent.dias_inativo)
            .bind(tam_min)
            .bind(i64::from(ent.habilitada))
            .bind(i64::from(ent.pausada))
            .bind(ent.criado_por.trim())
            .bind(agora_ms)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
        }

        self.obter_politica(&id)
            .await?
            .ok_or_else(|| Recusa::erro_interno("política não encontrada após salvar"))
    }

    pub async fn obter_politica(&self, id: &str) -> Result<Option<PoliticaNuvem>, Recusa> {
        let row = sqlx::query(
            "SELECT id, area_id, origem, prefixo_caminho, destino_id, modo, dias_inativo, \
                    tamanho_min_bytes, habilitada, pausada, ultima_rodada_em, ultimo_erro, \
                    criado_por, criado_em, atualizado_em \
             FROM nuvem_politicas WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(err_banco)?;
        row.as_ref().map(ler_politica).transpose()
    }

    pub async fn listar_politicas(
        &self,
        area_id: Option<&str>,
    ) -> Result<Vec<PoliticaNuvem>, Recusa> {
        let rows = match area_id {
            Some(a) => sqlx::query(
                "SELECT id, area_id, origem, prefixo_caminho, destino_id, modo, dias_inativo, \
                            tamanho_min_bytes, habilitada, pausada, ultima_rodada_em, ultimo_erro, \
                            criado_por, criado_em, atualizado_em \
                     FROM nuvem_politicas WHERE area_id = ?1 ORDER BY prefixo_caminho, id",
            )
            .bind(a)
            .fetch_all(&self.pool)
            .await
            .map_err(err_banco)?,
            None => sqlx::query(
                "SELECT id, area_id, origem, prefixo_caminho, destino_id, modo, dias_inativo, \
                            tamanho_min_bytes, habilitada, pausada, ultima_rodada_em, ultimo_erro, \
                            criado_por, criado_em, atualizado_em \
                     FROM nuvem_politicas WHERE habilitada = 1 AND pausada = 0 \
                     ORDER BY area_id, prefixo_caminho, id",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(err_banco)?,
        };
        rows.iter().map(ler_politica).collect()
    }

    pub async fn remover_politica(&self, area_id: &str, id: &str) -> Result<(), Recusa> {
        let r = sqlx::query("DELETE FROM nuvem_politicas WHERE id = ?1 AND area_id = ?2")
            .bind(id)
            .bind(area_id)
            .execute(&self.pool)
            .await
            .map_err(err_banco)?;
        if r.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("Política de nuvem não encontrada."));
        }
        Ok(())
    }

    pub async fn marcar_rodada_politica(
        &self,
        id: &str,
        agora_ms: i64,
        erro: Option<&str>,
    ) -> Result<(), Recusa> {
        let erro_limpo = erro.map(|e| e.chars().take(480).collect::<String>());
        sqlx::query(
            "UPDATE nuvem_politicas SET ultima_rodada_em = ?2, ultimo_erro = ?3, atualizado_em = ?2 WHERE id = ?1",
        )
        .bind(id)
        .bind(agora_ms)
        .bind(erro_limpo)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        Ok(())
    }

    // -------------------------------------------------------- Trabalhos (fila durável)

    pub async fn criar_trabalho(
        &self,
        ent: &EntradaTrabalhoNuvem,
        agora_ms: i64,
    ) -> Result<TrabalhoNuvem, Recusa> {
        let caminho = validar_caminho_relativo(&ent.caminho_rel, true)?;
        let id = gerar_id_opaco("nt")?;
        let bytes_total = i64::try_from(ent.bytes_total).unwrap_or(i64::MAX);
        sqlx::query(
            "INSERT INTO nuvem_trabalhos \
             (id, tipo, area_id, destino_id, origem, caminho_rel, vinculo_id, estado, \
              bytes_total, bytes_feitos, arquivos_total, arquivos_feitos, pedido_por, \
              criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pendente', ?8, 0, ?9, 0, ?10, ?11, ?11)",
        )
        .bind(&id)
        .bind(ent.tipo.as_str())
        .bind(&ent.area_id)
        .bind(&ent.destino_id)
        .bind(ent.origem.as_str())
        .bind(&caminho)
        .bind(&ent.vinculo_id)
        .bind(bytes_total)
        .bind(ent.arquivos_total.max(0))
        .bind(ent.pedido_por.trim())
        .bind(agora_ms)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;

        self.obter_trabalho(&id)
            .await?
            .ok_or_else(|| Recusa::erro_interno("trabalho não encontrado após criar"))
    }

    pub async fn obter_trabalho(&self, id: &str) -> Result<Option<TrabalhoNuvem>, Recusa> {
        let row = sqlx::query(
            "SELECT id, tipo, area_id, destino_id, origem, caminho_rel, vinculo_id, estado, \
                    bytes_total, bytes_feitos, arquivos_total, arquivos_feitos, rodada_token, \
                    heartbeat_em, motivo_erro, pedido_por, criado_em, atualizado_em \
             FROM nuvem_trabalhos WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(err_banco)?;
        row.as_ref().map(ler_trabalho).transpose()
    }

    pub async fn iniciar_trabalho_cas(
        &self,
        id: &str,
        rodada_token: &str,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        let r = sqlx::query(
            "UPDATE nuvem_trabalhos \
             SET estado = 'rodando', rodada_token = ?2, heartbeat_em = ?3, atualizado_em = ?3 \
             WHERE id = ?1 AND estado = 'pendente'",
        )
        .bind(id)
        .bind(rodada_token)
        .bind(agora_ms)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn atualizar_progresso_trabalho(
        &self,
        id: &str,
        rodada_token: &str,
        bytes_feitos: u64,
        arquivos_feitos: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let bf = i64::try_from(bytes_feitos).unwrap_or(i64::MAX);
        sqlx::query(
            "UPDATE nuvem_trabalhos \
             SET bytes_feitos = ?3, arquivos_feitos = ?4, heartbeat_em = ?5, atualizado_em = ?5 \
             WHERE id = ?1 AND estado = 'rodando' AND rodada_token = ?2",
        )
        .bind(id)
        .bind(rodada_token)
        .bind(bf)
        .bind(arquivos_feitos.max(0))
        .bind(agora_ms)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finalizar_trabalho(
        &self,
        id: &str,
        rodada_token: &str,
        estado: EstadoTrabalhoNuvem,
        bytes_feitos: u64,
        arquivos_feitos: i64,
        motivo_erro: Option<&str>,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let bf = i64::try_from(bytes_feitos).unwrap_or(i64::MAX);
        let erro = motivo_erro.map(|e| e.chars().take(480).collect::<String>());
        sqlx::query(
            "UPDATE nuvem_trabalhos \
             SET estado = ?3, bytes_feitos = ?4, arquivos_feitos = ?5, motivo_erro = ?6, \
                 heartbeat_em = ?7, atualizado_em = ?7 \
             WHERE id = ?1 AND rodada_token = ?2",
        )
        .bind(id)
        .bind(rodada_token)
        .bind(estado.as_str())
        .bind(bf)
        .bind(arquivos_feitos.max(0))
        .bind(erro)
        .bind(agora_ms)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        Ok(())
    }

    pub async fn listar_trabalhos(
        &self,
        area_id: &str,
        limite: i64,
    ) -> Result<Vec<TrabalhoNuvem>, Recusa> {
        let lim = limite.clamp(1, 100);
        let rows = sqlx::query(
            "SELECT id, tipo, area_id, destino_id, origem, caminho_rel, vinculo_id, estado, \
                    bytes_total, bytes_feitos, arquivos_total, arquivos_feitos, rodada_token, \
                    heartbeat_em, motivo_erro, pedido_por, criado_em, atualizado_em \
             FROM nuvem_trabalhos \
             WHERE area_id = ?1 \
             ORDER BY criado_em DESC LIMIT ?2",
        )
        .bind(area_id)
        .bind(lim)
        .fetch_all(&self.pool)
        .await
        .map_err(err_banco)?;
        rows.iter().map(ler_trabalho).collect()
    }

    /// Reconcilia trabalhos presos em `rodando` cujo `heartbeat_em` excedeu `timeout_ms`.
    pub async fn reconciliar_trabalhos_orfaos(
        &self,
        agora_ms: i64,
        timeout_ms: i64,
    ) -> Result<u64, Recusa> {
        let limite = agora_ms.saturating_sub(timeout_ms.max(1_000));
        let r = sqlx::query(
            "UPDATE nuvem_trabalhos \
             SET estado = 'erro', motivo_erro = 'trabalho interrompido (tempo limite de heartbeat excedido)', \
                 atualizado_em = ?1 \
             WHERE estado = 'rodando' AND COALESCE(heartbeat_em, criado_em) < ?2",
        )
        .bind(agora_ms)
        .bind(limite)
        .execute(&self.pool)
        .await
        .map_err(err_banco)?;
        Ok(r.rows_affected())
    }
}

// ------------------------------------------------------------ leitores de linha

fn err_banco(e: sqlx::Error) -> Recusa {
    Recusa::erro_interno(format!("erro no banco de nuvem: {e}"))
}

fn err_salvar_vinculo(e: sqlx::Error) -> Recusa {
    if e.as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        return Recusa::conflito(
            "Chave remota já está vinculada a outro arquivo ou área neste destino.",
        );
    }
    err_banco(e)
}

fn ler_destino(row: &sqlx::sqlite::SqliteRow) -> Result<DestinoNuvem, Recusa> {
    let prov_s: String = row.try_get("provedor").map_err(err_banco)?;
    Ok(DestinoNuvem {
        id: row.try_get("id").map_err(err_banco)?,
        area_id: row.try_get("area_id").map_err(err_banco)?,
        nome: row.try_get("nome").map_err(err_banco)?,
        provedor: ProvedorNuvem::parse(&prov_s)?,
        config_json: row.try_get("config_json").map_err(err_banco)?,
        cofre_ref: row.try_get("cofre_ref").map_err(err_banco)?,
        somente_leitura: row
            .try_get::<i64, _>("somente_leitura")
            .map_err(err_banco)?
            != 0,
        ativo: row.try_get::<i64, _>("ativo").map_err(err_banco)? != 0,
        ultimo_teste_em: row.try_get("ultimo_teste_em").map_err(err_banco)?,
        ultimo_erro: row.try_get("ultimo_erro").map_err(err_banco)?,
        criado_por: row.try_get("criado_por").map_err(err_banco)?,
        criado_em: row.try_get("criado_em").map_err(err_banco)?,
        atualizado_em: row.try_get("atualizado_em").map_err(err_banco)?,
    })
}

fn ler_vinculo(row: &sqlx::sqlite::SqliteRow) -> Result<VinculoNuvem, Recusa> {
    let orig_s: String = row.try_get("origem").map_err(err_banco)?;
    let est_s: String = row.try_get("estado_local").map_err(err_banco)?;
    let tam: i64 = row.try_get("tamanho_bytes").map_err(err_banco)?;
    Ok(VinculoNuvem {
        id: row.try_get("id").map_err(err_banco)?,
        origem: OrigemVinculo::parse(&orig_s)?,
        area_id: row.try_get("area_id").map_err(err_banco)?,
        caminho_rel: row.try_get("caminho_rel").map_err(err_banco)?,
        pasta_pai: row.try_get("pasta_pai").map_err(err_banco)?,
        drive_arquivo_id: row.try_get("drive_arquivo_id").map_err(err_banco)?,
        drive_versao: row.try_get("drive_versao").map_err(err_banco)?,
        destino_id: row.try_get("destino_id").map_err(err_banco)?,
        chave_remota: row.try_get("chave_remota").map_err(err_banco)?,
        id_remoto: row.try_get("id_remoto").map_err(err_banco)?,
        etag_remoto: row.try_get("etag_remoto").map_err(err_banco)?,
        sha256: row.try_get("sha256").map_err(err_banco)?,
        md5: row.try_get("md5").map_err(err_banco)?,
        tamanho_bytes: u64::try_from(tam).unwrap_or(0),
        mime_seguro: row.try_get("mime_seguro").map_err(err_banco)?,
        mtime_ms: row.try_get("mtime_ms").map_err(err_banco)?,
        estado_local: EstadoLocalVinculo::parse(&est_s)?,
        miniatura_chave: row.try_get("miniatura_chave").map_err(err_banco)?,
        sincronizado_em: row.try_get("sincronizado_em").map_err(err_banco)?,
        verificado_em: row.try_get("verificado_em").map_err(err_banco)?,
        ultimo_erro: row.try_get("ultimo_erro").map_err(err_banco)?,
        criado_em: row.try_get("criado_em").map_err(err_banco)?,
        atualizado_em: row.try_get("atualizado_em").map_err(err_banco)?,
    })
}

fn ler_politica(row: &sqlx::sqlite::SqliteRow) -> Result<PoliticaNuvem, Recusa> {
    let orig_s: String = row.try_get("origem").map_err(err_banco)?;
    let modo_s: String = row.try_get("modo").map_err(err_banco)?;
    let tam_min: i64 = row.try_get("tamanho_min_bytes").map_err(err_banco)?;
    Ok(PoliticaNuvem {
        id: row.try_get("id").map_err(err_banco)?,
        area_id: row.try_get("area_id").map_err(err_banco)?,
        origem: OrigemVinculo::parse(&orig_s)?,
        prefixo_caminho: row.try_get("prefixo_caminho").map_err(err_banco)?,
        destino_id: row.try_get("destino_id").map_err(err_banco)?,
        modo: ModoPolitica::parse(&modo_s)?,
        dias_inativo: row.try_get("dias_inativo").map_err(err_banco)?,
        tamanho_min_bytes: u64::try_from(tam_min).unwrap_or(0),
        habilitada: row.try_get::<i64, _>("habilitada").map_err(err_banco)? != 0,
        pausada: row.try_get::<i64, _>("pausada").map_err(err_banco)? != 0,
        ultima_rodada_em: row.try_get("ultima_rodada_em").map_err(err_banco)?,
        ultimo_erro: row.try_get("ultimo_erro").map_err(err_banco)?,
        criado_por: row.try_get("criado_por").map_err(err_banco)?,
        criado_em: row.try_get("criado_em").map_err(err_banco)?,
        atualizado_em: row.try_get("atualizado_em").map_err(err_banco)?,
    })
}

fn ler_trabalho(row: &sqlx::sqlite::SqliteRow) -> Result<TrabalhoNuvem, Recusa> {
    let tipo_s: String = row.try_get("tipo").map_err(err_banco)?;
    let orig_s: String = row.try_get("origem").map_err(err_banco)?;
    let est_s: String = row.try_get("estado").map_err(err_banco)?;
    let bt: i64 = row.try_get("bytes_total").map_err(err_banco)?;
    let bf: i64 = row.try_get("bytes_feitos").map_err(err_banco)?;
    Ok(TrabalhoNuvem {
        id: row.try_get("id").map_err(err_banco)?,
        tipo: TipoTrabalhoNuvem::parse(&tipo_s)?,
        area_id: row.try_get("area_id").map_err(err_banco)?,
        destino_id: row.try_get("destino_id").map_err(err_banco)?,
        origem: OrigemVinculo::parse(&orig_s)?,
        caminho_rel: row.try_get("caminho_rel").map_err(err_banco)?,
        vinculo_id: row.try_get("vinculo_id").map_err(err_banco)?,
        estado: EstadoTrabalhoNuvem::parse(&est_s)?,
        bytes_total: u64::try_from(bt).unwrap_or(0),
        bytes_feitos: u64::try_from(bf).unwrap_or(0),
        arquivos_total: row.try_get("arquivos_total").map_err(err_banco)?,
        arquivos_feitos: row.try_get("arquivos_feitos").map_err(err_banco)?,
        rodada_token: row.try_get("rodada_token").map_err(err_banco)?,
        heartbeat_em: row.try_get("heartbeat_em").map_err(err_banco)?,
        motivo_erro: row.try_get("motivo_erro").map_err(err_banco)?,
        pedido_por: row.try_get("pedido_por").map_err(err_banco)?,
        criado_em: row.try_get("criado_em").map_err(err_banco)?,
        atualizado_em: row.try_get("atualizado_em").map_err(err_banco)?,
    })
}
