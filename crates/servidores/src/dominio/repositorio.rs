//! Repositório SQLite tipado (`sqlx::SqlitePool`, 100% `try_get`, zero `row.get`) para o domínio
//! `CADERNO-13` v1.1 (`nucleo.db` `055` + `eventos.db` `008`), cobrindo `R2-1`, `R2-2` e `R2-3`.

use super::util::hex_aleatorio;
use nucleo_fundacao::recusa::Recusa;
use sqlx::{Row, SqliteConnection, SqlitePool, sqlite::SqliteRow};

use super::modelo::{
    Ambiente, AtualizacaoServidorInput, CadastroServidorInput, ContadoresServidores, EscopoAcesso,
    EstadoPedidoS24, EstadoServidor, EstadoTarefa, EstadoTerminal, EstadoTunel,
    LIMITE_INLINE_SFTP_ESCREVER_BYTES, MAX_CARGA_CANONICA_S24_BYTES, MAX_SFTP_ENVIAR_BYTES,
    MAX_SFTP_ESCREVER_BYTES, MAX_TTL_PEDIDO_S24_S, ModoInstalacao, ModoTransporte, NivelAcao,
    OperacaoS24, OrigemChave, PapelConta, PedidoS24Ssh, PerfilAcesso, PermissaoFuncionario,
    PermissaoPessoa, RegistroAuditoriaSsh, RegistroSondaSsh, ServidorSsh, TarefaSsh, TerminalSsh,
    TipoBind, TunelSsh, VisibilidadePessoas, comparar_tempo_constante, eh_hex_64, sha256_hex,
    validar_algoritmo_host_key, validar_cadastro_servidor, validar_chave_publica_openssh,
    validar_coerencia_transporte, validar_dimensoes_terminal, validar_host_key_sha256,
    validar_host_sintaxe, validar_id_prefixado, validar_intervalo_sonda, validar_nome,
    validar_pasta_absoluta, validar_porta, validar_snapshot_local_rel, validar_ttl_tunel,
    validar_usuario_remoto,
};
use super::redator::redigir_segredos;
use super::sftp_e_tuneis::{
    parsear_regra_destino_tunel, validar_bind_tunel, validar_destino_tunel,
    validar_porta_local_efetiva,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResumoTeardown {
    pub servidores_afetados: Vec<String>,
    pub terminais_encerrados: u64,
    pub tuneis_encerrados: u64,
    pub pedidos_s24_expirados: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultadoLimpezaPedidosS24 {
    pub removidos: usize,
    pub expirados_saneados: usize,
    pub total_pendentes_antes: usize,
    pub por_servidor: Vec<(String, usize)>,
    pub pedidos_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NovaTarefaInput {
    pub tarefa_id: String,
    pub servidor_id: String,
    pub dono_pessoa: String,
    pub funcionario_id: Option<i64>,
    pub conversa_id: Option<i64>,
    pub sessao_id: String,
    pub comando_real: String,
    pub remote_dir: String,
    pub remote_pgid: Option<i64>,
    pub remote_starttime: String,
    pub exigiu_aprovacao: bool,
}

#[derive(Debug, Clone)]
pub struct NovoTunelInput {
    pub tunel_id: String,
    pub servidor_id: String,
    pub dono_pessoa: String,
    pub funcionario_id: Option<i64>,
    pub sessao_id: String,
    pub tipo_bind: TipoBind,
    pub bind_local: Option<String>,
    /// Porta solicitada pelo chamador (`None`/`Some(0)` obrigatório para agente em `tcp_loopback`, Achado #5).
    pub porta_local_solicitada: Option<u16>,
    /// Porta real (`1024..=65535`) alocada pelo kernel e persistida no banco (`None` em `uds`).
    pub porta_local_efetiva: Option<u16>,
    pub caminho_soquete_local: Option<String>,
    pub host_remoto: String,
    pub porta_remota: u16,
    pub descricao: String,
    pub ttl_s: i64,
    pub eh_agente: bool,
}

/// Entrada para criação de pedido `S-24` (`servidores_ssh_pedidos_s24`), incorporando `R2-1` (`motivos`)
/// e `R2-2` (staging `0700` via `snapshot_local_rel` + `conteudo_sha256` para `sftp_escrever` grande).
#[derive(Debug, Clone)]
pub struct NovoPedidoS24Input {
    pub pedido_id: String,
    pub servidor_id: String,
    pub dono_sessao: String,
    pub sessao_id: String,
    pub turno_id: String,
    pub funcionario_id: Option<i64>,
    pub rotina_id: String,
    pub operacao: OperacaoS24,
    pub carga_canonica_json: String,
    pub conteudo_cru: String,
    pub caminhos: Vec<String>,
    pub conteudo_sha256: String,
    pub snapshot_local_rel: String,
    pub tamanho_payload_sftp_bytes: Option<usize>,
    pub motivos: Vec<String>,
    pub nivel_acao: NivelAcao,
    pub contaminado_a4: bool,
    pub resumo_hmac: String,
    pub sinais_texto_json: String,
    pub mascarado: bool,
    pub ttl_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesfechoRespostaS24 {
    Aprovado(PedidoS24Ssh),
    Negado(PedidoS24Ssh),
    SemEfeito { motivo: String },
}

#[derive(Debug, Clone)]
pub struct RepositorioServidoresSsh {
    nucleo: SqlitePool,
    eventos: SqlitePool,
}

impl RepositorioServidoresSsh {
    pub const fn novo(nucleo: SqlitePool, eventos: SqlitePool) -> Self {
        Self { nucleo, eventos }
    }

    pub const fn nucleo(&self) -> &SqlitePool {
        &self.nucleo
    }

    pub const fn eventos(&self) -> &SqlitePool {
        &self.eventos
    }

    /// Cadastra novo servidor SSH nascendo SEMPRE em `aguardando_host_key` (`C13-12.2`).
    pub async fn criar_servidor(
        &self,
        input: &CadastroServidorInput,
        criado_por: &str,
        agora: i64,
        permitir_no_ponte: bool,
    ) -> Result<ServidorSsh, Recusa> {
        validar_cadastro_servidor(input, permitir_no_ponte)?;
        let pastas_json = serializar_lista_json(&input.pastas_permitidas)?;
        let tuneis_json = serializar_lista_json(&input.tuneis_destinos_permitidos)?;
        let tags_json = serializar_lista_json(&input.tags)?;
        let etag = gerar_etag(&input.id, agora, "")?;

        sqlx::query(
            "INSERT INTO servidores_ssh (
                id, slug, nome, descricao, ambiente, estado_conexao, transporte,
                host, porta, usuario_remoto, usuario_restrito_ro,
                bastion_id, no_ponte_id, hostname_access, cf_access_token_cofre_id,
                permitir_destino_privado, permitir_loopback,
                origem_chave, chave_cofre_id, chave_publica_openssh,
                pasta_padrao, pastas_permitidas_json, tuneis_destinos_permitidos_json,
                tags_json, visibilidade_pessoas, pausado, intervalo_sonda_s,
                criado_por, criado_em, atualizado_em, etag
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, 'aguardando_host_key', ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16,
                ?17, ?18, ?19,
                ?20, ?21, ?22,
                ?23, ?24, 0, ?25,
                ?26, ?27, ?27, ?28
            )",
        )
        .bind(&input.id)
        .bind(&input.slug)
        .bind(&input.nome)
        .bind(&input.descricao)
        .bind(input.ambiente.as_str())
        .bind(input.transporte.as_str())
        .bind(&input.host)
        .bind(i64::from(input.porta))
        .bind(&input.usuario_remoto)
        .bind(bool_para_i64(input.usuario_restrito_ro))
        .bind(&input.bastion_id)
        .bind(&input.no_ponte_id)
        .bind(&input.hostname_access)
        .bind(&input.cf_access_token_cofre_id)
        .bind(bool_para_i64(input.permitir_destino_privado))
        .bind(bool_para_i64(input.permitir_loopback))
        .bind(input.origem_chave.as_str())
        .bind(&input.chave_cofre_id)
        .bind(&input.chave_publica_openssh)
        .bind(&input.pasta_padrao)
        .bind(&pastas_json)
        .bind(&tuneis_json)
        .bind(&tags_json)
        .bind(input.visibilidade_pessoas.as_str())
        .bind(input.intervalo_sonda_s)
        .bind(criado_por)
        .bind(agora)
        .bind(&etag)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;

        self.obter_servidor(&input.id)
            .await?
            .ok_or_else(|| Recusa::erro_interno("servidor recém-criado não encontrado"))
    }

    pub async fn obter_servidor(&self, id: &str) -> Result<Option<ServidorSsh>, Recusa> {
        let row = sqlx::query("SELECT * FROM servidores_ssh WHERE id = ?1")
            .bind(id)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        match row {
            Some(r) => Ok(Some(mapear_servidor_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn obter_servidor_por_slug(&self, slug: &str) -> Result<Option<ServidorSsh>, Recusa> {
        let row = sqlx::query("SELECT * FROM servidores_ssh WHERE slug = ?1")
            .bind(slug)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        match row {
            Some(r) => Ok(Some(mapear_servidor_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn listar_servidores(&self) -> Result<Vec<ServidorSsh>, Recusa> {
        let rows = sqlx::query("SELECT * FROM servidores_ssh ORDER BY nome ASC, id ASC")
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(mapear_servidor_row(r)?);
        }
        Ok(out)
    }

    pub async fn obter_contadores(&self) -> Result<ContadoresServidores, Recusa> {
        let row = sqlx::query("SELECT * FROM servidores_ssh_contadores WHERE id = 1")
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        Ok(ContadoresServidores {
            total: col_i64(&row, "total")?,
            online: col_i64(&row, "online")?,
            degradados: col_i64(&row, "degradados")?,
            offline: col_i64(&row, "offline")?,
            aguardando_host_key: col_i64(&row, "aguardando_host_key")?,
            chave_alterada: col_i64(&row, "chave_alterada")?,
            pausados: col_i64(&row, "pausados")?,
            terminais_ativos: col_i64(&row, "terminais_ativos")?,
            tarefas_ativas: col_i64(&row, "tarefas_ativas")?,
            tuneis_ativos: col_i64(&row, "tuneis_ativos")?,
        })
    }

    /// Atualiza metadados/destino/pausa com controle otimista `etag` dentro de `BEGIN IMMEDIATE`,
    /// reaplicando todas as validações de cadastro (`pastas_permitidas`, `tuneis_destinos_permitidos`,
    /// `chave_publica_openssh` sem material privado, coerência de transporte e `permitir_no_ponte`),
    /// preservando `chave_alterada` em `PATCH` no-op (`C13-10.3`) e aplicando teardown transitivo
    /// atômico quando pausar ou alterar destino/chave (`C13-10.1` / Achado #7).
    pub async fn atualizar_servidor(
        &self,
        id: &str,
        patch: &AtualizacaoServidorInput,
        agora: i64,
        permitir_no_ponte: bool,
    ) -> Result<(ServidorSsh, Option<ResumoTeardown>), Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = self
            .atualizar_servidor_em_conn(&mut conn, id, patch, agora, permitir_no_ponte)
            .await;

        match resultado {
            Ok(v) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(v)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    async fn atualizar_servidor_em_conn(
        &self,
        conn: &mut SqliteConnection,
        id: &str,
        patch: &AtualizacaoServidorInput,
        agora: i64,
        permitir_no_ponte: bool,
    ) -> Result<(ServidorSsh, Option<ResumoTeardown>), Recusa> {
        let atual = obter_servidor_em_conn(conn, id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))?;

        if atual.etag != patch.etag {
            return Err(Recusa::conflito("servidor.conflito_etag"));
        }

        let nome = patch.nome.clone().unwrap_or_else(|| atual.nome.clone());
        let descricao = patch
            .descricao
            .clone()
            .unwrap_or_else(|| atual.descricao.clone());
        let ambiente = patch.ambiente.unwrap_or(atual.ambiente);
        let transporte = patch.transporte.unwrap_or(atual.transporte);
        let host = patch.host.clone().unwrap_or_else(|| atual.host.clone());
        let porta = patch.porta.unwrap_or(atual.porta);
        let usuario_remoto = patch
            .usuario_remoto
            .clone()
            .unwrap_or_else(|| atual.usuario_remoto.clone());
        let usuario_restrito_ro = patch
            .usuario_restrito_ro
            .unwrap_or(atual.usuario_restrito_ro);
        let bastion_id = patch
            .bastion_id
            .clone()
            .unwrap_or_else(|| atual.bastion_id.clone());
        let no_ponte_id = patch
            .no_ponte_id
            .clone()
            .unwrap_or_else(|| atual.no_ponte_id.clone());
        let hostname_access = patch
            .hostname_access
            .clone()
            .unwrap_or_else(|| atual.hostname_access.clone());
        let cf_access_token_cofre_id = patch
            .cf_access_token_cofre_id
            .clone()
            .unwrap_or_else(|| atual.cf_access_token_cofre_id.clone());
        let permitir_destino_privado = patch
            .permitir_destino_privado
            .unwrap_or(atual.permitir_destino_privado);
        let permitir_loopback = patch.permitir_loopback.unwrap_or(atual.permitir_loopback);
        let chave_cofre_id = patch
            .chave_cofre_id
            .clone()
            .unwrap_or_else(|| atual.chave_cofre_id.clone());
        let chave_publica_openssh = patch
            .chave_publica_openssh
            .clone()
            .unwrap_or_else(|| atual.chave_publica_openssh.clone());
        let pasta_padrao = patch
            .pasta_padrao
            .clone()
            .unwrap_or_else(|| atual.pasta_padrao.clone());
        let pastas_permitidas = patch
            .pastas_permitidas
            .clone()
            .unwrap_or_else(|| atual.pastas_permitidas.clone());
        let tuneis_destinos_permitidos = patch
            .tuneis_destinos_permitidos
            .clone()
            .unwrap_or_else(|| atual.tuneis_destinos_permitidos.clone());
        let tags = patch.tags.clone().unwrap_or_else(|| atual.tags.clone());
        let visibilidade_pessoas = patch
            .visibilidade_pessoas
            .unwrap_or(atual.visibilidade_pessoas);
        let pausado_novo = patch.pausado.unwrap_or(atual.pausado);
        let intervalo_sonda_s = patch.intervalo_sonda_s.unwrap_or(atual.intervalo_sonda_s);

        validar_nome(&nome)?;
        if descricao.len() > 300 {
            return Err(Recusa::entrada_invalida("descricao excede 300 bytes"));
        }
        validar_host_sintaxe(&host)?;
        validar_porta(porta)?;
        validar_usuario_remoto(&usuario_remoto)?;
        validar_pasta_absoluta(&pasta_padrao)?;
        validar_intervalo_sonda(intervalo_sonda_s)?;
        if permitir_loopback && !permitir_destino_privado {
            return Err(Recusa::entrada_invalida(
                "permitir_loopback exige permitir_destino_privado = true",
            ));
        }
        validar_chave_publica_openssh(&chave_publica_openssh)?;
        if chave_cofre_id.trim().is_empty() {
            return Err(Recusa::entrada_invalida("chave_cofre_id obrigatório"));
        }
        validar_coerencia_transporte(
            id,
            transporte,
            bastion_id.as_deref(),
            no_ponte_id.as_deref(),
            hostname_access.as_deref(),
            cf_access_token_cofre_id.as_deref(),
            permitir_no_ponte,
        )?;
        if cf_access_token_cofre_id
            .as_deref()
            .is_some_and(|cf_id| cf_id == chave_cofre_id)
        {
            return Err(Recusa::nova(422, "servidor.cf_access_token_invalido"));
        }
        for p in &pastas_permitidas {
            validar_pasta_absoluta(p)?;
        }
        for regra in &tuneis_destinos_permitidos {
            let _ = parsear_regra_destino_tunel(regra)?;
        }

        // Achado #16: detecta mudança EFETIVA de destino (PATCH no-op preserva chave_alterada!)
        let mudou_destino_efetivo = host != atual.host
            || porta != atual.porta
            || transporte != atual.transporte
            || bastion_id != atual.bastion_id
            || no_ponte_id != atual.no_ponte_id
            || hostname_access != atual.hostname_access;
        let mudou_chave = chave_cofre_id != atual.chave_cofre_id
            || cf_access_token_cofre_id != atual.cf_access_token_cofre_id;

        let (
            estado_novo,
            pausado_efetivo,
            hk_alg,
            hk_sha,
            hk_pub,
            hk_por,
            hk_em,
            div_alg,
            div_sha,
            div_em,
        ) = if mudou_destino_efetivo {
            // Destino realmente mudou: limpa pin e entra em aguardando_host_key (sem pausa simultânea)
            (
                EstadoServidor::AguardandoHostKey,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
        } else if pausado_novo && !atual.pausado {
            // Pausando: preserva host_key_* e host_key_divergente_* intactos (C13-10.2)
            (
                EstadoServidor::Pausado,
                true,
                atual.host_key_algoritmo.clone(),
                atual.host_key_sha256.clone(),
                atual.host_key_publica_openssh.clone(),
                atual.host_key_confirmada_por.clone(),
                atual.host_key_confirmada_em,
                atual.host_key_divergente_algoritmo.clone(),
                atual.host_key_divergente_sha256.clone(),
                atual.host_key_divergente_em,
            )
        } else if !pausado_novo && atual.pausado {
            // Despausando: NUNCA limpa quarentena chave_alterada (C13-10.2)!
            let restaurado = if atual.host_key_divergente_sha256.is_some() {
                EstadoServidor::ChaveAlterada
            } else if atual.host_key_sha256.is_none() {
                EstadoServidor::AguardandoHostKey
            } else {
                EstadoServidor::Offline
            };
            (
                restaurado,
                false,
                atual.host_key_algoritmo.clone(),
                atual.host_key_sha256.clone(),
                atual.host_key_publica_openssh.clone(),
                atual.host_key_confirmada_por.clone(),
                atual.host_key_confirmada_em,
                atual.host_key_divergente_algoritmo.clone(),
                atual.host_key_divergente_sha256.clone(),
                atual.host_key_divergente_em,
            )
        } else {
            // Metadados / PATCH no-op no destino: preserva estado_conexao atual integralmente
            (
                atual.estado_conexao,
                atual.pausado,
                atual.host_key_algoritmo.clone(),
                atual.host_key_sha256.clone(),
                atual.host_key_publica_openssh.clone(),
                atual.host_key_confirmada_por.clone(),
                atual.host_key_confirmada_em,
                atual.host_key_divergente_algoritmo.clone(),
                atual.host_key_divergente_sha256.clone(),
                atual.host_key_divergente_em,
            )
        };

        let pastas_json = serializar_lista_json(&pastas_permitidas)?;
        let tuneis_json = serializar_lista_json(&tuneis_destinos_permitidos)?;
        let tags_json = serializar_lista_json(&tags)?;
        let novo_etag = gerar_etag(id, agora, &atual.etag)?;

        let res = sqlx::query(
            "UPDATE servidores_ssh
                SET nome = ?1, descricao = ?2, ambiente = ?3, estado_conexao = ?4,
                    transporte = ?5, host = ?6, porta = ?7, usuario_remoto = ?8,
                    usuario_restrito_ro = ?9, bastion_id = ?10, no_ponte_id = ?11,
                    hostname_access = ?12, cf_access_token_cofre_id = ?13,
                    permitir_destino_privado = ?14, permitir_loopback = ?15,
                    chave_cofre_id = ?16, chave_publica_openssh = ?17,
                    host_key_algoritmo = ?18, host_key_sha256 = ?19, host_key_publica_openssh = ?20,
                    host_key_confirmada_por = ?21, host_key_confirmada_em = ?22,
                    host_key_divergente_algoritmo = ?23, host_key_divergente_sha256 = ?24,
                    host_key_divergente_em = ?25,
                    pasta_padrao = ?26, pastas_permitidas_json = ?27,
                    tuneis_destinos_permitidos_json = ?28, tags_json = ?29,
                    visibilidade_pessoas = ?30, pausado = ?31, intervalo_sonda_s = ?32,
                    atualizado_em = ?33, etag = ?34
              WHERE id = ?35 AND etag = ?36",
        )
        .bind(&nome)
        .bind(&descricao)
        .bind(ambiente.as_str())
        .bind(estado_novo.as_str())
        .bind(transporte.as_str())
        .bind(&host)
        .bind(i64::from(porta))
        .bind(&usuario_remoto)
        .bind(bool_para_i64(usuario_restrito_ro))
        .bind(&bastion_id)
        .bind(&no_ponte_id)
        .bind(&hostname_access)
        .bind(&cf_access_token_cofre_id)
        .bind(bool_para_i64(permitir_destino_privado))
        .bind(bool_para_i64(permitir_loopback))
        .bind(&chave_cofre_id)
        .bind(&chave_publica_openssh)
        .bind(&hk_alg)
        .bind(&hk_sha)
        .bind(&hk_pub)
        .bind(&hk_por)
        .bind(hk_em)
        .bind(&div_alg)
        .bind(&div_sha)
        .bind(div_em)
        .bind(&pasta_padrao)
        .bind(&pastas_json)
        .bind(&tuneis_json)
        .bind(&tags_json)
        .bind(visibilidade_pessoas.as_str())
        .bind(bool_para_i64(pausado_efetivo))
        .bind(intervalo_sonda_s)
        .bind(agora)
        .bind(&novo_etag)
        .bind(id)
        .bind(&patch.etag)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;

        if res.rows_affected() == 0 {
            return Err(Recusa::conflito("servidor.conflito_etag"));
        }

        let teardown =
            if mudou_destino_efetivo || mudou_chave || (pausado_efetivo && !atual.pausado) {
                Some(
                    teardown_servidores_em_conn(
                        conn,
                        std::slice::from_ref(&atual.id),
                        "alteracao_ou_pausa_servidor",
                        agora,
                    )
                    .await?,
                )
            } else {
                None
            };

        let atualizado = obter_servidor_em_conn(conn, id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))?;
        Ok((atualizado, teardown))
    }

    /// Remove servidor atomicamente (`BEGIN IMMEDIATE`) após checar dependentes e executar teardown;
    /// devolve `409 servidor.em_uso_como_salto` sem derrubar sessões se outro depende dele (`Achado #7`).
    pub async fn remover_servidor(&self, id: &str, agora: i64) -> Result<(), Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let existe = sqlx::query("SELECT 1 FROM servidores_ssh WHERE id = ?1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            if existe.is_none() {
                return Err(Recusa::nao_encontrado("servidor.nao_encontrado"));
            }

            let row_dep =
                sqlx::query("SELECT COUNT(*) AS qtd FROM servidores_ssh WHERE bastion_id = ?1")
                    .bind(id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
            let dep_qtd = col_i64(&row_dep, "qtd")?;
            if dep_qtd > 0 {
                return Err(Recusa::conflito("servidor.em_uso_como_salto"));
            }

            let semente = id.to_owned();
            let _ = teardown_servidores_em_conn(
                &mut conn,
                std::slice::from_ref(&semente),
                "servidor_removido",
                agora,
            )
            .await?;

            let res = sqlx::query("DELETE FROM servidores_ssh WHERE id = ?1")
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            if res.rows_affected() == 0 {
                return Err(Recusa::nao_encontrado("servidor.nao_encontrado"));
            }
            Ok(())
        }
        .await;

        match resultado {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Registra divergência de host key (`chave_alterada`) e executa teardown transitivo (`<= 2` saltos)
    /// atomicamente em `BEGIN IMMEDIATE` (`Achado #7`).
    pub async fn registrar_chave_divergente(
        &self,
        id: &str,
        algoritmo_novo: &str,
        sha256_novo: &str,
        agora: i64,
    ) -> Result<(ServidorSsh, ResumoTeardown), Recusa> {
        validar_host_key_sha256(sha256_novo)?;
        validar_algoritmo_host_key(algoritmo_novo, true)?;

        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let atual = obter_servidor_em_conn(&mut conn, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))?;
            let novo_etag = gerar_etag(id, agora, &atual.etag)?;

            sqlx::query(
                "UPDATE servidores_ssh
                    SET estado_conexao = 'chave_alterada',
                        pausado = 0,
                        host_key_divergente_algoritmo = ?1,
                        host_key_divergente_sha256 = ?2,
                        host_key_divergente_em = ?3,
                        atualizado_em = ?3,
                        etag = ?4
                  WHERE id = ?5",
            )
            .bind(algoritmo_novo)
            .bind(sha256_novo)
            .bind(agora)
            .bind(&novo_etag)
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

            let teardown = teardown_servidores_em_conn(
                &mut conn,
                std::slice::from_ref(&atual.id),
                "chave_alterada",
                agora,
            )
            .await?;
            let atualizado = obter_servidor_em_conn(&mut conn, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))?;
            Ok((atualizado, teardown))
        }
        .await;

        match resultado {
            Ok(v) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(v)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Confirma pin TOFU inicial ou reconfirmação em Nível 3 pós-`chave_alterada` (`C13-12`, `C13-13`)
    /// atomicamente em `BEGIN IMMEDIATE` com guarda `AND (host_key_divergente_sha256 IS NULL OR ?8 = 1)`
    /// (`Achado #7`).
    #[allow(clippy::too_many_arguments)]
    pub async fn confirmar_chave(
        &self,
        id: &str,
        sha256_confirmado: &str,
        sha256_ao_vivo: &str,
        algoritmo_ao_vivo: &str,
        chave_publica_ao_vivo: &str,
        confirmada_por: &str,
        tem_nivel3: bool,
        permitir_rsa_sha2: bool,
        agora: i64,
    ) -> Result<ServidorSsh, Recusa> {
        validar_host_key_sha256(sha256_confirmado)?;
        validar_host_key_sha256(sha256_ao_vivo)?;
        validar_algoritmo_host_key(algoritmo_ao_vivo, permitir_rsa_sha2)?;

        if !comparar_tempo_constante(sha256_confirmado.as_bytes(), sha256_ao_vivo.as_bytes()) {
            return Err(Recusa::conflito("servidor.chave_divergente"));
        }

        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let atual = obter_servidor_em_conn(&mut conn, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))?;

            let exige_nivel3 = matches!(atual.estado_conexao, EstadoServidor::ChaveAlterada)
                || atual.host_key_divergente_sha256.is_some();
            if exige_nivel3 && !tem_nivel3 {
                return Err(Recusa::proibido("servidor.requer_nivel3"));
            }

            let novo_etag = gerar_etag(id, agora, &atual.etag)?;
            let upd = sqlx::query(
                "UPDATE servidores_ssh
                    SET estado_conexao = 'online',
                        pausado = 0,
                        host_key_algoritmo = ?1,
                        host_key_sha256 = ?2,
                        host_key_publica_openssh = ?3,
                        host_key_confirmada_por = ?4,
                        host_key_confirmada_em = ?5,
                        host_key_divergente_algoritmo = NULL,
                        host_key_divergente_sha256 = NULL,
                        host_key_divergente_em = NULL,
                        atualizado_em = ?5,
                        etag = ?6
                  WHERE id = ?7
                    AND (host_key_divergente_sha256 IS NULL OR ?8 = 1)",
            )
            .bind(algoritmo_ao_vivo)
            .bind(sha256_ao_vivo)
            .bind(chave_publica_ao_vivo)
            .bind(confirmada_por)
            .bind(agora)
            .bind(&novo_etag)
            .bind(id)
            .bind(bool_para_i64(tem_nivel3))
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

            if upd.rows_affected() == 0 {
                return Err(Recusa::proibido("servidor.requer_nivel3"));
            }

            obter_servidor_em_conn(&mut conn, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("servidor.nao_encontrado"))
        }
        .await;

        match resultado {
            Ok(srv) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(srv)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Encerra terminais ativos, túneis ativos/reconectando e pedidos `S-24` pendentes no servidor
    /// alvo e em todos os servidores dependentes dele via `bastion_id` até 2 saltos (`C13-10.1`).
    pub async fn teardown_transitivo(
        &self,
        servidor_id: &str,
        motivo: &str,
        agora: i64,
    ) -> Result<ResumoTeardown, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let semente = servidor_id.to_owned();
        let resultado =
            teardown_servidores_em_conn(&mut conn, std::slice::from_ref(&semente), motivo, agora)
                .await;

        match resultado {
            Ok(resumo) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(resumo)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Teardown transitivo por revogação/desconexão de nó ponte (`C13-10.1`, Achado #13):
    /// encontra todos os servidores com `no_ponte_id = ?1` e propaga até 2 saltos de `bastion_id`.
    pub async fn teardown_por_no_ponte(
        &self,
        no_ponte_id: &str,
        motivo: &str,
        agora: i64,
    ) -> Result<ResumoTeardown, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let rows = sqlx::query("SELECT id FROM servidores_ssh WHERE no_ponte_id = ?1")
                .bind(no_ponte_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            let mut sementes = Vec::with_capacity(rows.len());
            for r in &rows {
                sementes.push(col_string(r, "id")?);
            }
            teardown_servidores_em_conn(&mut conn, &sementes, motivo, agora).await
        }
        .await;

        match resultado {
            Ok(resumo) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(resumo)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Teardown transitivo por rotação/revogação de chave do Cofre (`C13-10.1`, Achado #13):
    /// encontra todos os servidores com `chave_cofre_id = ?1` e propaga até 2 saltos de `bastion_id`.
    pub async fn teardown_por_chave_cofre(
        &self,
        chave_cofre_id: &str,
        motivo: &str,
        agora: i64,
    ) -> Result<ResumoTeardown, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let rows = sqlx::query("SELECT id FROM servidores_ssh WHERE chave_cofre_id = ?1")
                .bind(chave_cofre_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            let mut sementes = Vec::with_capacity(rows.len());
            for r in &rows {
                sementes.push(col_string(r, "id")?);
            }
            teardown_servidores_em_conn(&mut conn, &sementes, motivo, agora).await
        }
        .await;

        match resultado {
            Ok(resumo) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(resumo)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Atualiza permissões por funcionário atomicamente (`BEGIN IMMEDIATE`), aplicando revogação
    /// imediata de túneis ativos e pedidos `S-24` pendentes quando o nível cai para `nenhum` ou
    /// `somente_leitura` (`C13-24.3` / `TC13-10(c)` / Achado #6).
    pub async fn definir_permissoes_funcionarios(
        &self,
        servidor_id: &str,
        itens: &[PermissaoFuncionario],
        atualizado_por: &str,
        agora: i64,
    ) -> Result<ResumoTeardown, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let mut resumo = ResumoTeardown::default();
            for item in itens {
                for p in &item.pastas_permitidas {
                    validar_pasta_absoluta(p)?;
                }
                let pastas_json = serializar_lista_json(&item.pastas_permitidas)?;
                let negados_json = serializar_lista_json(&item.comandos_negados_extra)?;
                sqlx::query(
                    "INSERT INTO servidores_ssh_permissoes (
                        servidor_id, funcionario_id, nivel_permissao,
                        pastas_permitidas_json, comandos_negados_extra_json,
                        atualizado_por, atualizado_em
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(servidor_id, funcionario_id) DO UPDATE SET
                        nivel_permissao = excluded.nivel_permissao,
                        pastas_permitidas_json = excluded.pastas_permitidas_json,
                        comandos_negados_extra_json = excluded.comandos_negados_extra_json,
                        atualizado_por = excluded.atualizado_por,
                        atualizado_em = excluded.atualizado_em",
                )
                .bind(servidor_id)
                .bind(item.funcionario_id)
                .bind(item.nivel_permissao.as_str())
                .bind(&pastas_json)
                .bind(&negados_json)
                .bind(atualizado_por)
                .bind(agora)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;

                if matches!(
                    item.nivel_permissao,
                    PerfilAcesso::Nenhum | PerfilAcesso::SomenteLeitura
                ) {
                    let tun = sqlx::query(
                        "UPDATE servidores_ssh_tuneis
                            SET estado = 'encerrado', encerrado_em = ?1
                          WHERE servidor_id = ?2
                            AND funcionario_id = ?3
                            AND estado IN ('ativo', 'reconectando')",
                    )
                    .bind(agora)
                    .bind(servidor_id)
                    .bind(item.funcionario_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                    resumo.tuneis_encerrados += tun.rows_affected();

                    let s24 = sqlx::query(
                        "UPDATE servidores_ssh_pedidos_s24
                            SET estado = 'expirado', decidido_em = ?1
                          WHERE servidor_id = ?2
                            AND funcionario_id = ?3
                            AND estado = 'pendente'",
                    )
                    .bind(agora)
                    .bind(servidor_id)
                    .bind(item.funcionario_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                    resumo.pedidos_s24_expirados += s24.rows_affected();

                    if !resumo.servidores_afetados.iter().any(|s| s == servidor_id) {
                        resumo.servidores_afetados.push(servidor_id.to_owned());
                    }
                }
            }
            Ok(resumo)
        }
        .await;

        match resultado {
            Ok(resumo) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(resumo)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Atualiza permissão por pessoa atomicamente (`BEGIN IMMEDIATE`), encerrando imediatamente
    /// terminais ativos, túneis ativos e expirando pedidos `S-24` pendentes quando o nível cai
    /// para `nenhum` ou `somente_leitura` (`C13-24.3` / `TC13-10(c)` / Achado #6).
    pub async fn definir_permissao_pessoa(
        &self,
        servidor_id: &str,
        item: &PermissaoPessoa,
        atualizado_por: &str,
        agora: i64,
    ) -> Result<ResumoTeardown, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            sqlx::query(
                "INSERT INTO servidores_ssh_pessoas (
                    servidor_id, pessoa, nivel_permissao, atualizado_por, atualizado_em
                ) VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(servidor_id, pessoa) DO UPDATE SET
                    nivel_permissao = excluded.nivel_permissao,
                    atualizado_por = excluded.atualizado_por,
                    atualizado_em = excluded.atualizado_em",
            )
            .bind(servidor_id)
            .bind(&item.pessoa)
            .bind(item.nivel_permissao.as_str())
            .bind(atualizado_por)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

            let mut resumo = ResumoTeardown::default();
            if matches!(
                item.nivel_permissao,
                PerfilAcesso::Nenhum | PerfilAcesso::SomenteLeitura
            ) {
                let term = sqlx::query(
                    "UPDATE servidores_ssh_terminais
                        SET estado = 'encerrado',
                            motivo_encerramento = 'permissao_rebaixada',
                            encerrado_em = ?1,
                            ultima_atividade_em = ?1
                      WHERE servidor_id = ?2
                        AND dono_pessoa = ?3
                        AND estado = 'ativo'",
                )
                .bind(agora)
                .bind(servidor_id)
                .bind(&item.pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
                resumo.terminais_encerrados = term.rows_affected();

                let tun = sqlx::query(
                    "UPDATE servidores_ssh_tuneis
                        SET estado = 'encerrado', encerrado_em = ?1
                      WHERE servidor_id = ?2
                        AND dono_pessoa = ?3
                        AND estado IN ('ativo', 'reconectando')",
                )
                .bind(agora)
                .bind(servidor_id)
                .bind(&item.pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
                resumo.tuneis_encerrados = tun.rows_affected();

                let s24 = sqlx::query(
                    "UPDATE servidores_ssh_pedidos_s24
                        SET estado = 'expirado', decidido_em = ?1
                      WHERE servidor_id = ?2
                        AND dono_sessao = ?3
                        AND estado = 'pendente'",
                )
                .bind(agora)
                .bind(servidor_id)
                .bind(&item.pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
                resumo.pedidos_s24_expirados = s24.rows_affected();
                resumo.servidores_afetados.push(servidor_id.to_owned());
            }
            Ok(resumo)
        }
        .await;

        match resultado {
            Ok(resumo) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(resumo)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Calcula o nível efetivo aplicando a regra da interseção mínima (`C13-24.2`).
    pub async fn nivel_efetivo(
        &self,
        servidor_id: &str,
        pessoa: &str,
        papel: PapelConta,
        escopo: EscopoAcesso,
        funcionario_id: Option<i64>,
    ) -> Result<PerfilAcesso, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        nivel_efetivo_em_conn(
            &mut conn,
            servidor_id,
            pessoa,
            papel,
            escopo,
            funcionario_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn abrir_terminal(
        &self,
        terminal_id: &str,
        servidor_id: &str,
        dono_pessoa: &str,
        cols: u16,
        rows: u16,
        pasta_inicial: &str,
        agora: i64,
    ) -> Result<TerminalSsh, Recusa> {
        validar_id_prefixado(terminal_id, "trm_", 8)?;
        validar_dimensoes_terminal(cols, rows)?;
        if !pasta_inicial.is_empty() {
            validar_pasta_absoluta(pasta_inicial)?;
        }

        sqlx::query(
            "INSERT INTO servidores_ssh_terminais (
                terminal_id, servidor_id, dono_pessoa, cols, rows, pasta_inicial,
                estado, criado_em, ultima_atividade_em
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ativo', ?7, ?7)",
        )
        .bind(terminal_id)
        .bind(servidor_id)
        .bind(dono_pessoa)
        .bind(i64::from(cols))
        .bind(i64::from(rows))
        .bind(pasta_inicial)
        .bind(agora)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;

        let row = sqlx::query("SELECT * FROM servidores_ssh_terminais WHERE terminal_id = ?1")
            .bind(terminal_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_terminal_row(&row)
    }

    pub async fn obter_terminal(&self, terminal_id: &str) -> Result<Option<TerminalSsh>, Recusa> {
        let row = sqlx::query("SELECT * FROM servidores_ssh_terminais WHERE terminal_id = ?1")
            .bind(terminal_id)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        match row {
            Some(r) => Ok(Some(mapear_terminal_row(&r)?)),
            None => Ok(None),
        }
    }

    /// Encerra terminal ativo de forma idempotente: se já estiver encerrado, preserva
    /// `encerrado_em`/`motivo_encerramento` originais sem erro (`Achado #16`).
    pub async fn encerrar_terminal(
        &self,
        terminal_id: &str,
        codigo_saida: Option<i32>,
        motivo: &str,
        agora: i64,
    ) -> Result<(), Recusa> {
        self.encerrar_terminal_se_ativo(terminal_id, codigo_saida, motivo, agora)
            .await
            .map(|_| ())
    }

    /// Como [`Self::encerrar_terminal`], mas diz se **esta** chamada fez a transição
    /// `ativo -> encerrado` (`true`) ou se o terminal já estava encerrado (`false`). A troca é um
    /// `UPDATE ... WHERE estado = 'ativo'`, então de duas chamadas simultâneas só uma vê `true`
    /// (: auditar o fechamento uma vez só).
    pub async fn encerrar_terminal_se_ativo(
        &self,
        terminal_id: &str,
        codigo_saida: Option<i32>,
        motivo: &str,
        agora: i64,
    ) -> Result<bool, Recusa> {
        let res = sqlx::query(
            "UPDATE servidores_ssh_terminais
                SET estado = 'encerrado', codigo_saida = ?1, motivo_encerramento = ?2,
                    encerrado_em = ?3, ultima_atividade_em = ?3
              WHERE terminal_id = ?4 AND estado = 'ativo'",
        )
        .bind(codigo_saida)
        .bind(motivo)
        .bind(agora)
        .bind(terminal_id)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;
        if res.rows_affected() == 0 {
            let existe =
                sqlx::query("SELECT 1 FROM servidores_ssh_terminais WHERE terminal_id = ?1")
                    .bind(terminal_id)
                    .fetch_optional(&self.nucleo)
                    .await
                    .map_err(mapear_erro_sql)?;
            if existe.is_none() {
                return Err(Recusa::nao_encontrado("servidor.terminal_nao_encontrado"));
            }
            return Ok(false);
        }
        Ok(true)
    }

    /// Grava tarefa persistente calculando `comando_sha256` sobre o comando real e
    /// persistindo `comando` já passado pelo redator de segredos (`C13-21.2` / Achado #13).
    pub async fn criar_tarefa(
        &self,
        input: &NovaTarefaInput,
        segredos_cofre: &[(&str, &str)],
        agora: i64,
    ) -> Result<TarefaSsh, Recusa> {
        validar_id_prefixado(&input.tarefa_id, "stf_", 8)?;
        validar_pasta_absoluta(&input.remote_dir)?;
        if input.comando_real.trim().is_empty() {
            return Err(Recusa::entrada_invalida(
                "comando da tarefa não pode ser vazio",
            ));
        }
        let comando_sha256 = sha256_hex(input.comando_real.as_bytes());
        let (mut comando_redigido, _) = redigir_segredos(&input.comando_real, segredos_cofre);
        if comando_redigido.len() > 512 {
            let mut corte = 512;
            while corte > 0 && !comando_redigido.is_char_boundary(corte) {
                corte -= 1;
            }
            comando_redigido.truncate(corte);
        }

        sqlx::query(
            "INSERT INTO servidores_ssh_tarefas (
                tarefa_id, servidor_id, dono_pessoa, funcionario_id, conversa_id, sessao_id,
                comando, comando_sha256, remote_dir, remote_pgid, remote_starttime,
                estado, exigiu_aprovacao, iniciado_em, atualizado_em
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'rodando', ?12, ?13, ?13)",
        )
        .bind(&input.tarefa_id)
        .bind(&input.servidor_id)
        .bind(&input.dono_pessoa)
        .bind(input.funcionario_id)
        .bind(input.conversa_id)
        .bind(&input.sessao_id)
        .bind(&comando_redigido)
        .bind(&comando_sha256)
        .bind(&input.remote_dir)
        .bind(input.remote_pgid)
        .bind(&input.remote_starttime)
        .bind(bool_para_i64(input.exigiu_aprovacao))
        .bind(agora)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;

        let row = sqlx::query("SELECT * FROM servidores_ssh_tarefas WHERE tarefa_id = ?1")
            .bind(&input.tarefa_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_tarefa_row(&row)
    }

    pub async fn atualizar_estado_tarefa(
        &self,
        tarefa_id: &str,
        novo_estado: EstadoTarefa,
        codigo_saida: Option<i32>,
        agora: i64,
    ) -> Result<TarefaSsh, Recusa> {
        let encerrado_em = if novo_estado.eh_terminal() {
            Some(agora)
        } else {
            None
        };
        let res = sqlx::query(
            "UPDATE servidores_ssh_tarefas
                SET estado = ?1, codigo_saida = ?2, encerrado_em = ?3, atualizado_em = ?4
              WHERE tarefa_id = ?5",
        )
        .bind(novo_estado.as_str())
        .bind(codigo_saida)
        .bind(encerrado_em)
        .bind(agora)
        .bind(tarefa_id)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;
        if res.rows_affected() == 0 {
            return Err(Recusa::nao_encontrado("servidor.tarefa_nao_encontrada"));
        }
        let row = sqlx::query("SELECT * FROM servidores_ssh_tarefas WHERE tarefa_id = ?1")
            .bind(tarefa_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_tarefa_row(&row)
    }

    /// Lista tarefas do servidor aplicando privacidade por titular (não-admin vê somente as próprias, Achado #13).
    pub async fn listar_tarefas(
        &self,
        servidor_id: &str,
        chamador: &str,
        eh_admin: bool,
        limite: i64,
    ) -> Result<Vec<TarefaSsh>, Recusa> {
        let lim = limite.clamp(1, 100);
        let rows = if eh_admin {
            sqlx::query(
                "SELECT * FROM servidores_ssh_tarefas
                  WHERE servidor_id = ?1
                  ORDER BY iniciado_em DESC LIMIT ?2",
            )
            .bind(servidor_id)
            .bind(lim)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?
        } else {
            sqlx::query(
                "SELECT * FROM servidores_ssh_tarefas
                  WHERE servidor_id = ?1 AND dono_pessoa = ?2
                  ORDER BY iniciado_em DESC LIMIT ?3",
            )
            .bind(servidor_id)
            .bind(chamador)
            .bind(lim)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(mapear_tarefa_row(r)?);
        }
        Ok(out)
    }

    /// Cria túnel validando `tipo_bind` conforme `modo_instalacao`, separando `porta_local_solicitada`
    /// de `porta_local_efetiva` (`Achado #5`), canonicalizando `host_remoto` para o `IpAddr` validado
    /// (`Achado #13`) e impondo TTL `60..=3600` (`C13-22`).
    pub async fn criar_tunel(
        &self,
        input: &NovoTunelInput,
        modo_instalacao: ModoInstalacao,
        allowlist_destinos: &[String],
        agora: i64,
    ) -> Result<TunelSsh, Recusa> {
        validar_id_prefixado(&input.tunel_id, "tnl_", 8)?;
        validar_ttl_tunel(input.ttl_s)?;
        let ip_validado =
            validar_destino_tunel(&input.host_remoto, input.porta_remota, allowlist_destinos)?;
        let host_remoto_canonico = ip_validado.to_string();
        validar_bind_tunel(
            modo_instalacao,
            input.tipo_bind,
            input.bind_local.as_deref(),
            input.porta_local_solicitada,
            input.caminho_soquete_local.as_deref(),
            input.eh_agente,
        )?;
        let porta_local_persistida = validar_porta_local_efetiva(
            input.tipo_bind,
            input.porta_local_solicitada,
            input.porta_local_efetiva,
        )?;
        let expira_em = agora.saturating_add(input.ttl_s);

        sqlx::query(
            "INSERT INTO servidores_ssh_tuneis (
                tunel_id, servidor_id, dono_pessoa, funcionario_id, sessao_id,
                tipo_bind, bind_local, porta_local, caminho_soquete_local,
                host_remoto, porta_remota, descricao, estado, ttl_s, criado_em, expira_em
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'ativo', ?13, ?14, ?15)",
        )
        .bind(&input.tunel_id)
        .bind(&input.servidor_id)
        .bind(&input.dono_pessoa)
        .bind(input.funcionario_id)
        .bind(&input.sessao_id)
        .bind(input.tipo_bind.as_str())
        .bind(&input.bind_local)
        .bind(porta_local_persistida.map(i64::from))
        .bind(&input.caminho_soquete_local)
        .bind(&host_remoto_canonico)
        .bind(i64::from(input.porta_remota))
        .bind(&input.descricao)
        .bind(input.ttl_s)
        .bind(agora)
        .bind(expira_em)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;

        let row = sqlx::query("SELECT * FROM servidores_ssh_tuneis WHERE tunel_id = ?1")
            .bind(&input.tunel_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_tunel_row(&row)
    }

    /// Encerra túnel ativo/reconectando de forma idempotente: em chamada repetida sobre túnel
    /// já terminal, preserva o `estado` e `encerrado_em` originais sem erro (`Achado #16`).
    pub async fn encerrar_tunel(
        &self,
        tunel_id: &str,
        estado_final: EstadoTunel,
        agora: i64,
    ) -> Result<TunelSsh, Recusa> {
        self.encerrar_tunel_se_ativo(tunel_id, estado_final, agora)
            .await
            .map(|(t, _)| t)
    }

    /// Como [`Self::encerrar_tunel`], e diz também se **esta** chamada tirou o túnel de
    /// `ativo`/`reconectando` (`true`) ou se ele já estava num estado final (`false`). De duas
    /// chamadas simultâneas só uma vê `true` (: auditar o fechamento uma vez só).
    pub async fn encerrar_tunel_se_ativo(
        &self,
        tunel_id: &str,
        estado_final: EstadoTunel,
        agora: i64,
    ) -> Result<(TunelSsh, bool), Recusa> {
        if estado_final.eh_ativo() {
            return Err(Recusa::entrada_invalida("estado_final deve ser terminal"));
        }
        let res = sqlx::query(
            "UPDATE servidores_ssh_tuneis
                SET estado = ?1, encerrado_em = ?2
              WHERE tunel_id = ?3 AND estado IN ('ativo', 'reconectando')",
        )
        .bind(estado_final.as_str())
        .bind(agora)
        .bind(tunel_id)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;
        let row = sqlx::query("SELECT * FROM servidores_ssh_tuneis WHERE tunel_id = ?1")
            .bind(tunel_id)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?
            .ok_or_else(|| Recusa::nao_encontrado("servidor.tunel_nao_encontrado"))?;
        Ok((mapear_tunel_row(&row)?, res.rows_affected() > 0))
    }

    /// Lista túneis do servidor filtrando estritamente por titular para não-admin (Achado #2).
    pub async fn listar_tuneis(
        &self,
        servidor_id: &str,
        chamador: &str,
        eh_admin: bool,
    ) -> Result<Vec<TunelSsh>, Recusa> {
        let rows = if eh_admin {
            sqlx::query(
                "SELECT * FROM servidores_ssh_tuneis
                  WHERE servidor_id = ?1
                  ORDER BY criado_em DESC",
            )
            .bind(servidor_id)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?
        } else {
            sqlx::query(
                "SELECT * FROM servidores_ssh_tuneis
                  WHERE servidor_id = ?1 AND dono_pessoa = ?2
                  ORDER BY criado_em DESC",
            )
            .bind(servidor_id)
            .bind(chamador)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(mapear_tunel_row(r)?);
        }
        Ok(out)
    }

    /// Persiste pedido `S-24` (`sp24_*`) com TTL `<= 600 s`, motivos (`R2-1`), validação hex em
    /// `resumo_hmac`/`conteudo_sha256`, `snapshot_local_rel` estritamente relativo, tetos de tamanho
    /// SFTP (`2 MiB` / `50 MiB`), exigência de `conteudo_sha256` em `sftp_enviar` (`C13-27.4`) e
    /// staging `0700` para `sftp_escrever` > 512 KiB (`R2-2`, Achado #7).
    pub async fn criar_pedido_s24(
        &self,
        input: &NovoPedidoS24Input,
        agora: i64,
    ) -> Result<PedidoS24Ssh, Recusa> {
        validar_id_prefixado(&input.pedido_id, "sp24_", 10)?;
        if input.ttl_s <= 0 || input.ttl_s > MAX_TTL_PEDIDO_S24_S {
            return Err(Recusa::entrada_invalida(format!(
                "ttl_s do pedido S-24 deve estar em 1..={MAX_TTL_PEDIDO_S24_S} segundos"
            )));
        }
        if !eh_hex_64(&input.resumo_hmac) {
            return Err(Recusa::entrada_invalida(
                "resumo_hmac deve ter exatamente 64 caracteres hexadecimais",
            ));
        }
        if !input.conteudo_sha256.is_empty() && !eh_hex_64(&input.conteudo_sha256) {
            return Err(Recusa::entrada_invalida(
                "conteudo_sha256 deve ser vazio ou ter exatamente 64 caracteres hexadecimais",
            ));
        }
        validar_snapshot_local_rel(&input.snapshot_local_rel)?;
        if input.carga_canonica_json.len() < 2
            || input.carga_canonica_json.len() > MAX_CARGA_CANONICA_S24_BYTES
        {
            return Err(Recusa::entrada_invalida(
                "carga_canonica_json fora do teto permitido",
            ));
        }
        // Tetos SFTP (C13-20.3) + anti-TOCTOU sftp_enviar (C13-27.4) + staging 0700 R2-2
        match input.operacao {
            OperacaoS24::SftpEscrever => {
                if let Some(tam) = input.tamanho_payload_sftp_bytes {
                    if tam > MAX_SFTP_ESCREVER_BYTES {
                        return Err(Recusa::nova(413, "servidor.payload_excede_limite"));
                    }
                    if tam > LIMITE_INLINE_SFTP_ESCREVER_BYTES
                        && (input.snapshot_local_rel.is_empty()
                            || !eh_hex_64(&input.conteudo_sha256))
                    {
                        return Err(Recusa::entrada_invalida(
                            "sftp_escrever > 512 KiB exige snapshot_local_rel em staging 0700 e conteudo_sha256 (R2-2)",
                        ));
                    }
                }
            }
            OperacaoS24::SftpEnviar => {
                if !eh_hex_64(&input.conteudo_sha256) {
                    return Err(Recusa::entrada_invalida(
                        "sftp_enviar exige conteudo_sha256 de 64 hex para validação anti-TOCTOU (C13-27.4)",
                    ));
                }
                if let Some(tam) = input.tamanho_payload_sftp_bytes
                    && tam > MAX_SFTP_ENVIAR_BYTES
                {
                    return Err(Recusa::nova(413, "servidor.payload_excede_limite"));
                }
            }
            _ => {}
        }

        let caminhos_json = serializar_lista_json(&input.caminhos)?;
        let motivos_json = serializar_lista_json(&input.motivos)?;
        let vence_em = agora.saturating_add(input.ttl_s);

        sqlx::query(
            "INSERT INTO servidores_ssh_pedidos_s24 (
                pedido_id, servidor_id, dono_sessao, sessao_id, turno_id,
                funcionario_id, rotina_id, operacao, carga_canonica_json,
                conteudo_cru, caminhos_json, conteudo_sha256, snapshot_local_rel,
                motivos_json, nivel_acao, contaminado_a4, resumo_hmac,
                sinais_texto_json, mascarado, estado, criado_em, vence_em
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17,
                ?18, ?19, 'pendente', ?20, ?21
            )",
        )
        .bind(&input.pedido_id)
        .bind(&input.servidor_id)
        .bind(&input.dono_sessao)
        .bind(&input.sessao_id)
        .bind(&input.turno_id)
        .bind(input.funcionario_id)
        .bind(&input.rotina_id)
        .bind(input.operacao.as_str())
        .bind(&input.carga_canonica_json)
        .bind(&input.conteudo_cru)
        .bind(&caminhos_json)
        .bind(&input.conteudo_sha256)
        .bind(&input.snapshot_local_rel)
        .bind(&motivos_json)
        .bind(input.nivel_acao.como_i64())
        .bind(bool_para_i64(input.contaminado_a4))
        .bind(&input.resumo_hmac)
        .bind(&input.sinais_texto_json)
        .bind(bool_para_i64(input.mascarado))
        .bind(agora)
        .bind(vence_em)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;

        let row = sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
            .bind(&input.pedido_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_pedido_s24_row(&row)
    }

    /// Protocolo transacional `BEGIN IMMEDIATE` de resposta ao pedido `sp24_*` (`C13-27.3`, `R2-3`).
    /// Garante execução estritamente `1×` (CAS `pendente -> aprovado | negado`), `ConstantTimeEq(resumo)`
    /// e verificação de Nível 3 + estado do servidor.
    pub async fn responder_pedido_s24(
        &self,
        pedido_id: &str,
        respondente: &str,
        resumo_fornecido: &str,
        aprovar: bool,
        tem_nivel3: bool,
        agora: i64,
    ) -> Result<DesfechoRespostaS24, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = self
            .responder_pedido_s24_interno(
                &mut conn,
                pedido_id,
                respondente,
                resumo_fornecido,
                aprovar,
                tem_nivel3,
                agora,
            )
            .await;

        match resultado {
            Ok(desfecho) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(desfecho)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn responder_pedido_s24_interno(
        &self,
        conn: &mut sqlx::SqliteConnection,
        pedido_id: &str,
        respondente: &str,
        resumo_fornecido: &str,
        aprovar: bool,
        tem_nivel3: bool,
        agora: i64,
    ) -> Result<DesfechoRespostaS24, Recusa> {
        let row = sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
            .bind(pedido_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
        let Some(r) = row else {
            return Err(Recusa::nao_encontrado("servidor.pedido_s24_nao_encontrado"));
        };
        let pedido = mapear_pedido_s24_row(&r)?;

        if pedido.dono_sessao != respondente {
            return Err(Recusa::proibido("servidor.sem_permissao"));
        }
        if !matches!(pedido.estado, EstadoPedidoS24::Pendente) {
            return Ok(DesfechoRespostaS24::SemEfeito {
                motivo: "ja_respondida".to_owned(),
            });
        }
        if pedido.vence_em < agora {
            sqlx::query(
                "UPDATE servidores_ssh_pedidos_s24 SET estado = 'expirado', decidido_em = ?1 WHERE pedido_id = ?2",
            )
            .bind(agora)
            .bind(pedido_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
            return Ok(DesfechoRespostaS24::SemEfeito {
                motivo: "vencida".to_owned(),
            });
        }
        if !comparar_tempo_constante(resumo_fornecido.as_bytes(), pedido.resumo_hmac.as_bytes()) {
            return Ok(DesfechoRespostaS24::SemEfeito {
                motivo: "resumo_diferente".to_owned(),
            });
        }
        if aprovar && matches!(pedido.nivel_acao, NivelAcao::Nivel3) && !tem_nivel3 {
            return Err(Recusa::proibido("servidor.requer_nivel3"));
        }

        if aprovar {
            // Achado #6 (C13-27.3): revalida conta ativa, escopo_acesso='completo' e interseção
            // mínima min(nivel_pessoa, nivel_funcionario) dentro da mesma transação BEGIN IMMEDIATE.
            let row_conta = sqlx::query(
                "SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1",
            )
            .bind(respondente)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
            let Some(rc) = row_conta else {
                return Err(Recusa::proibido("servidor.sem_permissao"));
            };
            let estado_conta = col_string(&rc, "estado")?;
            if estado_conta != "ativa" {
                return Err(Recusa::proibido("servidor.sem_permissao"));
            }
            let papel = match col_string(&rc, "papel")?.as_str() {
                "administrador" => PapelConta::Administrador,
                "usuario" => PapelConta::Usuario,
                _ => return Err(Recusa::proibido("servidor.sem_permissao")),
            };
            let escopo = match col_string(&rc, "escopo_acesso")?.as_str() {
                "completo" => EscopoAcesso::Completo,
                "so_apps" => EscopoAcesso::SoApps,
                _ => return Err(Recusa::proibido("servidor.sem_permissao")),
            };
            let nivel_atual = nivel_efetivo_em_conn(
                conn,
                &pedido.servidor_id,
                respondente,
                papel,
                escopo,
                pedido.funcionario_id,
            )
            .await?;
            if nivel_atual < PerfilAcesso::OperarComAprovacao {
                return Err(Recusa::proibido("servidor.sem_permissao"));
            }

            let row_srv = sqlx::query("SELECT estado_conexao FROM servidores_ssh WHERE id = ?1")
                .bind(&pedido.servidor_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            let estado_srv = EstadoServidor::parsear(&col_string(&row_srv, "estado_conexao")?)?;
            if estado_srv.bloqueado_para_operacao() {
                return Err(Recusa::conflito("servidor.indisponivel_para_operacao"));
            }
        }

        let novo_estado = if aprovar {
            EstadoPedidoS24::Aprovado
        } else {
            EstadoPedidoS24::Negado
        };

        let upd = sqlx::query(
            "UPDATE servidores_ssh_pedidos_s24
                SET estado = ?1, decidido_por = ?2, decidido_em = ?3
              WHERE pedido_id = ?4 AND estado = 'pendente'",
        )
        .bind(novo_estado.as_str())
        .bind(respondente)
        .bind(agora)
        .bind(pedido_id)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;

        if upd.rows_affected() == 0 {
            return Ok(DesfechoRespostaS24::SemEfeito {
                motivo: "ja_respondida".to_owned(),
            });
        }

        let row_final =
            sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
                .bind(pedido_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
        let atualizado = mapear_pedido_s24_row(&row_final)?;

        if aprovar {
            Ok(DesfechoRespostaS24::Aprovado(atualizado))
        } else {
            Ok(DesfechoRespostaS24::Negado(atualizado))
        }
    }

    /// Revalida conta ativa, escopo completo, interseção mínima de permissão e estado do servidor
    /// dentro da mesma transação `BEGIN IMMEDIATE` (Achado #6 / `C13-27.3`).
    async fn revalidar_aprovacao_s24_em_conn(
        conn: &mut sqlx::SqliteConnection,
        pedido: &PedidoS24Ssh,
        respondente: &str,
    ) -> Result<(), Recusa> {
        let row_conta = sqlx::query(
            "SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1",
        )
        .bind(respondente)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
        let Some(rc) = row_conta else {
            return Err(Recusa::proibido("servidor.sem_permissao"));
        };
        let estado_conta = col_string(&rc, "estado")?;
        if estado_conta != "ativa" {
            return Err(Recusa::proibido("servidor.sem_permissao"));
        }
        let papel = match col_string(&rc, "papel")?.as_str() {
            "administrador" => PapelConta::Administrador,
            "usuario" => PapelConta::Usuario,
            _ => return Err(Recusa::proibido("servidor.sem_permissao")),
        };
        let escopo = match col_string(&rc, "escopo_acesso")?.as_str() {
            "completo" => EscopoAcesso::Completo,
            "so_apps" => EscopoAcesso::SoApps,
            _ => return Err(Recusa::proibido("servidor.sem_permissao")),
        };
        let nivel_atual = nivel_efetivo_em_conn(
            conn,
            &pedido.servidor_id,
            respondente,
            papel,
            escopo,
            pedido.funcionario_id,
        )
        .await?;
        if nivel_atual < PerfilAcesso::OperarComAprovacao {
            return Err(Recusa::proibido("servidor.sem_permissao"));
        }

        let row_srv = sqlx::query("SELECT estado_conexao FROM servidores_ssh WHERE id = ?1")
            .bind(&pedido.servidor_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
        let estado_srv = EstadoServidor::parsear(&col_string(&row_srv, "estado_conexao")?)?;
        if estado_srv.bloqueado_para_operacao() {
            return Err(Recusa::conflito("servidor.indisponivel_para_operacao"));
        }
        Ok(())
    }

    /// Reautoriza atomicamente um pedido `S-24` expirado (máx. 7 dias) a partir da carga imutável
    /// já inspecionada pelo humano na tela (`ConstantTimeEq(resumo_hmac)` + Nível 3 + Achado #6).
    /// Grava `{"reemitido_para":"sp24_..."}` no pedido original em CAS único (`resultado_resumo_json`
    /// vazio) e cria + aprova uma nova instância `sp24_*` na mesma transação `BEGIN IMMEDIATE`,
    /// garantindo execução estritamente `1×` sem violar `trg_srv_s24_estado_terminal` nem TTL ≤ 600 s.
    #[allow(clippy::too_many_arguments)]
    pub async fn reemitir_e_aprovar_pedido_s24(
        &self,
        pedido_id_original: &str,
        novo_pedido_id: &str,
        novo_resumo_hmac: &str,
        respondente: &str,
        resumo_fornecido: &str,
        tem_nivel3: bool,
        ttl_s: i64,
        agora: i64,
    ) -> Result<DesfechoRespostaS24, Recusa> {
        validar_id_prefixado(novo_pedido_id, "sp24_", 10)?;
        if ttl_s <= 0 || ttl_s > MAX_TTL_PEDIDO_S24_S {
            return Err(Recusa::entrada_invalida(format!(
                "ttl_s do pedido S-24 deve estar em 1..={MAX_TTL_PEDIDO_S24_S} segundos"
            )));
        }
        if !eh_hex_64(novo_resumo_hmac) {
            return Err(Recusa::entrada_invalida(
                "resumo_hmac deve ter exatamente 64 caracteres hexadecimais",
            ));
        }
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let row =
                sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
                    .bind(pedido_id_original)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
            let Some(r) = row else {
                return Err(Recusa::nao_encontrado("servidor.pedido_s24_nao_encontrado"));
            };
            let pedido = mapear_pedido_s24_row(&r)?;
            if pedido.dono_sessao != respondente {
                return Err(Recusa::proibido("servidor.sem_permissao"));
            }
            if !comparar_tempo_constante(
                resumo_fornecido.as_bytes(),
                pedido.resumo_hmac.as_bytes(),
            ) {
                return Ok(DesfechoRespostaS24::SemEfeito {
                    motivo: "resumo_diferente".to_owned(),
                });
            }
            match pedido.estado {
                EstadoPedidoS24::Pendente if pedido.vence_em > agora => {
                    return self
                        .responder_pedido_s24_interno(
                            &mut conn,
                            pedido_id_original,
                            respondente,
                            resumo_fornecido,
                            true,
                            tem_nivel3,
                            agora,
                        )
                        .await;
                }
                EstadoPedidoS24::Pendente | EstadoPedidoS24::Expirado => {}
                _ => {
                    return Ok(DesfechoRespostaS24::SemEfeito {
                        motivo: "ja_respondida".to_owned(),
                    });
                }
            }
            const MAX_IDADE_REEMISSAO_S: i64 = 7 * 86_400;
            if agora.saturating_sub(pedido.criado_em) > MAX_IDADE_REEMISSAO_S {
                if matches!(pedido.estado, EstadoPedidoS24::Pendente) {
                    sqlx::query(
                        "UPDATE servidores_ssh_pedidos_s24 SET estado = 'expirado', decidido_em = ?1 \
                          WHERE pedido_id = ?2 AND estado = 'pendente'",
                    )
                    .bind(agora)
                    .bind(pedido_id_original)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                }
                return Ok(DesfechoRespostaS24::SemEfeito {
                    motivo: "vencida".to_owned(),
                });
            }
            if matches!(pedido.nivel_acao, NivelAcao::Nivel3) && !tem_nivel3 {
                return Err(Recusa::proibido("servidor.requer_nivel3"));
            }
            Self::revalidar_aprovacao_s24_em_conn(&mut conn, &pedido, respondente).await?;

            if matches!(pedido.estado, EstadoPedidoS24::Pendente) {
                sqlx::query(
                    "UPDATE servidores_ssh_pedidos_s24 SET estado = 'expirado', decidido_em = ?1 \
                      WHERE pedido_id = ?2 AND estado = 'pendente'",
                )
                .bind(agora)
                .bind(pedido_id_original)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            }
            let marca = serde_json::json!({ "reemitido_para": novo_pedido_id }).to_string();
            let cas = sqlx::query(
                "UPDATE servidores_ssh_pedidos_s24
                    SET resultado_resumo_json = ?1
                  WHERE pedido_id = ?2
                    AND estado = 'expirado'
                    AND (resultado_resumo_json IS NULL OR resultado_resumo_json = '')",
            )
            .bind(&marca)
            .bind(pedido_id_original)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
            if cas.rows_affected() == 0 {
                return Ok(DesfechoRespostaS24::SemEfeito {
                    motivo: "ja_respondida".to_owned(),
                });
            }

            let caminhos_json = serializar_lista_json(&pedido.caminhos)?;
            let motivos_json = serializar_lista_json(&pedido.motivos)?;
            let vence_em = agora.saturating_add(ttl_s);
            sqlx::query(
                "INSERT INTO servidores_ssh_pedidos_s24 (
                    pedido_id, servidor_id, dono_sessao, sessao_id, turno_id,
                    funcionario_id, rotina_id, operacao, carga_canonica_json,
                    conteudo_cru, caminhos_json, conteudo_sha256, snapshot_local_rel,
                    motivos_json, nivel_acao, contaminado_a4, resumo_hmac,
                    sinais_texto_json, mascarado, estado, criado_em, vence_em
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9,
                    ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17,
                    ?18, ?19, 'pendente', ?20, ?21
                )",
            )
            .bind(novo_pedido_id)
            .bind(&pedido.servidor_id)
            .bind(&pedido.dono_sessao)
            .bind(&pedido.sessao_id)
            .bind(&pedido.turno_id)
            .bind(pedido.funcionario_id)
            .bind(&pedido.rotina_id)
            .bind(pedido.operacao.as_str())
            .bind(&pedido.carga_canonica_json)
            .bind(&pedido.conteudo_cru)
            .bind(&caminhos_json)
            .bind(&pedido.conteudo_sha256)
            .bind(&pedido.snapshot_local_rel)
            .bind(&motivos_json)
            .bind(pedido.nivel_acao.como_i64())
            .bind(bool_para_i64(pedido.contaminado_a4))
            .bind(novo_resumo_hmac)
            .bind(&pedido.sinais_texto_json)
            .bind(bool_para_i64(pedido.mascarado))
            .bind(agora)
            .bind(vence_em)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

            sqlx::query(
                "UPDATE servidores_ssh_pedidos_s24
                    SET estado = 'aprovado', decidido_por = ?1, decidido_em = ?2
                  WHERE pedido_id = ?3 AND estado = 'pendente'",
            )
            .bind(respondente)
            .bind(agora)
            .bind(novo_pedido_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

            let row_final =
                sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
                    .bind(novo_pedido_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
            let novo = mapear_pedido_s24_row(&row_final)?;
            Ok(DesfechoRespostaS24::Aprovado(novo))
        }
        .await;

        match resultado {
            Ok(desfecho) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(desfecho)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    /// Registra negação explícita de um pedido `S-24` expirado (impedindo reemissão futura).
    pub async fn negar_pedido_s24_expirado(
        &self,
        pedido_id: &str,
        respondente: &str,
        resumo_fornecido: &str,
        agora: i64,
    ) -> Result<DesfechoRespostaS24, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = async {
            let row = sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
                .bind(pedido_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            let Some(r) = row else {
                return Err(Recusa::nao_encontrado("servidor.pedido_s24_nao_encontrado"));
            };
            let pedido = mapear_pedido_s24_row(&r)?;
            if pedido.dono_sessao != respondente {
                return Err(Recusa::proibido("servidor.sem_permissao"));
            }
            if !comparar_tempo_constante(
                resumo_fornecido.as_bytes(),
                pedido.resumo_hmac.as_bytes(),
            ) {
                return Ok(DesfechoRespostaS24::SemEfeito {
                    motivo: "resumo_diferente".to_owned(),
                });
            }
            match pedido.estado {
                EstadoPedidoS24::Pendente if pedido.vence_em > agora => {
                    return self
                        .responder_pedido_s24_interno(
                            &mut conn,
                            pedido_id,
                            respondente,
                            resumo_fornecido,
                            false,
                            false,
                            agora,
                        )
                        .await;
                }
                EstadoPedidoS24::Pendente | EstadoPedidoS24::Expirado => {}
                _ => {
                    return Ok(DesfechoRespostaS24::SemEfeito {
                        motivo: "ja_respondida".to_owned(),
                    });
                }
            }
            if matches!(pedido.estado, EstadoPedidoS24::Pendente) {
                sqlx::query(
                    "UPDATE servidores_ssh_pedidos_s24 SET estado = 'expirado', decidido_em = ?1 \
                      WHERE pedido_id = ?2 AND estado = 'pendente'",
                )
                .bind(agora)
                .bind(pedido_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            }
            let cas = sqlx::query(
                "UPDATE servidores_ssh_pedidos_s24
                    SET decidido_por = ?1, resultado_resumo_json = ?2
                  WHERE pedido_id = ?3
                    AND estado = 'expirado'
                    AND (resultado_resumo_json IS NULL OR resultado_resumo_json = '')",
            )
            .bind(respondente)
            .bind(r#"{"negado_apos_expirar":true}"#)
            .bind(pedido_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
            if cas.rows_affected() == 0 {
                return Ok(DesfechoRespostaS24::SemEfeito {
                    motivo: "ja_respondida".to_owned(),
                });
            }
            let row_final =
                sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
                    .bind(pedido_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
            Ok(DesfechoRespostaS24::Negado(mapear_pedido_s24_row(&row_final)?))
        }
        .await;

        match resultado {
            Ok(desfecho) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(desfecho)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    pub async fn concluir_pedido_s24(
        &self,
        pedido_id: &str,
        sucesso: bool,
        resultado_resumo_json: &str,
        agora: i64,
    ) -> Result<PedidoS24Ssh, Recusa> {
        let estado_final = if sucesso {
            EstadoPedidoS24::Executado
        } else {
            EstadoPedidoS24::Erro
        };
        let res = sqlx::query(
            "UPDATE servidores_ssh_pedidos_s24
                SET estado = ?1, resultado_resumo_json = ?2, executado_em = ?3
              WHERE pedido_id = ?4 AND estado = 'aprovado'",
        )
        .bind(estado_final.as_str())
        .bind(resultado_resumo_json)
        .bind(agora)
        .bind(pedido_id)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sql)?;
        if res.rows_affected() == 0 {
            return Err(Recusa::conflito("servidor.pedido_s24_nao_aprovado"));
        }
        let row = sqlx::query("SELECT * FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1")
            .bind(pedido_id)
            .fetch_one(&self.nucleo)
            .await
            .map_err(mapear_erro_sql)?;
        mapear_pedido_s24_row(&row)
    }

    /// Prévia (`dry_run: true`) ou remoção em lote (`estado = 'negado'`) de pedidos S-24
    /// pendentes da própria pessoa (ex.: antigos `> 24 h` ou todos), além de marcar como
    /// `expirado` os pendentes já vencidos (`vence_em <= agora`).
    pub async fn limpar_pedidos_s24_antigos(
        &self,
        dono_sessao: &str,
        corte_criado_em: Option<i64>,
        servidor_id: Option<&str>,
        ids_permitidos: Option<&[String]>,
        dry_run: bool,
        agora: i64,
    ) -> Result<ResultadoLimpezaPedidosS24, Recusa> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sql)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;

        let resultado = self
            .limpar_pedidos_s24_antigos_interno(
                &mut conn,
                dono_sessao,
                corte_criado_em,
                servidor_id,
                ids_permitidos,
                dry_run,
                agora,
            )
            .await;

        match resultado {
            Ok(res) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sql)?;
                Ok(res)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn limpar_pedidos_s24_antigos_interno(
        &self,
        conn: &mut SqliteConnection,
        dono_sessao: &str,
        corte_criado_em: Option<i64>,
        servidor_id: Option<&str>,
        ids_permitidos: Option<&[String]>,
        dry_run: bool,
        agora: i64,
    ) -> Result<ResultadoLimpezaPedidosS24, Recusa> {
        let rows_exp = sqlx::query(
            "SELECT pedido_id FROM servidores_ssh_pedidos_s24
              WHERE lower(dono_sessao) = lower(?1) AND estado = 'pendente' AND vence_em <= ?2
              LIMIT 500",
        )
        .bind(dono_sessao)
        .bind(agora)
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
        let expirados_saneados = rows_exp.len();
        if !dry_run && expirados_saneados > 0 {
            sqlx::query(
                "UPDATE servidores_ssh_pedidos_s24
                    SET estado = 'expirado', decidido_em = ?1
                  WHERE lower(dono_sessao) = lower(?2) AND estado = 'pendente' AND vence_em <= ?1",
            )
            .bind(agora)
            .bind(dono_sessao)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
        }

        let rows = sqlx::query(
            "SELECT pedido_id, servidor_id, criado_em
               FROM servidores_ssh_pedidos_s24
              WHERE lower(dono_sessao) = lower(?1) AND estado = 'pendente' AND vence_em > ?2
              ORDER BY criado_em DESC
              LIMIT 500",
        )
        .bind(dono_sessao)
        .bind(agora)
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;

        let mut total_pendentes_antes = 0usize;
        let mut pedidos_ids = Vec::new();
        let mut mapa_srv: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();

        for r in &rows {
            let pid = col_string(r, "pedido_id")?;
            let sid = col_string(r, "servidor_id")?;
            let criado_em = col_i64(r, "criado_em")?;
            if let Some(permitidos) = ids_permitidos
                && !permitidos.iter().any(|x| x == &pid)
            {
                continue;
            }
            if let Some(srv_f) = servidor_id
                && sid != srv_f
            {
                continue;
            }
            total_pendentes_antes += 1;
            if let Some(corte) = corte_criado_em
                && criado_em > corte
            {
                continue;
            }
            pedidos_ids.push(pid);
            *mapa_srv.entry(sid).or_insert(0) += 1;
        }

        let removidos = pedidos_ids.len();
        if !dry_run && removidos > 0 {
            const RESUMO_LIMPEZA: &str = r#"{"ok":false,"codigo":"servidor.limpeza_antigos","mensagem":"Removido em limpeza de pedidos SSH antigos."}"#;
            for pid in &pedidos_ids {
                sqlx::query(
                    "UPDATE servidores_ssh_pedidos_s24
                        SET estado = 'negado', decidido_por = ?1, decidido_em = ?2,
                            resultado_resumo_json = ?3
                      WHERE pedido_id = ?4 AND estado = 'pendente'",
                )
                .bind(dono_sessao)
                .bind(agora)
                .bind(RESUMO_LIMPEZA)
                .bind(pid)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sql)?;
            }
        }

        Ok(ResultadoLimpezaPedidosS24 {
            removidos,
            expirados_saneados,
            total_pendentes_antes,
            por_servidor: mapa_srv.into_iter().collect(),
            pedidos_ids,
        })
    }

    pub async fn registrar_auditoria(&self, reg: &RegistroAuditoriaSsh) -> Result<i64, Recusa> {
        let row = sqlx::query(
            "INSERT INTO servidores_ssh_auditoria (
                servidor_id, pessoa, funcionario_id, sessao_id, tipo_ator, operacao,
                alvo_resumo, comando_ou_caminho_sha256, exigiu_s24, exigiu_nivel3,
                contaminado_a4, resultado, duracao_ms, bytes_transferidos, detalhe_sanitizado, em
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16
            ) RETURNING id",
        )
        .bind(&reg.servidor_id)
        .bind(&reg.pessoa)
        .bind(reg.funcionario_id)
        .bind(&reg.sessao_id)
        .bind(reg.tipo_ator.as_str())
        .bind(&reg.operacao)
        .bind(&reg.alvo_resumo)
        .bind(&reg.comando_ou_caminho_sha256)
        .bind(bool_para_i64(reg.exigiu_s24))
        .bind(bool_para_i64(reg.exigiu_nivel3))
        .bind(bool_para_i64(reg.contaminado_a4))
        .bind(reg.resultado.as_str())
        .bind(reg.duracao_ms)
        .bind(reg.bytes_transferidos)
        .bind(&reg.detalhe_sanitizado)
        .bind(reg.em)
        .fetch_one(&self.eventos)
        .await
        .map_err(mapear_erro_sql)?;
        col_i64(&row, "id")
    }

    pub async fn registrar_sonda(&self, sonda: &RegistroSondaSsh) -> Result<i64, Recusa> {
        let row = sqlx::query(
            "INSERT INTO servidores_ssh_sondas_hist (
                servidor_id, estado_conexao, rtt_ms, so_kernel, uptime_s,
                load1, load5, load15, cpu_pct, ram_usada_mib, ram_total_mib,
                disco_raiz_pct, servicos_resumo_json, erro_sanitizado, medido_em
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15
            ) RETURNING id",
        )
        .bind(&sonda.servidor_id)
        .bind(sonda.estado_conexao.as_str())
        .bind(sonda.rtt_ms)
        .bind(&sonda.so_kernel)
        .bind(sonda.uptime_s)
        .bind(sonda.load1)
        .bind(sonda.load5)
        .bind(sonda.load15)
        .bind(sonda.cpu_pct)
        .bind(sonda.ram_usada_mib)
        .bind(sonda.ram_total_mib)
        .bind(sonda.disco_raiz_pct)
        .bind(&sonda.servicos_resumo_json)
        .bind(&sonda.erro_sanitizado)
        .bind(sonda.medido_em)
        .fetch_one(&self.eventos)
        .await
        .map_err(mapear_erro_sql)?;
        col_i64(&row, "id")
    }
}

async fn obter_servidor_em_conn(
    conn: &mut SqliteConnection,
    id: &str,
) -> Result<Option<ServidorSsh>, Recusa> {
    let row = sqlx::query("SELECT * FROM servidores_ssh WHERE id = ?1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
    match row {
        Some(r) => Ok(Some(mapear_servidor_row(&r)?)),
        None => Ok(None),
    }
}

async fn nivel_efetivo_em_conn(
    conn: &mut SqliteConnection,
    servidor_id: &str,
    pessoa: &str,
    papel: PapelConta,
    escopo: EscopoAcesso,
    funcionario_id: Option<i64>,
) -> Result<PerfilAcesso, Recusa> {
    if matches!(escopo, EscopoAcesso::SoApps) {
        return Ok(PerfilAcesso::Nenhum);
    }
    let nivel_pessoa = match papel {
        PapelConta::Administrador => PerfilAcesso::Operar,
        PapelConta::Usuario => {
            let row = sqlx::query(
                "SELECT nivel_permissao FROM servidores_ssh_pessoas WHERE servidor_id = ?1 AND pessoa = ?2",
            )
            .bind(servidor_id)
            .bind(pessoa)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
            match row {
                Some(r) => PerfilAcesso::parsear(&col_string(&r, "nivel_permissao")?)?,
                None => PerfilAcesso::Nenhum,
            }
        }
    };

    let Some(fid) = funcionario_id else {
        return Ok(nivel_pessoa);
    };

    let row_f = sqlx::query(
        "SELECT nivel_permissao FROM servidores_ssh_permissoes WHERE servidor_id = ?1 AND funcionario_id = ?2",
    )
    .bind(servidor_id)
    .bind(fid)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sql)?;
    let nivel_func = match row_f {
        Some(r) => PerfilAcesso::parsear(&col_string(&r, "nivel_permissao")?)?,
        None => PerfilAcesso::Nenhum,
    };
    Ok(PerfilAcesso::intersecao_minima(nivel_pessoa, nivel_func))
}

async fn teardown_servidores_em_conn(
    conn: &mut SqliteConnection,
    sementes: &[String],
    motivo: &str,
    agora: i64,
) -> Result<ResumoTeardown, Recusa> {
    let mut afetados: Vec<String> = Vec::new();
    for s in sementes {
        if !afetados.contains(s) {
            afetados.push(s.clone());
        }
    }

    // 1º salto dependente (bastion_id apontando para qualquer semente)
    let mut ids_salto1: Vec<String> = Vec::new();
    for semente in sementes {
        let salto1 = sqlx::query("SELECT id FROM servidores_ssh WHERE bastion_id = ?1")
            .bind(semente)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
        for r in &salto1 {
            let sid = col_string(r, "id")?;
            if !afetados.contains(&sid) {
                afetados.push(sid.clone());
                ids_salto1.push(sid);
            }
        }
    }

    // 2º salto dependente
    for dep1 in &ids_salto1 {
        let salto2 = sqlx::query("SELECT id FROM servidores_ssh WHERE bastion_id = ?1")
            .bind(dep1)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sql)?;
        for r in &salto2 {
            let sid = col_string(r, "id")?;
            if !afetados.contains(&sid) {
                afetados.push(sid);
            }
        }
    }

    let mut resumo = ResumoTeardown {
        servidores_afetados: afetados.clone(),
        ..ResumoTeardown::default()
    };

    for sid in &afetados {
        let t = sqlx::query(
            "UPDATE servidores_ssh_terminais
                SET estado = 'encerrado', motivo_encerramento = ?1, encerrado_em = ?2, ultima_atividade_em = ?2
              WHERE servidor_id = ?3 AND estado = 'ativo'",
        )
        .bind(motivo)
        .bind(agora)
        .bind(sid)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
        resumo.terminais_encerrados += t.rows_affected();

        let tun = sqlx::query(
            "UPDATE servidores_ssh_tuneis
                SET estado = 'encerrado', encerrado_em = ?1
              WHERE servidor_id = ?2 AND estado IN ('ativo', 'reconectando')",
        )
        .bind(agora)
        .bind(sid)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
        resumo.tuneis_encerrados += tun.rows_affected();

        let s24 = sqlx::query(
            "UPDATE servidores_ssh_pedidos_s24
                SET estado = 'expirado', decidido_em = ?1
              WHERE servidor_id = ?2 AND estado = 'pendente'",
        )
        .bind(agora)
        .bind(sid)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sql)?;
        resumo.pedidos_s24_expirados += s24.rows_affected();
    }

    Ok(resumo)
}

fn bool_para_i64(v: bool) -> i64 {
    if v { 1 } else { 0 }
}

/// Gera `etag` de 16 caracteres hex com entropia CSPRNG (`getrandom`) encadeada ao `etag_anterior`,
/// impedindo colisão em dois `PATCH` no mesmo segundo (`Achado #7`).
fn gerar_etag(id: &str, agora: i64, etag_anterior: &str) -> Result<String, Recusa> {
    let entropia = hex_aleatorio(8)?;
    let h = sha256_hex(format!("{id}:{agora}:{etag_anterior}:{entropia}").as_bytes());
    Ok(h.chars().take(16).collect())
}

fn serializar_lista_json(lista: &[String]) -> Result<String, Recusa> {
    serde_json::to_string(lista)
        .map_err(|e| Recusa::erro_interno(format!("erro ao serializar lista JSON: {e}")))
}

fn desserializar_lista_json(texto: &str) -> Result<Vec<String>, Recusa> {
    serde_json::from_str(texto)
        .map_err(|e| Recusa::erro_interno(format!("erro ao ler lista JSON: {e}")))
}

fn col_string(row: &SqliteRow, nome: &str) -> Result<String, Recusa> {
    row.try_get(nome)
        .map_err(|e| Recusa::erro_interno(format!("coluna {nome} inválida: {e}")))
}

fn col_opt_string(row: &SqliteRow, nome: &str) -> Result<Option<String>, Recusa> {
    row.try_get(nome)
        .map_err(|e| Recusa::erro_interno(format!("coluna opcional {nome} inválida: {e}")))
}

fn col_i64(row: &SqliteRow, nome: &str) -> Result<i64, Recusa> {
    row.try_get(nome)
        .map_err(|e| Recusa::erro_interno(format!("coluna inteira {nome} inválida: {e}")))
}

fn col_opt_i64(row: &SqliteRow, nome: &str) -> Result<Option<i64>, Recusa> {
    row.try_get(nome)
        .map_err(|e| Recusa::erro_interno(format!("coluna inteira opcional {nome} inválida: {e}")))
}

fn col_u16(row: &SqliteRow, nome: &str) -> Result<u16, Recusa> {
    let n = col_i64(row, nome)?;
    u16::try_from(n).map_err(|_| Recusa::erro_interno(format!("coluna {nome} fora de u16: {n}")))
}

fn mapear_servidor_row(r: &SqliteRow) -> Result<ServidorSsh, Recusa> {
    Ok(ServidorSsh {
        id: col_string(r, "id")?,
        slug: col_string(r, "slug")?,
        nome: col_string(r, "nome")?,
        descricao: col_string(r, "descricao")?,
        ambiente: Ambiente::parsear(&col_string(r, "ambiente")?)?,
        estado_conexao: EstadoServidor::parsear(&col_string(r, "estado_conexao")?)?,
        transporte: ModoTransporte::parsear(&col_string(r, "transporte")?)?,
        host: col_string(r, "host")?,
        porta: col_u16(r, "porta")?,
        usuario_remoto: col_string(r, "usuario_remoto")?,
        usuario_restrito_ro: col_i64(r, "usuario_restrito_ro")? != 0,
        bastion_id: col_opt_string(r, "bastion_id")?,
        no_ponte_id: col_opt_string(r, "no_ponte_id")?,
        hostname_access: col_opt_string(r, "hostname_access")?,
        cf_access_token_cofre_id: col_opt_string(r, "cf_access_token_cofre_id")?,
        permitir_destino_privado: col_i64(r, "permitir_destino_privado")? != 0,
        permitir_loopback: col_i64(r, "permitir_loopback")? != 0,
        origem_chave: OrigemChave::parsear(&col_string(r, "origem_chave")?)?,
        chave_cofre_id: col_string(r, "chave_cofre_id")?,
        chave_publica_openssh: col_string(r, "chave_publica_openssh")?,
        host_key_algoritmo: col_opt_string(r, "host_key_algoritmo")?,
        host_key_sha256: col_opt_string(r, "host_key_sha256")?,
        host_key_publica_openssh: col_opt_string(r, "host_key_publica_openssh")?,
        host_key_confirmada_por: col_opt_string(r, "host_key_confirmada_por")?,
        host_key_confirmada_em: col_opt_i64(r, "host_key_confirmada_em")?,
        host_key_divergente_algoritmo: col_opt_string(r, "host_key_divergente_algoritmo")?,
        host_key_divergente_sha256: col_opt_string(r, "host_key_divergente_sha256")?,
        host_key_divergente_em: col_opt_i64(r, "host_key_divergente_em")?,
        pasta_padrao: col_string(r, "pasta_padrao")?,
        pastas_permitidas: desserializar_lista_json(&col_string(r, "pastas_permitidas_json")?)?,
        tuneis_destinos_permitidos: desserializar_lista_json(&col_string(
            r,
            "tuneis_destinos_permitidos_json",
        )?)?,
        tags: desserializar_lista_json(&col_string(r, "tags_json")?)?,
        visibilidade_pessoas: VisibilidadePessoas::parsear(&col_string(
            r,
            "visibilidade_pessoas",
        )?)?,
        pausado: col_i64(r, "pausado")? != 0,
        intervalo_sonda_s: col_i64(r, "intervalo_sonda_s")?,
        terminais_ativos_qtd: col_i64(r, "terminais_ativos_qtd")?,
        tarefas_ativas_qtd: col_i64(r, "tarefas_ativas_qtd")?,
        tuneis_ativos_qtd: col_i64(r, "tuneis_ativos_qtd")?,
        ultimo_rtt_ms: col_opt_i64(r, "ultimo_rtt_ms")?,
        ultima_sonda_em: col_opt_i64(r, "ultima_sonda_em")?,
        ultima_telemetria_json: col_opt_string(r, "ultima_telemetria_json")?,
        ultimo_erro_sanitizado: col_opt_string(r, "ultimo_erro_sanitizado")?,
        criado_por: col_string(r, "criado_por")?,
        criado_em: col_i64(r, "criado_em")?,
        atualizado_em: col_i64(r, "atualizado_em")?,
        etag: col_string(r, "etag")?,
    })
}

fn mapear_terminal_row(r: &SqliteRow) -> Result<TerminalSsh, Recusa> {
    let codigo_saida = col_opt_i64(r, "codigo_saida")?
        .map(i32::try_from)
        .transpose()
        .map_err(|_| Recusa::erro_interno("codigo_saida fora de i32"))?;
    Ok(TerminalSsh {
        terminal_id: col_string(r, "terminal_id")?,
        servidor_id: col_string(r, "servidor_id")?,
        dono_pessoa: col_string(r, "dono_pessoa")?,
        cols: col_u16(r, "cols")?,
        rows: col_u16(r, "rows")?,
        pasta_inicial: col_string(r, "pasta_inicial")?,
        estado: EstadoTerminal::parsear(&col_string(r, "estado")?)?,
        codigo_saida,
        motivo_encerramento: col_opt_string(r, "motivo_encerramento")?,
        criado_em: col_i64(r, "criado_em")?,
        ultima_atividade_em: col_i64(r, "ultima_atividade_em")?,
        encerrado_em: col_opt_i64(r, "encerrado_em")?,
    })
}

fn mapear_tarefa_row(r: &SqliteRow) -> Result<TarefaSsh, Recusa> {
    let codigo_saida = col_opt_i64(r, "codigo_saida")?
        .map(i32::try_from)
        .transpose()
        .map_err(|_| Recusa::erro_interno("codigo_saida fora de i32"))?;
    Ok(TarefaSsh {
        tarefa_id: col_string(r, "tarefa_id")?,
        servidor_id: col_string(r, "servidor_id")?,
        dono_pessoa: col_string(r, "dono_pessoa")?,
        funcionario_id: col_opt_i64(r, "funcionario_id")?,
        conversa_id: col_opt_i64(r, "conversa_id")?,
        sessao_id: col_string(r, "sessao_id")?,
        comando: col_string(r, "comando")?,
        comando_sha256: col_string(r, "comando_sha256")?,
        remote_dir: col_string(r, "remote_dir")?,
        remote_pgid: col_opt_i64(r, "remote_pgid")?,
        remote_starttime: col_string(r, "remote_starttime")?,
        estado: EstadoTarefa::parsear(&col_string(r, "estado")?)?,
        codigo_saida,
        exigiu_aprovacao: col_i64(r, "exigiu_aprovacao")? != 0,
        iniciado_em: col_i64(r, "iniciado_em")?,
        atualizado_em: col_i64(r, "atualizado_em")?,
        encerrado_em: col_opt_i64(r, "encerrado_em")?,
    })
}

fn mapear_tunel_row(r: &SqliteRow) -> Result<TunelSsh, Recusa> {
    let porta_local = col_opt_i64(r, "porta_local")?
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Recusa::erro_interno("porta_local fora de u16"))?;
    Ok(TunelSsh {
        tunel_id: col_string(r, "tunel_id")?,
        servidor_id: col_string(r, "servidor_id")?,
        dono_pessoa: col_string(r, "dono_pessoa")?,
        funcionario_id: col_opt_i64(r, "funcionario_id")?,
        sessao_id: col_string(r, "sessao_id")?,
        tipo_bind: TipoBind::parsear(&col_string(r, "tipo_bind")?)?,
        bind_local: col_opt_string(r, "bind_local")?,
        porta_local,
        caminho_soquete_local: col_opt_string(r, "caminho_soquete_local")?,
        host_remoto: col_string(r, "host_remoto")?,
        porta_remota: col_u16(r, "porta_remota")?,
        descricao: col_string(r, "descricao")?,
        estado: EstadoTunel::parsear(&col_string(r, "estado")?)?,
        ttl_s: col_i64(r, "ttl_s")?,
        criado_em: col_i64(r, "criado_em")?,
        expira_em: col_i64(r, "expira_em")?,
        encerrado_em: col_opt_i64(r, "encerrado_em")?,
    })
}

fn mapear_pedido_s24_row(r: &SqliteRow) -> Result<PedidoS24Ssh, Recusa> {
    Ok(PedidoS24Ssh {
        pedido_id: col_string(r, "pedido_id")?,
        servidor_id: col_string(r, "servidor_id")?,
        dono_sessao: col_string(r, "dono_sessao")?,
        sessao_id: col_string(r, "sessao_id")?,
        turno_id: col_string(r, "turno_id")?,
        funcionario_id: col_opt_i64(r, "funcionario_id")?,
        rotina_id: col_string(r, "rotina_id")?,
        operacao: OperacaoS24::parsear(&col_string(r, "operacao")?)?,
        carga_canonica_json: col_string(r, "carga_canonica_json")?,
        conteudo_cru: col_string(r, "conteudo_cru")?,
        caminhos: desserializar_lista_json(&col_string(r, "caminhos_json")?)?,
        conteudo_sha256: col_string(r, "conteudo_sha256")?,
        snapshot_local_rel: col_string(r, "snapshot_local_rel")?,
        motivos: desserializar_lista_json(&col_string(r, "motivos_json")?)?,
        nivel_acao: NivelAcao::de_i64(col_i64(r, "nivel_acao")?)?,
        contaminado_a4: col_i64(r, "contaminado_a4")? != 0,
        resumo_hmac: col_string(r, "resumo_hmac")?,
        sinais_texto_json: col_string(r, "sinais_texto_json")?,
        mascarado: col_i64(r, "mascarado")? != 0,
        estado: EstadoPedidoS24::parsear(&col_string(r, "estado")?)?,
        resultado_resumo_json: col_opt_string(r, "resultado_resumo_json")?,
        criado_em: col_i64(r, "criado_em")?,
        vence_em: col_i64(r, "vence_em")?,
        decidido_por: col_opt_string(r, "decidido_por")?,
        decidido_em: col_opt_i64(r, "decidido_em")?,
        executado_em: col_opt_i64(r, "executado_em")?,
    })
}

fn mapear_erro_sql(err: sqlx::Error) -> Recusa {
    let msg = err.to_string();
    if msg.contains("servidor.indisponivel_para_operacao") {
        return Recusa::conflito("servidor.indisponivel_para_operacao");
    }
    if msg.contains("servidor.limite_instalacao") {
        return Recusa::nova(422, "servidor.limite_instalacao");
    }
    if msg.contains("servidor.salto_invalido") {
        return Recusa::conflito("servidor.salto_invalido");
    }
    if msg.contains("servidor.pessoa_so_apps_proibida") {
        return Recusa::proibido("servidor.pessoa_so_apps_proibida");
    }
    if msg.contains("servidor.encerrar_vinculos_antes_so_apps") {
        return Recusa::conflito("servidor.encerrar_vinculos_antes_so_apps");
    }
    if msg.contains("servidor.limite_terminais") {
        return Recusa::nova(429, "servidor.limite_terminais");
    }
    if msg.contains("servidor.terminal_ja_encerrado") {
        return Recusa::conflito("servidor.terminal_ja_encerrado");
    }
    if msg.contains("servidor.limite_tarefas") {
        return Recusa::nova(429, "servidor.limite_tarefas");
    }
    if msg.contains("servidor.tarefa_comando_imutavel") {
        return Recusa::conflito("servidor.tarefa_comando_imutavel");
    }
    if msg.contains("servidor.tarefa_estado_terminal") {
        return Recusa::conflito("servidor.tarefa_estado_terminal");
    }
    if msg.contains("servidor.segredo_bloqueado_auditoria") {
        return Recusa::entrada_invalida("servidor.segredo_bloqueado_auditoria");
    }
    if msg.contains("servidor.segredo_bloqueado") {
        return Recusa::entrada_invalida("servidor.segredo_bloqueado");
    }
    if msg.contains("servidor.limite_tuneis") {
        return Recusa::nova(429, "servidor.limite_tuneis");
    }
    if msg.contains("servidor.tunel_ja_encerrado") {
        return Recusa::conflito("servidor.tunel_ja_encerrado");
    }
    if msg.contains("servidor.limite_pedidos_rotina") {
        return Recusa::nova(429, "servidor.limite_pedidos_rotina");
    }
    if msg.contains("servidor.pedido_s24_imutavel") {
        return Recusa::conflito("servidor.pedido_s24_imutavel");
    }
    if msg.contains("servidor.pedido_s24_terminal") {
        return Recusa::conflito("servidor.pedido_s24_terminal");
    }
    if msg.contains("servidor.cf_access_token_so_cloudflared") {
        return Recusa::entrada_invalida("servidor.cf_access_token_so_cloudflared");
    }
    if msg.contains("servidor.auditoria_somente_acrescimo") {
        return Recusa::proibido("servidor.auditoria_somente_acrescimo");
    }
    if msg.contains("UNIQUE constraint failed: servidores_ssh.slug") {
        return Recusa::conflito("servidor.slug_duplicado");
    }
    if msg.contains("UNIQUE constraint failed: servidores_ssh_tuneis.porta_local") {
        return Recusa::conflito("servidor.porta_local_em_uso");
    }
    if msg.contains("UNIQUE constraint failed: servidores_ssh_tuneis.caminho_soquete_local") {
        return Recusa::conflito("servidor.soquete_local_em_uso");
    }
    if msg.contains("FOREIGN KEY constraint failed") {
        return Recusa::conflito("servidor.referencia_invalida_ou_em_uso");
    }
    if msg.contains("CHECK constraint failed") {
        return Recusa::entrada_invalida(format!("restrição de integridade violada: {msg}"));
    }
    Recusa::erro_interno(format!("erro de banco SQLite: {msg}"))
}
