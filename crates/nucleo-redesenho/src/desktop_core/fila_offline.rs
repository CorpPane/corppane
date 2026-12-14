#![forbid(unsafe_code)]

//! Fila offline persistida em SQLite cifrado com trava FIFO `F-6` por conversa e recusa
//! estrita de ações Nível 3 (`F-1..F-8`, `CM-31`, `D-22`, `TD-7`, `M-21`).
//!
//! Invariantes bloqueantes:
//! - **Partida (`CM-44`):** `abrir` exige `&PermissaoPartida` com `pode_carregar_cofre() == true`.
//! - **F-1:** somente `MensagemConversa` e `Rascunho` entram na fila; qualquer ação Nível 3,
//!   aprovação (`permitir`) de permissão ou envio externo é recusada com `403`.
//! - **F-2:** `Idempotency-Key` UUID v4 criada uma única vez na composição e preservada em retentativas.
//! - **F-3 + F-8:** validade máxima `24 h` (`86_400 s`) medida pelo relógio do servidor contra
//!   `visto_em_servidor_s` (`409 fila.vencida`, ignorando relógio do cliente).
//! - **F-6:** falha definitiva no item `N` trava estritamente a fila daquela conversa (`trava_f6`),
//!   impedindo o envio do item `N+1` até ação explícita do usuário (`Reenviar` ou `Descartar`)
//!   verificada transacionalmente contra `item_id_bloqueador` e estado travado, sem bloquear
//!   outras conversas independentes.
//! - **F-7:** todo item drenado sai com `origem_entrada = OrigemEntrada::FilaOffline` e exatamente
//!   o `visto_ate_evento_id` (`g1:<n>`) registrado na composição.
//! - **Concorrência:** `drenar` é serializado por `tokio::sync::Mutex` e usa reserva atômica
//!   `estado = 'pendente' -> 'enviando'` no SQLite com guarda de estado nas transições.
//! - **Cifra e integridade em repouso:** payload cifrado via `nucleo_fundacao::Cofre` (AES-256-GCM
//!   com HKDF) e integridade autenticada por HMAC-SHA256 com chave derivada do `Cofre` (sem SHA-256
//!   sem sal em claro); `Debug` de pedidos/itens redigido; linha corrompida isola só a conversa dela.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use nucleo_fundacao::{Cofre, EscopoCofre};
use nucleo_subir::c4::{SegredoTexto, codificar_hex, igual_tempo_constante};
use serde::{Deserialize, Serialize};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use tokio::sync::{Mutex, RwLock};

use crate::desktop_core::guarda_a4::{OrigemEntrada, parsear_cursor_publico};
use crate::desktop_core::guarda_partida::PermissaoPartida;
use crate::desktop_core::{
    ErroDesktop, bytes_aleatorios, decodificar_hex_estrito, gerar_uuid_v4, hmac_sha256_hex,
};

/// Validade máxima de itens da fila offline medida pelo relógio do servidor (`24 h`, `F-3`).
pub const MAX_IDADE_FILA_OFFLINE_S: i64 = 86_400;

const DOMINIO_HMAC_FILA_OFFLINE: &[u8] = b"desktop-fila-offline-hmac/v1\0";
const CHAVE_META_HMAC: &str = "hmac_v1";

/// Tipos de operação que o cliente pode tentar enfileirar offline (`F-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoItemFilaOffline {
    MensagemConversa,
    Rascunho,
    AprovarPermissao,
    EnvioExterno,
    AcaoNivel3,
}

impl TipoItemFilaOffline {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MensagemConversa => "mensagem_conversa",
            Self::Rascunho => "rascunho",
            Self::AprovarPermissao => "aprovar_permissao",
            Self::EnvioExterno => "envio_externo",
            Self::AcaoNivel3 => "acao_nivel3",
        }
    }

    pub const fn permitido_offline(&self) -> bool {
        matches!(self, Self::MensagemConversa | Self::Rascunho)
    }
}

/// Nível de segurança da operação (`CM-27`, `F-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NivelOperacaoOffline {
    Nivel0,
    Nivel1,
    Nivel2,
    Nivel3,
}

/// Estado persistido de um item na fila offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoItemFila {
    Pendente,
    Enviando,
    Enviado,
    FalhaDefinitiva,
    Vencido,
    Descartado,
    Corrompido,
}

impl EstadoItemFila {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::Enviando => "enviando",
            Self::Enviado => "enviado",
            Self::FalhaDefinitiva => "falha_definitiva",
            Self::Vencido => "vencido",
            Self::Descartado => "descartado",
            Self::Corrompido => "corrompido",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroDesktop> {
        match s {
            "pendente" => Ok(Self::Pendente),
            "enviando" => Ok(Self::Enviando),
            "enviado" => Ok(Self::Enviado),
            "falha_definitiva" => Ok(Self::FalhaDefinitiva),
            "vencido" => Ok(Self::Vencido),
            "descartado" => Ok(Self::Descartado),
            "corrompido" => Ok(Self::Corrompido),
            _ => Err(ErroDesktop::erro_interno(
                "fila.estado_invalido",
                format!("Estado desconhecido na fila offline: {s}"),
            )),
        }
    }
}

/// Pedido para enfileirar um item offline (`F-1..F-3`, `F-7`).
/// `Debug` redige `corpo_json` para jamais vazar conteúdo de mensagem em logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PedidoEnfileirarOffline {
    pub conversa_id: String,
    pub tipo: TipoItemFilaOffline,
    pub nivel: NivelOperacaoOffline,
    pub corpo_json: String,
    pub visto_ate_evento_id: String,
    pub visto_em_servidor_s: i64,
    pub criado_no_cliente_s: i64,
}

impl fmt::Debug for PedidoEnfileirarOffline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PedidoEnfileirarOffline")
            .field("conversa_id", &self.conversa_id)
            .field("tipo", &self.tipo)
            .field("nivel", &self.nivel)
            .field("corpo_json", &"[REDACTED]")
            .field("visto_ate_evento_id", &self.visto_ate_evento_id)
            .field("visto_em_servidor_s", &self.visto_em_servidor_s)
            .field("criado_no_cliente_s", &self.criado_no_cliente_s)
            .finish()
    }
}

/// Item da fila descriptografado em memória pronta para drenagem (`F-7`).
/// `Debug` redige `corpo_json` para jamais vazar conteúdo de mensagem em logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemFilaDescriptografado {
    pub id: i64,
    pub conversa_id: String,
    pub tipo: TipoItemFilaOffline,
    pub idempotency_key: String,
    pub corpo_json: String,
    /// Tag HMAC-SHA256 autenticada com chave derivada do `Cofre` (nunca SHA-256 sem sal).
    pub corpo_sha256: String,
    pub visto_ate_evento_id: String,
    pub visto_em_servidor_s: i64,
    pub origem_entrada: OrigemEntrada,
    pub tentativas: i64,
    pub estado: EstadoItemFila,
    pub ultimo_erro: Option<String>,
}

impl fmt::Debug for ItemFilaDescriptografado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemFilaDescriptografado")
            .field("id", &self.id)
            .field("conversa_id", &self.conversa_id)
            .field("tipo", &self.tipo)
            .field("idempotency_key", &self.idempotency_key)
            .field("corpo_json", &"[REDACTED]")
            .field("corpo_sha256", &self.corpo_sha256)
            .field("visto_ate_evento_id", &self.visto_ate_evento_id)
            .field("visto_em_servidor_s", &self.visto_em_servidor_s)
            .field("origem_entrada", &self.origem_entrada)
            .field("tentativas", &self.tentativas)
            .field("estado", &self.estado)
            .field("ultimo_erro", &self.ultimo_erro)
            .finish()
    }
}

/// Resultado do envio de um item ao servidor durante a drenagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEnvioItem {
    Entregue,
    FalhaTransitoria { motivo: String },
    FilaVencida409 { motivo: String },
    ConflitoIdempotencia409 { motivo: String },
    FalhaDefinitiva { status: u16, motivo: String },
    AparelhoRevogado401,
}

/// Porta injetável de transporte para drenagem da fila offline (sem rede real nos testes).
pub trait TransportadorFilaOffline: Send + Sync {
    fn enviar_item<'a>(
        &'a self,
        item: &'a ItemFilaDescriptografado,
    ) -> Pin<Box<dyn Future<Output = ResultadoEnvioItem> + Send + 'a>>;
}

/// Relatório de uma rodada de drenagem da fila offline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioDrenagemFila {
    pub enviados: Vec<i64>,
    pub retentados_transitorios: Vec<i64>,
    pub travados_f6: Vec<(String, i64)>,
    pub pulados_por_trava_f6: Vec<i64>,
    pub vencidos_24h: Vec<i64>,
    pub corrompidos_isolados: Vec<i64>,
    pub revogado_e_limpo: bool,
}

/// Gerenciador de fila offline SQLite cifrada com trava FIFO `F-6` por conversa.
pub struct FilaOfflineDesktop {
    pool: SqlitePool,
    cofre: Cofre,
    chave_hmac: RwLock<Option<SegredoTexto>>,
    trava_drenagem: Mutex<()>,
    max_tentativas: i64,
}

impl fmt::Debug for FilaOfflineDesktop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FilaOfflineDesktop")
            .field("cofre", &self.cofre)
            .field("chave_hmac", &"[REDACTED]")
            .field("max_tentativas", &self.max_tentativas)
            .finish()
    }
}

impl FilaOfflineDesktop {
    /// Inicializa o gerenciador exigindo explicitamente `&PermissaoPartida` (`CM-44`, `D-24.2`),
    /// criando o esquema SQLite de forma idempotente e derivando/carregando a chave HMAC cifrada
    /// pelo `Cofre`.
    pub async fn abrir(
        pool: SqlitePool,
        cofre: Cofre,
        permissao_partida: &PermissaoPartida,
        max_tentativas: i64,
    ) -> Result<Self, ErroDesktop> {
        if !permissao_partida.pode_carregar_cofre() {
            return Err(ErroDesktop::proibido(
                "partida.cofre_bloqueado",
                "Permissão de partida não autoriza abrir o cofre da fila offline.",
            )
            .com_regra("CM-44/D-24.2/R1-DSK-04"));
        }

        if !cofre.pronto() {
            return Err(ErroDesktop::indisponivel(
                "fila.cofre_indisponivel",
                "Cofre cifrado é obrigatório para armazenar a fila offline sem texto claro.",
            )
            .com_regra("D-22/CM-37.3"));
        }

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS desktop_fila_offline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversa_id TEXT NOT NULL,
                tipo TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                corpo_cifrado TEXT NOT NULL,
                corpo_sha256 TEXT NOT NULL,
                visto_ate_evento_id TEXT NOT NULL,
                visto_em_servidor_s INTEGER NOT NULL,
                criado_no_cliente_s INTEGER NOT NULL,
                origem_entrada TEXT NOT NULL DEFAULT 'fila_offline',
                tentativas INTEGER NOT NULL DEFAULT 0,
                estado TEXT NOT NULL DEFAULT 'pendente',
                ultimo_erro TEXT
            )",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.migracao_falhou",
                format!("Falha ao criar tabela desktop_fila_offline: {e}"),
            )
        })?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_desktop_fila_conv_estado
             ON desktop_fila_offline (conversa_id, estado, id)",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.migracao_falhou",
                format!("Falha ao criar índice da fila offline: {e}"),
            )
        })?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS desktop_fila_travas_f6 (
                conversa_id TEXT PRIMARY KEY,
                item_id_bloqueador INTEGER NOT NULL,
                motivo TEXT NOT NULL,
                travada_em_s INTEGER NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.migracao_falhou",
                format!("Falha ao criar tabela desktop_fila_travas_f6: {e}"),
            )
        })?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS desktop_fila_meta (
                chave TEXT PRIMARY KEY,
                valor_cifrado TEXT NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.migracao_falhou",
                format!("Falha ao criar tabela desktop_fila_meta: {e}"),
            )
        })?;

        // Recuperação pós-crash/cancelamento (R2-B / F-2): itens órfãos deixados em 'enviando'
        // numa execução anterior voltam para 'pendente' preservando exatamente a mesma Idempotency-Key.
        sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = 'pendente'
             WHERE estado = 'enviando'",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.recuperacao_enviando_falhou",
                format!("Falha ao recuperar itens órfãos em estado enviando: {e}"),
            )
        })?;

        let instancia = Self {
            pool,
            cofre,
            chave_hmac: RwLock::new(None),
            trava_drenagem: Mutex::new(()),
            max_tentativas: max_tentativas.max(1),
        };
        let _ = instancia.obter_ou_criar_chave_hmac().await?;
        Ok(instancia)
    }

    fn escopo_conversa(conversa_id: &str) -> EscopoCofre {
        EscopoCofre::Personalizado {
            escopo: "desktop_fila_offline".to_string(),
            id: conversa_id.to_string(),
        }
    }

    fn escopo_hmac() -> EscopoCofre {
        EscopoCofre::Personalizado {
            escopo: "desktop_fila_offline_hmac".to_string(),
            id: CHAVE_META_HMAC.to_string(),
        }
    }

    /// Obtém (ou inicializa de forma idempotente) a chave HMAC-SHA256 de 256 bits cifrada pelo
    /// `Cofre` e persistida em `desktop_fila_meta`.
    async fn obter_ou_criar_chave_hmac(&self) -> Result<Vec<u8>, ErroDesktop> {
        {
            let guarda = self.chave_hmac.read().await;
            if let Some(ref seg) = *guarda
                && let Some(bytes) = decodificar_hex_estrito(seg.expor())
            {
                return Ok(bytes);
            }
        }

        let mut guarda = self.chave_hmac.write().await;
        if let Some(ref seg) = *guarda
            && let Some(bytes) = decodificar_hex_estrito(seg.expor())
        {
            return Ok(bytes);
        }

        let escopo = Self::escopo_hmac();
        let existente =
            sqlx::query("SELECT valor_cifrado FROM desktop_fila_meta WHERE chave = ?1 LIMIT 1")
                .bind(CHAVE_META_HMAC)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    ErroDesktop::erro_interno(
                        "fila.hmac_leitura_falhou",
                        format!("Falha ao ler chave HMAC da fila offline: {e}"),
                    )
                })?;

        let hex_chave = if let Some(row) = existente {
            let cifrado: String = row.try_get("valor_cifrado").map_err(erro_coluna)?;
            self.cofre
                .abrir_no_escopo(&escopo, &cifrado)
                .ok_or_else(|| {
                    ErroDesktop::erro_interno(
                        "fila.hmac_decifragem_falhou",
                        "Falha ao decifrar chave HMAC da fila offline no cofre.",
                    )
                    .com_regra("D-22")
                })?
        } else {
            let nova_bytes = bytes_aleatorios(32)?;
            let nova_hex = codificar_hex(&nova_bytes);
            let cifrado = self
                .cofre
                .cifrar_no_escopo(&escopo, &nova_hex)
                .map_err(|e| {
                    ErroDesktop::erro_interno(
                        "fila.hmac_cifragem_falhou",
                        format!("Falha ao cifrar chave HMAC no cofre: {e}"),
                    )
                })?;

            sqlx::query(
                "INSERT INTO desktop_fila_meta (chave, valor_cifrado)
                 VALUES (?1, ?2)
                 ON CONFLICT(chave) DO NOTHING",
            )
            .bind(CHAVE_META_HMAC)
            .bind(&cifrado)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.hmac_gravacao_falhou",
                    format!("Falha ao gravar chave HMAC da fila offline: {e}"),
                )
            })?;

            // Relê para lidar com eventual abertura concorrente do mesmo banco.
            let row =
                sqlx::query("SELECT valor_cifrado FROM desktop_fila_meta WHERE chave = ?1 LIMIT 1")
                    .bind(CHAVE_META_HMAC)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|e| {
                        ErroDesktop::erro_interno(
                            "fila.hmac_leitura_falhou",
                            format!("Falha ao reler chave HMAC da fila offline: {e}"),
                        )
                    })?;
            let cifrado_atual: String = row.try_get("valor_cifrado").map_err(erro_coluna)?;
            self.cofre
                .abrir_no_escopo(&escopo, &cifrado_atual)
                .ok_or_else(|| {
                    ErroDesktop::erro_interno(
                        "fila.hmac_decifragem_falhou",
                        "Falha ao decifrar chave HMAC recém-gravada no cofre.",
                    )
                    .com_regra("D-22")
                })?
        };

        let bytes = decodificar_hex_estrito(&hex_chave).ok_or_else(|| {
            ErroDesktop::erro_interno(
                "fila.hmac_formato_invalido",
                "Chave HMAC armazenada em formato inválido.",
            )
        })?;
        *guarda = Some(SegredoTexto::novo(hex_chave));
        Ok(bytes)
    }

    fn calcular_hmac_corpo(
        chave_hmac: &[u8],
        conversa_id: &str,
        idempotency_key: &str,
        corpo_json: &str,
    ) -> String {
        let mut msg = Vec::with_capacity(
            DOMINIO_HMAC_FILA_OFFLINE.len()
                + conversa_id.len()
                + idempotency_key.len()
                + corpo_json.len()
                + 2,
        );
        msg.extend_from_slice(DOMINIO_HMAC_FILA_OFFLINE);
        msg.extend_from_slice(conversa_id.as_bytes());
        msg.push(0);
        msg.extend_from_slice(idempotency_key.as_bytes());
        msg.push(0);
        msg.extend_from_slice(corpo_json.as_bytes());
        hmac_sha256_hex(chave_hmac, &msg)
    }

    /// Enfileira um item offline validando `F-1` (recusa estrita de Nível 3/aprovações/envios),
    /// `F-2` (`Idempotency-Key` UUID v4 gerada na composição), `F-7` (`g1:<n>` e `fila_offline`),
    /// cifrando o corpo com AES-256-GCM e autenticando integridade por HMAC-SHA256 ligado ao `Cofre`.
    pub async fn enfileirar(
        &self,
        pedido: PedidoEnfileirarOffline,
    ) -> Result<ItemFilaDescriptografado, ErroDesktop> {
        if pedido.nivel == NivelOperacaoOffline::Nivel3 || !pedido.tipo.permitido_offline() {
            return Err(ErroDesktop::proibido(
                "fila.operacao_proibida_offline",
                "Ações de Nível 3, aprovações de permissão e envios externos nunca entram na fila offline (F-1).",
            )
            .com_regra("CM-31/F-1/D-22"));
        }

        if pedido.conversa_id.trim().is_empty() {
            return Err(ErroDesktop::entrada_invalida(
                "fila.conversa_vazia",
                "conversa_id é obrigatório para enfileirar item offline.",
            )
            .com_regra("F-6"));
        }

        let cursor = parsear_cursor_publico(&pedido.visto_ate_evento_id)?;
        let cursor_canonico = cursor.formatar();
        let idempotency_key = gerar_uuid_v4()?;
        let chave_hmac = self.obter_ou_criar_chave_hmac().await?;
        let corpo_hmac = Self::calcular_hmac_corpo(
            &chave_hmac,
            &pedido.conversa_id,
            &idempotency_key,
            &pedido.corpo_json,
        );
        let escopo = Self::escopo_conversa(&pedido.conversa_id);
        let corpo_cifrado = self
            .cofre
            .cifrar_no_escopo(&escopo, &pedido.corpo_json)
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.cifragem_falhou",
                    format!("Falha ao cifrar item da fila offline: {e}"),
                )
            })?;

        let row = sqlx::query(
            "INSERT INTO desktop_fila_offline
             (conversa_id, tipo, idempotency_key, corpo_cifrado, corpo_sha256,
              visto_ate_evento_id, visto_em_servidor_s, criado_no_cliente_s,
              origem_entrada, tentativas, estado, ultimo_erro)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'fila_offline', 0, 'pendente', NULL)
             RETURNING id",
        )
        .bind(&pedido.conversa_id)
        .bind(pedido.tipo.as_str())
        .bind(&idempotency_key)
        .bind(&corpo_cifrado)
        .bind(&corpo_hmac)
        .bind(&cursor_canonico)
        .bind(pedido.visto_em_servidor_s)
        .bind(pedido.criado_no_cliente_s)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.insercao_falhou",
                format!("Falha ao gravar item na fila offline: {e}"),
            )
        })?;

        let id: i64 = row.try_get("id").map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.leitura_id_falhou",
                format!("Falha ao ler id inserido: {e}"),
            )
        })?;

        Ok(ItemFilaDescriptografado {
            id,
            conversa_id: pedido.conversa_id,
            tipo: pedido.tipo,
            idempotency_key,
            corpo_json: pedido.corpo_json,
            corpo_sha256: corpo_hmac,
            visto_ate_evento_id: cursor_canonico,
            visto_em_servidor_s: pedido.visto_em_servidor_s,
            origem_entrada: OrigemEntrada::FilaOffline,
            tentativas: 0,
            estado: EstadoItemFila::Pendente,
            ultimo_erro: None,
        })
    }

    /// Verifica se uma conversa está travada por `F-6`.
    pub async fn conversa_esta_travada(&self, conversa_id: &str) -> Result<bool, ErroDesktop> {
        Ok(self.item_bloqueador_conversa(conversa_id).await?.is_some())
    }

    /// Retorna o `item_id_bloqueador` atualmente ativo na trava `F-6` da conversa, se houver.
    pub async fn item_bloqueador_conversa(
        &self,
        conversa_id: &str,
    ) -> Result<Option<i64>, ErroDesktop> {
        let row = sqlx::query(
            "SELECT item_id_bloqueador FROM desktop_fila_travas_f6 WHERE conversa_id = ?1 LIMIT 1",
        )
        .bind(conversa_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.consulta_trava_falhou",
                format!("Falha ao consultar trava F-6: {e}"),
            )
        })?;
        match row {
            Some(r) => Ok(Some(r.try_get("item_id_bloqueador").map_err(erro_coluna)?)),
            None => Ok(None),
        }
    }

    async fn gravar_trava_f6_tx(
        tx: &mut Transaction<'_, Sqlite>,
        conversa_id: &str,
        item_id: i64,
        motivo: &str,
        agora_s: i64,
    ) -> Result<(), ErroDesktop> {
        // Nunca permite que um item posterior (`item_id` maior) sobrescreva um bloqueador anterior (`R2-A`).
        sqlx::query(
            "INSERT INTO desktop_fila_travas_f6 (conversa_id, item_id_bloqueador, motivo, travada_em_s)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(conversa_id) DO UPDATE SET
               item_id_bloqueador = excluded.item_id_bloqueador,
               motivo = excluded.motivo,
               travada_em_s = excluded.travada_em_s
             WHERE excluded.item_id_bloqueador < desktop_fila_travas_f6.item_id_bloqueador",
        )
        .bind(conversa_id)
        .bind(item_id)
        .bind(motivo)
        .bind(agora_s)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.gravar_trava_falhou",
                format!("Falha ao gravar trava F-6 da conversa: {e}"),
            )
        })?;
        Ok(())
    }

    /// Após resolver (`descartado` ou reabilitado `pendente`) o bloqueador atual `item_id_resolvido`
    /// dentro da transação, promove a trava `F-6` para o próximo item ainda bloqueado da mesma
    /// conversa (`ORDER BY id ASC LIMIT 1`), ou remove a trava se não restar nenhum bloqueador.
    async fn promover_ou_liberar_trava_f6_tx(
        tx: &mut Transaction<'_, Sqlite>,
        conversa_id: &str,
        item_id_resolvido: i64,
    ) -> Result<(), ErroDesktop> {
        let proximo = sqlx::query(
            "SELECT id, COALESCE(ultimo_erro, 'Item travado na fila offline.') AS motivo, visto_em_servidor_s
             FROM desktop_fila_offline
             WHERE conversa_id = ?1
               AND estado IN ('falha_definitiva', 'vencido', 'corrompido')
             ORDER BY id ASC
             LIMIT 1",
        )
        .bind(conversa_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.consulta_proximo_bloqueador_falhou",
                format!("Falha ao verificar próximo item travado da conversa: {e}"),
            )
        })?;

        if let Some(row_prox) = proximo {
            let prox_id: i64 = row_prox.try_get("id").map_err(erro_coluna)?;
            let prox_motivo: String = row_prox.try_get("motivo").map_err(erro_coluna)?;
            let prox_em_s: i64 = row_prox.try_get("visto_em_servidor_s").unwrap_or(0);
            let atualizada = sqlx::query(
                "UPDATE desktop_fila_travas_f6
                 SET item_id_bloqueador = ?1, motivo = ?2, travada_em_s = ?3
                 WHERE conversa_id = ?4 AND item_id_bloqueador = ?5",
            )
            .bind(prox_id)
            .bind(&prox_motivo)
            .bind(prox_em_s)
            .bind(conversa_id)
            .bind(item_id_resolvido)
            .execute(&mut **tx)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.promover_trava_falhou",
                    format!("Falha ao promover trava F-6 para o próximo item bloqueado: {e}"),
                )
            })?;

            if atualizada.rows_affected() != 1 {
                return Err(ErroDesktop::conflito(
                    "fila.item_nao_e_bloqueador_f6",
                    "Trava F-6 foi alterada concorrentemente.",
                )
                .com_regra("F-6/TD-7"));
            }
            return Ok(());
        }

        let removida = sqlx::query(
            "DELETE FROM desktop_fila_travas_f6
             WHERE conversa_id = ?1 AND item_id_bloqueador = ?2",
        )
        .bind(conversa_id)
        .bind(item_id_resolvido)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.liberar_trava_falhou",
                format!("Falha ao liberar trava F-6: {e}"),
            )
        })?;

        if removida.rows_affected() != 1 {
            return Err(ErroDesktop::conflito(
                "fila.item_nao_e_bloqueador_f6",
                "Trava F-6 foi alterada concorrentemente.",
            )
            .com_regra("F-6/TD-7"));
        }
        Ok(())
    }

    async fn isolar_linha_corrompida(
        &self,
        item_id: i64,
        conversa_id: &str,
        motivo: &str,
        agora_s: i64,
    ) -> Result<(), ErroDesktop> {
        let mut tx = self.pool.begin().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.transacao_falhou",
                format!("Falha ao iniciar transação de isolamento: {e}"),
            )
        })?;

        let res = sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = 'corrompido', ultimo_erro = ?1
             WHERE id = ?2 AND estado = 'pendente'",
        )
        .bind(motivo)
        .bind(item_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.isolar_corrompido_falhou",
                format!("Falha ao marcar item corrompido: {e}"),
            )
        })?;

        if res.rows_affected() == 1 {
            Self::gravar_trava_f6_tx(&mut tx, conversa_id, item_id, motivo, agora_s).await?;
        }

        tx.commit().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.commit_falhou",
                format!("Falha ao confirmar isolamento de linha corrompida: {e}"),
            )
        })?;
        Ok(())
    }

    /// Lista itens pendentes em ordem estrita FIFO (`id ASC`), descriptografando do SQLite.
    /// Adquire `trava_drenagem` antes de ler/isolar linhas corrompidas para evitar corridas;
    /// se uma linha estiver ilegível/adulterada, marca **somente** aquela linha como `corrompido`
    /// e grava trava `F-6` sem jamais sobrescrever um bloqueador anterior (`id` menor).
    pub async fn listar_pendentes(&self) -> Result<Vec<ItemFilaDescriptografado>, ErroDesktop> {
        let _guarda = self.trava_drenagem.lock().await;
        let chave_hmac = self.obter_ou_criar_chave_hmac().await?;
        let rows = sqlx::query(
            "SELECT id, conversa_id, tipo, idempotency_key, corpo_cifrado, corpo_sha256,
                    visto_ate_evento_id, visto_em_servidor_s, tentativas, estado, ultimo_erro
             FROM desktop_fila_offline
             WHERE estado = 'pendente'
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.listar_falhou",
                format!("Falha ao listar itens pendentes da fila offline: {e}"),
            )
        })?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            match self.decodificar_row(&row, &chave_hmac) {
                Ok(item) => out.push(item),
                Err(erro) => {
                    let id: i64 = row.try_get("id").map_err(erro_coluna)?;
                    let conversa_id: String = row.try_get("conversa_id").map_err(erro_coluna)?;
                    let visto_s: i64 = row.try_get("visto_em_servidor_s").unwrap_or(0);
                    self.isolar_linha_corrompida(id, &conversa_id, &erro.mensagem, visto_s)
                        .await?;
                }
            }
        }
        Ok(out)
    }

    /// Lê um item específico pelo ID (incluindo itens vencidos/travados/enviados).
    pub async fn obter_item(
        &self,
        item_id: i64,
    ) -> Result<Option<ItemFilaDescriptografado>, ErroDesktop> {
        let chave_hmac = self.obter_ou_criar_chave_hmac().await?;
        let row = sqlx::query(
            "SELECT id, conversa_id, tipo, idempotency_key, corpo_cifrado, corpo_sha256,
                    visto_ate_evento_id, visto_em_servidor_s, tentativas, estado, ultimo_erro
             FROM desktop_fila_offline
             WHERE id = ?1",
        )
        .bind(item_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.obter_falhou",
                format!("Falha ao buscar item da fila offline: {e}"),
            )
        })?;

        match row {
            Some(r) => Ok(Some(self.decodificar_row(&r, &chave_hmac)?)),
            None => Ok(None),
        }
    }

    /// Consulta apenas o estado persistido de um item (sem decifrar o corpo — útil para itens
    /// marcados como `corrompido`).
    pub async fn obter_estado_item(
        &self,
        item_id: i64,
    ) -> Result<Option<EstadoItemFila>, ErroDesktop> {
        let row = sqlx::query("SELECT estado FROM desktop_fila_offline WHERE id = ?1")
            .bind(item_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.obter_estado_falhou",
                    format!("Falha ao consultar estado do item da fila offline: {e}"),
                )
            })?;
        match row {
            Some(r) => {
                let estado_str: String = r.try_get("estado").map_err(erro_coluna)?;
                Ok(Some(EstadoItemFila::parsear(&estado_str)?))
            }
            None => Ok(None),
        }
    }

    fn decodificar_row(
        &self,
        row: &sqlx::sqlite::SqliteRow,
        chave_hmac: &[u8],
    ) -> Result<ItemFilaDescriptografado, ErroDesktop> {
        let id: i64 = row.try_get("id").map_err(erro_coluna)?;
        let conversa_id: String = row.try_get("conversa_id").map_err(erro_coluna)?;
        let tipo_str: String = row.try_get("tipo").map_err(erro_coluna)?;
        let idempotency_key: String = row.try_get("idempotency_key").map_err(erro_coluna)?;
        let corpo_cifrado: String = row.try_get("corpo_cifrado").map_err(erro_coluna)?;
        let corpo_sha256: String = row.try_get("corpo_sha256").map_err(erro_coluna)?;
        let visto_ate_evento_id: String =
            row.try_get("visto_ate_evento_id").map_err(erro_coluna)?;
        let visto_em_servidor_s: i64 = row.try_get("visto_em_servidor_s").map_err(erro_coluna)?;
        let tentativas: i64 = row.try_get("tentativas").map_err(erro_coluna)?;
        let estado_str: String = row.try_get("estado").map_err(erro_coluna)?;
        let ultimo_erro: Option<String> = row.try_get("ultimo_erro").map_err(erro_coluna)?;

        let tipo = match tipo_str.as_str() {
            "mensagem_conversa" => TipoItemFilaOffline::MensagemConversa,
            "rascunho" => TipoItemFilaOffline::Rascunho,
            _ => {
                return Err(ErroDesktop::erro_interno(
                    "fila.tipo_corrompido",
                    format!("Tipo inválido armazenado na fila offline: {tipo_str}"),
                ));
            }
        };

        let escopo = Self::escopo_conversa(&conversa_id);
        let corpo_json = self
            .cofre
            .abrir_no_escopo(&escopo, &corpo_cifrado)
            .ok_or_else(|| {
                ErroDesktop::erro_interno(
                    "fila.decifragem_falhou",
                    "Falha ao decifrar item da fila offline (chave inválida ou adulteração).",
                )
                .com_regra("D-22")
            })?;

        let hmac_esperado =
            Self::calcular_hmac_corpo(chave_hmac, &conversa_id, &idempotency_key, &corpo_json);
        if !igual_tempo_constante(hmac_esperado.as_bytes(), corpo_sha256.as_bytes()) {
            return Err(ErroDesktop::erro_interno(
                "fila.hmac_invalido",
                "Tag HMAC do item da fila offline diverge do corpo decifrado.",
            )
            .com_regra("D-22"));
        }

        Ok(ItemFilaDescriptografado {
            id,
            conversa_id,
            tipo,
            idempotency_key,
            corpo_json,
            corpo_sha256,
            visto_ate_evento_id,
            visto_em_servidor_s,
            origem_entrada: OrigemEntrada::FilaOffline,
            tentativas,
            estado: EstadoItemFila::parsear(&estado_str)?,
            ultimo_erro,
        })
    }

    /// Drena a fila respeitando estritamente:
    /// - exclusão mútua por `tokio::sync::Mutex` + reserva atômica `pendente -> enviando` no SQLite;
    /// - isolamento por conversa em caso de linha corrompida;
    /// - validade `<= 24 h` contra `agora_servidor_s` (`409 fila.vencida`, `F-3`/`F-8`);
    /// - ordenação FIFO e trava `F-6` por conversa (2ª mensagem da mesma conversa espera a 1ª;
    ///   outras conversas seguem independentes);
    /// - limpeza integral imediata em `401 aparelho_revogado` (`D-22`).
    pub async fn drenar<T: TransportadorFilaOffline>(
        &self,
        agora_servidor_s: i64,
        transportador: &T,
    ) -> Result<RelatorioDrenagemFila, ErroDesktop> {
        let _guarda = self.trava_drenagem.lock().await;
        let chave_hmac = self.obter_ou_criar_chave_hmac().await?;

        let mut relatorio = RelatorioDrenagemFila::default();
        // Menor `id` bloqueado por conversa (permite que itens saudáveis ANTERIORES a um item
        // corrompido posterior drenem em ordem FIFO, retendo estritamente `id >= min_bloqueado`).
        let mut bloqueador_por_conversa: HashMap<String, i64> = HashMap::new();
        let mut conversas_com_transitorio: HashSet<String> = HashSet::new();

        // Carrega travas F-6 persistidas de rodadas anteriores.
        let rows_travas =
            sqlx::query("SELECT conversa_id, item_id_bloqueador FROM desktop_fila_travas_f6")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| {
                    ErroDesktop::erro_interno(
                        "fila.listar_travas_falhou",
                        format!("Falha ao listar travas F-6: {e}"),
                    )
                })?;
        for r in rows_travas {
            let cid: String = r.try_get("conversa_id").map_err(erro_coluna)?;
            let bloq: i64 = r.try_get("item_id_bloqueador").map_err(erro_coluna)?;
            bloqueador_por_conversa
                .entry(cid)
                .and_modify(|atual| {
                    if bloq < *atual {
                        *atual = bloq;
                    }
                })
                .or_insert(bloq);
        }

        // Garante também o menor `id` de qualquer item já em estado bloqueante na tabela principal.
        let rows_min_bloq = sqlx::query(
            "SELECT conversa_id, MIN(id) AS min_id
             FROM desktop_fila_offline
             WHERE estado IN ('falha_definitiva', 'vencido', 'corrompido')
             GROUP BY conversa_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.listar_bloqueios_falhou",
                format!("Falha ao consultar itens bloqueados por conversa: {e}"),
            )
        })?;
        for r in rows_min_bloq {
            let cid: String = r.try_get("conversa_id").map_err(erro_coluna)?;
            let min_id: i64 = r.try_get("min_id").map_err(erro_coluna)?;
            bloqueador_por_conversa
                .entry(cid)
                .and_modify(|atual| {
                    if min_id < *atual {
                        *atual = min_id;
                    }
                })
                .or_insert(min_id);
        }

        // R2-B: conversas com qualquer item em estado 'enviando' retêm itens posteriores para
        // impedir N+1 de furar N após cancelamento de future ou em acesso multi-instância.
        let rows_enviando = sqlx::query(
            "SELECT DISTINCT conversa_id
             FROM desktop_fila_offline
             WHERE estado = 'enviando'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.listar_enviando_falhou",
                format!("Falha ao consultar itens em voo (enviando): {e}"),
            )
        })?;
        for r in rows_enviando {
            let cid: String = r.try_get("conversa_id").map_err(erro_coluna)?;
            conversas_com_transitorio.insert(cid);
        }

        let rows_pendentes = sqlx::query(
            "SELECT id, conversa_id, tipo, idempotency_key, corpo_cifrado, corpo_sha256,
                    visto_ate_evento_id, visto_em_servidor_s, tentativas, estado, ultimo_erro
             FROM desktop_fila_offline
             WHERE estado = 'pendente'
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.listar_falhou",
                format!("Falha ao listar itens pendentes da fila offline: {e}"),
            )
        })?;

        for row in rows_pendentes {
            let id: i64 = row.try_get("id").map_err(erro_coluna)?;
            let conversa_id: String = row.try_get("conversa_id").map_err(erro_coluna)?;

            // F-6: se há bloqueador anterior (id >= min_bloqueado) ou mensagem anterior em voo/retentativa,
            // a mensagem seguinte da mesma conversa NUNCA fura a fila!
            let bloqueado_por_trava = bloqueador_por_conversa
                .get(&conversa_id)
                .is_some_and(|&min_bloq| id >= min_bloq);
            if bloqueado_por_trava || conversas_com_transitorio.contains(&conversa_id) {
                relatorio.pulados_por_trava_f6.push(id);
                continue;
            }

            let item = match self.decodificar_row(&row, &chave_hmac) {
                Ok(it) => it,
                Err(erro) => {
                    self.isolar_linha_corrompida(
                        id,
                        &conversa_id,
                        &erro.mensagem,
                        agora_servidor_s,
                    )
                    .await?;
                    registrar_min_bloqueador(&mut bloqueador_por_conversa, &conversa_id, id);
                    relatorio.corrompidos_isolados.push(id);
                    relatorio.travados_f6.push((conversa_id, id));
                    continue;
                }
            };

            // F-3 + F-8: validade medida pelo relógio do servidor contra `visto_em_servidor_s`.
            let idade_s = agora_servidor_s.saturating_sub(item.visto_em_servidor_s);
            if idade_s > MAX_IDADE_FILA_OFFLINE_S {
                let motivo = "409 fila.vencida: item excedeu 24 h no relógio do servidor.";
                if self
                    .marcar_e_travar_f6(
                        item.id,
                        &item.conversa_id,
                        EstadoItemFila::Pendente,
                        EstadoItemFila::Vencido,
                        item.tentativas,
                        motivo,
                        agora_servidor_s,
                    )
                    .await?
                {
                    registrar_min_bloqueador(
                        &mut bloqueador_por_conversa,
                        &item.conversa_id,
                        item.id,
                    );
                    relatorio.vencidos_24h.push(item.id);
                    relatorio
                        .travados_f6
                        .push((item.conversa_id.clone(), item.id));
                }
                continue;
            }

            // Reserva atômica no SQLite: só um worker pode transicionar `pendente -> enviando`.
            let reservado = sqlx::query(
                "UPDATE desktop_fila_offline
                 SET estado = 'enviando'
                 WHERE id = ?1 AND estado = 'pendente'",
            )
            .bind(item.id)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.reservar_item_falhou",
                    format!("Falha ao reservar item da fila offline para envio: {e}"),
                )
            })?;

            if reservado.rows_affected() != 1 {
                continue;
            }

            let novas_tentativas = item.tentativas.saturating_add(1);
            match transportador.enviar_item(&item).await {
                ResultadoEnvioItem::Entregue => {
                    self.atualizar_estado_item_com_guarda(
                        item.id,
                        EstadoItemFila::Enviando,
                        EstadoItemFila::Enviado,
                        novas_tentativas,
                        None,
                    )
                    .await?;
                    relatorio.enviados.push(item.id);
                }
                ResultadoEnvioItem::FalhaTransitoria { motivo } => {
                    if novas_tentativas >= self.max_tentativas {
                        self.marcar_e_travar_f6(
                            item.id,
                            &item.conversa_id,
                            EstadoItemFila::Enviando,
                            EstadoItemFila::FalhaDefinitiva,
                            novas_tentativas,
                            &motivo,
                            agora_servidor_s,
                        )
                        .await?;
                        registrar_min_bloqueador(
                            &mut bloqueador_por_conversa,
                            &item.conversa_id,
                            item.id,
                        );
                        relatorio
                            .travados_f6
                            .push((item.conversa_id.clone(), item.id));
                    } else {
                        self.atualizar_estado_item_com_guarda(
                            item.id,
                            EstadoItemFila::Enviando,
                            EstadoItemFila::Pendente,
                            novas_tentativas,
                            Some(&motivo),
                        )
                        .await?;
                        conversas_com_transitorio.insert(item.conversa_id.clone());
                        relatorio.retentados_transitorios.push(item.id);
                    }
                }
                ResultadoEnvioItem::FilaVencida409 { motivo } => {
                    self.marcar_e_travar_f6(
                        item.id,
                        &item.conversa_id,
                        EstadoItemFila::Enviando,
                        EstadoItemFila::Vencido,
                        novas_tentativas,
                        &motivo,
                        agora_servidor_s,
                    )
                    .await?;
                    registrar_min_bloqueador(
                        &mut bloqueador_por_conversa,
                        &item.conversa_id,
                        item.id,
                    );
                    relatorio.vencidos_24h.push(item.id);
                    relatorio
                        .travados_f6
                        .push((item.conversa_id.clone(), item.id));
                }
                ResultadoEnvioItem::ConflitoIdempotencia409 { motivo } => {
                    self.marcar_e_travar_f6(
                        item.id,
                        &item.conversa_id,
                        EstadoItemFila::Enviando,
                        EstadoItemFila::FalhaDefinitiva,
                        novas_tentativas,
                        &motivo,
                        agora_servidor_s,
                    )
                    .await?;
                    registrar_min_bloqueador(
                        &mut bloqueador_por_conversa,
                        &item.conversa_id,
                        item.id,
                    );
                    relatorio
                        .travados_f6
                        .push((item.conversa_id.clone(), item.id));
                }
                ResultadoEnvioItem::FalhaDefinitiva { status, motivo } => {
                    let msg = format!("HTTP {status}: {motivo}");
                    self.marcar_e_travar_f6(
                        item.id,
                        &item.conversa_id,
                        EstadoItemFila::Enviando,
                        EstadoItemFila::FalhaDefinitiva,
                        novas_tentativas,
                        &msg,
                        agora_servidor_s,
                    )
                    .await?;
                    registrar_min_bloqueador(
                        &mut bloqueador_por_conversa,
                        &item.conversa_id,
                        item.id,
                    );
                    relatorio
                        .travados_f6
                        .push((item.conversa_id.clone(), item.id));
                }
                ResultadoEnvioItem::AparelhoRevogado401 => {
                    self.limpar_tudo_interno().await?;
                    relatorio.revogado_e_limpo = true;
                    return Ok(relatorio);
                }
            }
        }

        Ok(relatorio)
    }

    async fn atualizar_estado_item_com_guarda(
        &self,
        item_id: i64,
        estado_esperado: EstadoItemFila,
        novo_estado: EstadoItemFila,
        tentativas: i64,
        ultimo_erro: Option<&str>,
    ) -> Result<bool, ErroDesktop> {
        let res = sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = ?1, tentativas = ?2, ultimo_erro = ?3
             WHERE id = ?4 AND estado = ?5",
        )
        .bind(novo_estado.as_str())
        .bind(tentativas)
        .bind(ultimo_erro)
        .bind(item_id)
        .bind(estado_esperado.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.atualizar_estado_falhou",
                format!("Falha ao atualizar estado do item da fila offline: {e}"),
            )
        })?;
        Ok(res.rows_affected() == 1)
    }

    #[allow(clippy::too_many_arguments)]
    async fn marcar_e_travar_f6(
        &self,
        item_id: i64,
        conversa_id: &str,
        estado_esperado: EstadoItemFila,
        novo_estado: EstadoItemFila,
        tentativas: i64,
        motivo: &str,
        agora_s: i64,
    ) -> Result<bool, ErroDesktop> {
        let mut tx = self.pool.begin().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.transacao_falhou",
                format!("Falha ao iniciar transação de trava F-6: {e}"),
            )
        })?;

        let res = sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = ?1, tentativas = ?2, ultimo_erro = ?3
             WHERE id = ?4 AND estado = ?5",
        )
        .bind(novo_estado.as_str())
        .bind(tentativas)
        .bind(motivo)
        .bind(item_id)
        .bind(estado_esperado.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.atualizar_estado_falhou",
                format!("Falha ao atualizar estado do item travado: {e}"),
            )
        })?;

        if res.rows_affected() != 1 {
            return Ok(false);
        }

        Self::gravar_trava_f6_tx(&mut tx, conversa_id, item_id, motivo, agora_s).await?;
        tx.commit().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.commit_falhou",
                format!("Falha ao confirmar trava F-6: {e}"),
            )
        })?;
        Ok(true)
    }

    /// Ação explícita do usuário ("Reenviar") sobre o item que travou a conversa em `F-6`:
    /// - Executa em transação SQLite conferindo estritamente que `item_id == item_id_bloqueador`
    ///   na tabela `desktop_fila_travas_f6` e que o estado está em `('falha_definitiva', 'vencido')`.
    /// - Devolve `409` sem tocar na trava nem no item caso contrário (impede furar `F-6` ou
    ///   reabilitar item `N+1`/`enviado`/`corrompido`).
    /// - Gera nova `Idempotency-Key` (e novo HMAC) se o item estava `vencido` (`F-3`).
    pub async fn reenviar_item_travado(
        &self,
        item_id: i64,
        novo_visto_ate_evento_id: &str,
        novo_visto_em_servidor_s: i64,
    ) -> Result<String, ErroDesktop> {
        let cursor = parsear_cursor_publico(novo_visto_ate_evento_id)?.formatar();
        let _guarda = self.trava_drenagem.lock().await;
        let chave_hmac = self.obter_ou_criar_chave_hmac().await?;

        let mut tx = self.pool.begin().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.transacao_falhou",
                format!("Falha ao iniciar transação de reenvio: {e}"),
            )
        })?;

        let row = sqlx::query(
            "SELECT id, conversa_id, tipo, idempotency_key, corpo_cifrado, corpo_sha256,
                    visto_ate_evento_id, visto_em_servidor_s, tentativas, estado, ultimo_erro
             FROM desktop_fila_offline
             WHERE id = ?1",
        )
        .bind(item_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.obter_falhou",
                format!("Falha ao consultar item para reenvio: {e}"),
            )
        })?
        .ok_or_else(|| {
            ErroDesktop::nao_encontrado("fila.item_nao_encontrado", "Item da fila não encontrado.")
        })?;

        let conversa_id: String = row.try_get("conversa_id").map_err(erro_coluna)?;
        let estado_str: String = row.try_get("estado").map_err(erro_coluna)?;

        let trava_row = sqlx::query(
            "SELECT item_id_bloqueador FROM desktop_fila_travas_f6 WHERE conversa_id = ?1 LIMIT 1",
        )
        .bind(&conversa_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.consulta_trava_falhou",
                format!("Falha ao verificar trava F-6 na transação: {e}"),
            )
        })?;

        let bloqueador: i64 = match trava_row {
            Some(r) => r.try_get("item_id_bloqueador").map_err(erro_coluna)?,
            None => {
                return Err(ErroDesktop::conflito(
                    "fila.item_nao_e_bloqueador_f6",
                    "Conversa não possui trava F-6 ativa para este item.",
                )
                .com_regra("F-6/TD-7"));
            }
        };

        if bloqueador != item_id {
            return Err(ErroDesktop::conflito(
                "fila.item_nao_e_bloqueador_f6",
                "Somente o item bloqueador da trava F-6 pode ser reenviado para destravar a conversa.",
            )
            .com_regra("F-6/TD-7"));
        }

        if !matches!(estado_str.as_str(), "falha_definitiva" | "vencido") {
            return Err(ErroDesktop::conflito(
                "fila.estado_invalido_para_reenvio",
                format!("Item no estado '{estado_str}' não pode ser reenviado pela ação F-6."),
            )
            .com_regra("F-6/TD-7"));
        }

        let item = self.decodificar_row(&row, &chave_hmac)?;
        let (nova_chave, novo_hmac) = if item.estado == EstadoItemFila::Vencido {
            let k = gerar_uuid_v4()?;
            let h = Self::calcular_hmac_corpo(&chave_hmac, &item.conversa_id, &k, &item.corpo_json);
            (k, h)
        } else {
            (item.idempotency_key.clone(), item.corpo_sha256.clone())
        };

        let atualizado = sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = 'pendente',
                 tentativas = 0,
                 ultimo_erro = NULL,
                 idempotency_key = ?1,
                 corpo_sha256 = ?2,
                 visto_ate_evento_id = ?3,
                 visto_em_servidor_s = ?4
             WHERE id = ?5 AND estado IN ('falha_definitiva', 'vencido')",
        )
        .bind(&nova_chave)
        .bind(&novo_hmac)
        .bind(&cursor)
        .bind(novo_visto_em_servidor_s)
        .bind(item_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.reenviar_falhou",
                format!("Falha ao reabilitar item travado: {e}"),
            )
        })?;

        if atualizado.rows_affected() != 1 {
            return Err(ErroDesktop::conflito(
                "fila.estado_invalido_para_reenvio",
                "Item não estava em estado travado elegível para reenvio.",
            )
            .com_regra("F-6/TD-7"));
        }

        Self::promover_ou_liberar_trava_f6_tx(&mut tx, &conversa_id, item_id).await?;

        tx.commit().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.commit_falhou",
                format!("Falha ao confirmar reenvio do item travado: {e}"),
            )
        })?;

        Ok(nova_chave)
    }

    /// Ação explícita do usuário ("Descartar") sobre o item que travou a conversa em `F-6`:
    /// - Executa em transação SQLite conferindo estritamente que `item_id == item_id_bloqueador`
    ///   e que o estado está em `('falha_definitiva', 'vencido', 'corrompido')`.
    /// - Devolve `409` sem tocar na trava nem no item caso contrário (impede `descartar(N+1)`
    ///   de soltar a trava `F-6` do item `N`).
    pub async fn descartar_item_travado(&self, item_id: i64) -> Result<(), ErroDesktop> {
        let _guarda = self.trava_drenagem.lock().await;
        let mut tx = self.pool.begin().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.transacao_falhou",
                format!("Falha ao iniciar transação de descarte: {e}"),
            )
        })?;

        let row = sqlx::query("SELECT conversa_id, estado FROM desktop_fila_offline WHERE id = ?1")
            .bind(item_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.obter_falhou",
                    format!("Falha ao consultar item para descarte: {e}"),
                )
            })?
            .ok_or_else(|| {
                ErroDesktop::nao_encontrado(
                    "fila.item_nao_encontrado",
                    "Item da fila não encontrado.",
                )
            })?;

        let conversa_id: String = row.try_get("conversa_id").map_err(erro_coluna)?;
        let estado_str: String = row.try_get("estado").map_err(erro_coluna)?;

        let trava_row = sqlx::query(
            "SELECT item_id_bloqueador FROM desktop_fila_travas_f6 WHERE conversa_id = ?1 LIMIT 1",
        )
        .bind(&conversa_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.consulta_trava_falhou",
                format!("Falha ao verificar trava F-6 na transação: {e}"),
            )
        })?;

        let bloqueador: i64 = match trava_row {
            Some(r) => r.try_get("item_id_bloqueador").map_err(erro_coluna)?,
            None => {
                return Err(ErroDesktop::conflito(
                    "fila.item_nao_e_bloqueador_f6",
                    "Conversa não possui trava F-6 ativa para este item.",
                )
                .com_regra("F-6/TD-7"));
            }
        };

        if bloqueador != item_id {
            return Err(ErroDesktop::conflito(
                "fila.item_nao_e_bloqueador_f6",
                "Somente o item bloqueador da trava F-6 pode ser descartado para destravar a conversa.",
            )
            .com_regra("F-6/TD-7"));
        }

        if !matches!(
            estado_str.as_str(),
            "falha_definitiva" | "vencido" | "corrompido"
        ) {
            return Err(ErroDesktop::conflito(
                "fila.estado_invalido_para_descarte",
                format!("Item no estado '{estado_str}' não pode ser descartado pela ação F-6."),
            )
            .com_regra("F-6/TD-7"));
        }

        let atualizado = sqlx::query(
            "UPDATE desktop_fila_offline
             SET estado = 'descartado', ultimo_erro = NULL
             WHERE id = ?1 AND estado IN ('falha_definitiva', 'vencido', 'corrompido')",
        )
        .bind(item_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.descartar_falhou",
                format!("Falha ao descartar item travado: {e}"),
            )
        })?;

        if atualizado.rows_affected() != 1 {
            return Err(ErroDesktop::conflito(
                "fila.estado_invalido_para_descarte",
                "Item não estava em estado travado elegível para descarte.",
            )
            .com_regra("F-6/TD-7"));
        }

        Self::promover_ou_liberar_trava_f6_tx(&mut tx, &conversa_id, item_id).await?;

        tx.commit().await.map_err(|e| {
            ErroDesktop::erro_interno(
                "fila.commit_falhou",
                format!("Falha ao confirmar descarte do item travado: {e}"),
            )
        })?;
        Ok(())
    }

    async fn limpar_tudo_interno(&self) -> Result<(), ErroDesktop> {
        sqlx::query("DELETE FROM desktop_fila_offline")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.limpar_falhou",
                    format!("Falha ao limpar desktop_fila_offline: {e}"),
                )
            })?;
        sqlx::query("DELETE FROM desktop_fila_travas_f6")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.limpar_travas_falhou",
                    format!("Falha ao limpar desktop_fila_travas_f6: {e}"),
                )
            })?;
        sqlx::query("DELETE FROM desktop_fila_meta")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "fila.limpar_meta_falhou",
                    format!("Falha ao limpar desktop_fila_meta: {e}"),
                )
            })?;
        {
            let mut guarda = self.chave_hmac.write().await;
            *guarda = None;
        }
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.pool)
            .await;
        Ok(())
    }

    /// Apaga integralmente a fila, a chave HMAC em memória/banco e as travas `F-6`
    /// (logout ou `401 aparelho_revogado`, `D-22`).
    pub async fn limpar_tudo(&self) -> Result<(), ErroDesktop> {
        let _guarda = self.trava_drenagem.lock().await;
        self.limpar_tudo_interno().await
    }
}

fn registrar_min_bloqueador(mapa: &mut HashMap<String, i64>, conversa_id: &str, item_id: i64) {
    mapa.entry(conversa_id.to_string())
        .and_modify(|atual| {
            if item_id < *atual {
                *atual = item_id;
            }
        })
        .or_insert(item_id);
}

fn erro_coluna(e: sqlx::Error) -> ErroDesktop {
    ErroDesktop::erro_interno(
        "fila.leitura_coluna_falhou",
        format!("Falha ao ler coluna SQLite da fila offline: {e}"),
    )
}
