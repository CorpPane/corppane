//! Abertura segura de SQLite via `sqlx`, com WAL, `busy_timeout = 15s`,
//! `foreign_keys = ON`, `recursive_triggers = ON`, migrações numeradas em transação `BEGIN IMMEDIATE`
//! e snapshot atômico obrigatório (`VACUUM INTO` + `PRAGMA quick_check`) antes
//! de qualquer migração em banco existente (R7 / P5 / C3-40).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::ops::{Deref, DerefMut};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use sqlx::pool::PoolConnection;
use sqlx::sqlite::{
    Sqlite, SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool,
    SqlitePoolOptions,
};
use sqlx::{Connection, Row};

use crate::cron::partes_utc;
use crate::recusa::Recusa;

pub const MAX_SNAPSHOTS_PRE_MIG: usize = 10;

/// Guarda RAII síncrona sobre `PoolConnection<Sqlite>` para transações `BEGIN IMMEDIATE`
/// (blindagem transversal `sqlx-sqlite 0.8.6`).
///
/// Em `sqlx-sqlite 0.8.6`, `Connection::begin_with("BEGIN IMMEDIATE")` executa dois `.await`s
/// internos (`worker.begin()` que eleva `transaction_depth = 1` + `lock_handle().await`) antes
/// de construir `Transaction`. Cancelar ou descartar o future nessa janela — ou falhar no
/// `COMMIT`/`ROLLBACK` — devolveria uma conexão com transação aberta ao `SqlitePool`.
///
/// Esta guarda só permite o retorno da conexão ao pool após confirmação explícita via
/// [`GuardaTxImediata::marcar_limpa_se_fora_tx`] com `!is_in_transaction()`; em qualquer outro
/// caminho (inclusive cancelamento/`Drop` em pools externos sem `.after_release`), chama
/// `PoolConnection::close_on_drop()`.
#[derive(Debug)]
pub struct GuardaTxImediata {
    conn: PoolConnection<Sqlite>,
    limpa: bool,
}

impl GuardaTxImediata {
    /// Encapsula uma `PoolConnection<Sqlite>` já adquirida em estado armado (`limpa = false`).
    pub fn nova(conn: PoolConnection<Sqlite>) -> Self {
        Self { conn, limpa: false }
    }

    /// Referência imutável à conexão SQLite protegida.
    pub fn conn_ref(&self) -> &SqliteConnection {
        &self.conn
    }

    /// Referência mutável à conexão SQLite protegida.
    pub fn conn_mut(&mut self) -> &mut SqliteConnection {
        &mut self.conn
    }

    /// Indica se a conexão protegida está atualmente em transação segundo o `sqlx`.
    pub fn esta_em_transacao(&self) -> bool {
        sqlx::Connection::is_in_transaction(&*self.conn)
    }

    /// Indica se a guarda foi desarmada com a conexão limpa fora de transação.
    pub fn esta_limpa(&self) -> bool {
        self.limpa && !sqlx::Connection::is_in_transaction(&*self.conn)
    }

    /// Marca a conexão como limpa para retorno ao pool somente se `!is_in_transaction()`.
    /// Caso ainda esteja em transação, arma `close_on_drop()` imediatamente e retorna `false`.
    pub fn marcar_limpa_se_fora_tx(&mut self) -> bool {
        if !sqlx::Connection::is_in_transaction(&*self.conn) {
            self.limpa = true;
            true
        } else {
            self.limpa = false;
            self.conn.close_on_drop();
            false
        }
    }

    /// Força o descarte definitivo da conexão ao soltar esta guarda (mesmo fora de transação).
    pub fn marcar_descartar(&mut self) {
        self.limpa = false;
        self.conn.close_on_drop();
    }
}

impl Deref for GuardaTxImediata {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl DerefMut for GuardaTxImediata {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}

impl Drop for GuardaTxImediata {
    fn drop(&mut self) {
        if !self.limpa || sqlx::Connection::is_in_transaction(&*self.conn) {
            self.conn.close_on_drop();
        }
    }
}

async fn adquirir_pool_conn_limpa(
    pool: &SqlitePool,
) -> Result<PoolConnection<Sqlite>, sqlx::Error> {
    const MAX_DESCARTES_SUJOS: usize = 32;
    for _ in 0..MAX_DESCARTES_SUJOS {
        let mut conn = pool.acquire().await?;
        if !sqlx::Connection::is_in_transaction(&*conn) {
            return Ok(conn);
        }
        conn.close_on_drop();
        drop(conn);
        tokio::task::yield_now().await;
    }
    Err(sqlx::Error::Protocol(
        "pool SQLite devolveu conexões com transação aberta residual".to_owned(),
    ))
}

/// Adquire conexão SQLite do `pool` sob [`GuardaTxImediata`], descartando via `close_on_drop()`
/// qualquer conexão que já chegue em transação (defesa adicional para pools externos sem
/// `.after_release`).
pub async fn adquirir_conexao_tx_limpa(pool: &SqlitePool) -> Result<GuardaTxImediata, sqlx::Error> {
    let conn = adquirir_pool_conn_limpa(pool).await?;
    Ok(GuardaTxImediata::nova(conn))
}

/// Guarda RAII para a conexão utilizada durante migrações em [`abrir_banco`] e
/// [`abrir_banco_com_migracoes_e_raiz`].
///
/// - Em bancos em arquivo (`!eh_memoria`), arma `close_on_drop()` desde a aquisição e fecha a
///   conexão explicitamente no encerramento, garantindo que `PRAGMA foreign_keys = OFF` (usado
///   em `reconstruir_048_em_codigo` e `reconstruir_agenda_esperas_limite_c8_26_4`) ou transações
///   interrompidas jamais vazem de volta ao `SqlitePool` sob erro ou cancelamento/`Drop`.
/// - Em `:memory:` (`eh_memoria`), preserva a única conexão do banco em memória quando limpa
///   (`PRAGMA foreign_keys = 1` e `!is_in_transaction()`), descartando-a apenas em erro/cancelamento.
struct GuardaConexaoMigracao {
    conn: Option<PoolConnection<Sqlite>>,
    eh_memoria: bool,
}

impl GuardaConexaoMigracao {
    async fn adquirir(pool: &SqlitePool, eh_memoria: bool) -> Result<Self, Recusa> {
        let mut conn = adquirir_pool_conn_limpa(pool)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao adquirir conexão SQLite: {e}")))?;
        if !eh_memoria {
            conn.close_on_drop();
        }
        Ok(Self {
            conn: Some(conn),
            eh_memoria,
        })
    }

    fn conn_mut(&mut self) -> Result<&mut SqliteConnection, Recusa> {
        self.conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("conexão SQLite ausente na guarda de migração"))
    }

    async fn finalizar(mut self) -> Result<(), Recusa> {
        let validacao = validar_pragmas_pos_migracao(self.conn_mut()?).await;
        let Some(mut conn) = self.conn.take() else {
            return Err(Recusa::erro_interno(
                "conexão SQLite ausente ao finalizar migração",
            ));
        };
        if !self.eh_memoria {
            let _ = conn.close().await;
            return validacao;
        }
        if let Err(err) = validacao {
            conn.close_on_drop();
            drop(conn);
            return Err(err);
        }
        if sqlx::Connection::is_in_transaction(&*conn) {
            conn.close_on_drop();
            drop(conn);
            return Err(Recusa::erro_interno(
                "conexão SQLite em memória permaneceu em transação após migração",
            ));
        }
        drop(conn);
        Ok(())
    }
}

impl Drop for GuardaConexaoMigracao {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            conn.close_on_drop();
        }
    }
}

async fn validar_pragmas_pos_migracao(conn: &mut SqliteConnection) -> Result<(), Recusa> {
    sqlx::Executor::execute(
        &mut *conn,
        sqlx::raw_sql("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;"),
    )
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao restaurar PRAGMAs pós-migração: {e}")))?;
    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao confirmar PRAGMA foreign_keys pós-migração: {e}"
            ))
        })?;
    if fk != 1 {
        return Err(Recusa::erro_interno(format!(
            "PRAGMA foreign_keys permaneceu {fk} após migração"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct OpcoesBanco {
    pub migracoes_dir: Option<PathBuf>,
    pub max_conexoes: u32,
}

impl Default for OpcoesBanco {
    fn default() -> Self {
        Self {
            migracoes_dir: None,
            max_conexoes: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoSnapshot {
    pub caminho: PathBuf,
    pub versao_origem: u32,
    pub versao_alvo: u32,
    pub tamanho_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Banco {
    pub pool: SqlitePool,
    pub snapshots: Vec<InfoSnapshot>,
}

fn eh_nome_migracao(nome: &str) -> bool {
    let bytes = nome.as_bytes();
    bytes.len() > 8
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && bytes[3] == b'-'
        && nome.ends_with(".sql")
}

fn eh_nome_snapshot_pre_mig(nome: &str) -> bool {
    let Some(resto) = nome.strip_prefix("pre-mig-v") else {
        return false;
    };
    let b = resto.as_bytes();
    if b.len() < 16 {
        return false;
    }
    b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && &b[3..10] == b"-para-v"
        && b[10].is_ascii_digit()
        && b[11].is_ascii_digit()
        && b[12].is_ascii_digit()
        && b[13] == b'-'
        && nome.ends_with(".db")
}

fn extrair_versao(nome: &str) -> Result<u32, Recusa> {
    nome.get(0..3)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| Recusa::entrada_invalida(format!("prefixo de migração inválido: {nome}")))
}

/// Lista arquivos de migração (`NNN-descricao.sql`) ordenados crescentemente.
pub fn listar_migracoes(dir: &Path) -> Result<Vec<String>, Recusa> {
    let leitura = fs::read_dir(dir)
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler diretório de migrações: {e}")))?;
    let mut arquivos = Vec::new();
    for item in leitura {
        let entrada =
            item.map_err(|e| Recusa::erro_interno(format!("falha ao enumerar migrações: {e}")))?;
        if let Some(nome) = entrada.file_name().to_str()
            && eh_nome_migracao(nome)
        {
            arquivos.push(nome.to_string());
        }
    }
    arquivos.sort();
    Ok(arquivos)
}

/// Retorna a maior versão numérica presente no diretório de migrações (ou `0` se vazio).
pub fn ultima_migracao(dir: &Path) -> Result<u32, Recusa> {
    let lista = listar_migracoes(dir)?;
    match lista.last() {
        Some(ultimo) => extrair_versao(ultimo),
        None => Ok(0),
    }
}

fn carimbo_utc_agora() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let p = partes_utc(ms);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        p.ano, p.me, p.dm, p.ho, p.mi, p.seg
    )
}

fn garantir_dir_backups(dir_backups: &Path) -> Result<(), Recusa> {
    match fs::symlink_metadata(dir_backups) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let modo_criar = match dir_backups
                .parent()
                .and_then(|p| fs::symlink_metadata(p).ok())
            {
                Some(pm) if pm.permissions().mode() & 0o077 != 0 => 0o750,
                // Pai já é 0700 (ex.: `bancos/`) ou também será criado agora: nasce 0700.
                _ => 0o700,
            };
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(modo_criar);
            builder.create(dir_backups).map_err(|err| {
                Recusa::erro_interno(format!(
                    "falha ao criar pasta de backups {}: {err}",
                    dir_backups.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "falha ao inspecionar pasta de backups {}: {e}",
                dir_backups.display()
            )));
        }
    }
    let meta = fs::symlink_metadata(dir_backups).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar pasta de backups {}: {e}",
            dir_backups.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::erro_interno(format!(
            "pasta de backups recusada (não é diretório comum): {}",
            dir_backups.display()
        )));
    }
    #[cfg(unix)]
    {
        // Preserva 0700 (nunca afrouxa para 0750); diretórios mais abertos (ex.: 0755) seguem
        // endurecidos para 0750.
        let modo_alvo = if meta.permissions().mode() & 0o077 == 0 {
            0o700
        } else {
            0o750
        };
        fs::set_permissions(dir_backups, fs::Permissions::from_mode(modo_alvo)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao ajustar permissão {modo_alvo:04o} em {}: {e}",
                dir_backups.display()
            ))
        })?;
    }
    Ok(())
}

fn podar_snapshots_antigos(dir_backups: &Path) {
    let Ok(leitura) = fs::read_dir(dir_backups) else {
        return;
    };
    let mut itens: Vec<(PathBuf, SystemTime)> = Vec::new();
    for item in leitura.flatten() {
        let nome = item.file_name();
        let Some(nome_str) = nome.to_str() else {
            continue;
        };
        if !eh_nome_snapshot_pre_mig(nome_str) {
            continue;
        }
        let caminho = item.path();
        let Ok(meta) = fs::symlink_metadata(&caminho) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        itens.push((caminho, mtime));
    }
    itens.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    for (antigo, _) in itens.into_iter().skip(MAX_SNAPSHOTS_PRE_MIG) {
        let _ = fs::remove_file(antigo);
    }
}

fn sufixo_aleatorio_hex() -> Result<String, Recusa> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| {
        Recusa::erro_interno(format!("falha de entropia ao gerar nome do snapshot: {e}"))
    })?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn garantir_ausente_sem_seguir_symlink(caminho: &Path) -> Result<(), Recusa> {
    match fs::symlink_metadata(caminho) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Recusa::erro_interno(format!(
            "caminho de snapshot já existe ou é symlink: {}",
            caminho.display()
        ))),
        Err(e) => Err(Recusa::erro_interno(format!(
            "falha ao inspecionar caminho de snapshot {}: {e}",
            caminho.display()
        ))),
    }
}

async fn vacuum_para_destino_seguro(
    conn: &mut SqliteConnection,
    tmp_destino: &Path,
    destino: &Path,
    atual: u32,
) -> Result<u64, Recusa> {
    garantir_ausente_sem_seguir_symlink(tmp_destino)?;
    garantir_ausente_sem_seguir_symlink(destino)?;

    let tmp_str = tmp_destino
        .to_str()
        .ok_or_else(|| Recusa::erro_interno("caminho temporário do snapshot com UTF-8 inválido"))?;

    let resultado: Result<u64, Recusa> = async {
        sqlx::query("VACUUM INTO ?")
            .bind(tmp_str)
            .execute(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("VACUUM INTO falhou: {e}")))?;

        let st = fs::symlink_metadata(tmp_destino)
            .map_err(|e| Recusa::erro_interno(format!("falha ao inspecionar snapshot: {e}")))?;
        if st.file_type().is_symlink() || !st.is_file() || st.len() == 0 {
            return Err(Recusa::erro_interno(format!(
                "snapshot vazio ou inválido: {}",
                tmp_destino.display()
            )));
        }

        #[cfg(unix)]
        {
            fs::set_permissions(tmp_destino, fs::Permissions::from_mode(0o600)).map_err(|e| {
                Recusa::erro_interno(format!(
                    "falha ao ajustar permissão 0600 em {}: {e}",
                    tmp_destino.display()
                ))
            })?;
        }

        let opcoes_ro = SqliteConnectOptions::new()
            .filename(tmp_destino)
            .read_only(true);
        let mut conf = SqliteConnection::connect_with(&opcoes_ro)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("falha ao abrir snapshot para conferência: {e}"))
            })?;

        let qc: String = sqlx::query("PRAGMA quick_check")
            .fetch_one(&mut conf)
            .await
            .and_then(|r| r.try_get(0))
            .map_err(|e| Recusa::erro_interno(format!("PRAGMA quick_check falhou: {e}")))?;
        if qc != "ok" {
            return Err(Recusa::erro_interno(format!(
                "quick_check do snapshot falhou: {qc}"
            )));
        }

        let uv: i64 = sqlx::query("PRAGMA user_version")
            .fetch_one(&mut conf)
            .await
            .and_then(|r| r.try_get(0))
            .map_err(|e| Recusa::erro_interno(format!("PRAGMA user_version falhou: {e}")))?;
        if uv != i64::from(atual) {
            return Err(Recusa::erro_interno(format!(
                "user_version do snapshot ({uv}) diferente do banco ({atual})"
            )));
        }
        let _ = conf.close().await;

        garantir_ausente_sem_seguir_symlink(destino)?;
        fs::rename(tmp_destino, destino).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao promover snapshot {} -> {}: {e}",
                tmp_destino.display(),
                destino.display()
            ))
        })?;
        Ok(st.len())
    }
    .await;

    if resultado.is_err() {
        let _ = fs::remove_file(tmp_destino);
    }
    resultado
}

/// Gera e valida snapshot atômico (`VACUUM INTO` + `quick_check` + `user_version`) antes de migrar.
/// Em qualquer erro, apaga eventual arquivo parcial e aborta a migração.
pub async fn snapshot_antes_de_migrar(
    conn: &mut SqliteConnection,
    arquivo: &Path,
    atual: u32,
    alvo: u32,
) -> Result<InfoSnapshot, Recusa> {
    let pai = arquivo
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir_backups = pai.join("backups");
    garantir_dir_backups(&dir_backups)?;

    let pid = std::process::id();
    let rnd = sufixo_aleatorio_hex()?;
    let base_nome = format!(
        "pre-mig-v{atual:03}-para-v{alvo:03}-{}-{pid}-{rnd}",
        carimbo_utc_agora()
    );
    let destino = dir_backups.join(format!("{base_nome}.db"));
    let tmp_destino = dir_backups.join(format!(".tmp-{base_nome}.db"));

    match vacuum_para_destino_seguro(&mut *conn, &tmp_destino, &destino, atual).await {
        Ok(tamanho_bytes) => {
            podar_snapshots_antigos(&dir_backups);
            Ok(InfoSnapshot {
                caminho: destino,
                versao_origem: atual,
                versao_alvo: alvo,
                tamanho_bytes,
            })
        }
        Err(err) => Err(Recusa::erro_interno(format!(
            "snapshot pré-migração falhou (migração v{atual} → v{alvo} abortada): {err}"
        ))),
    }
}

async fn ler_user_version(conn: &mut SqliteConnection) -> Result<u32, Recusa> {
    let v: i64 = sqlx::query("PRAGMA user_version")
        .fetch_one(&mut *conn)
        .await
        .and_then(|r| r.try_get(0))
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler PRAGMA user_version: {e}")))?;
    u32::try_from(v).map_err(|_| Recusa::erro_interno(format!("user_version negativo: {v}")))
}

#[derive(Debug, Clone, Copy)]
pub struct MigracaoSql<'a> {
    pub versao: u32,
    pub nome: &'a str,
    pub sql: &'a str,
}

const VERSAO_MIGRACAO_049: u32 = 49;
const VERSAO_MIGRACAO_050: u32 = 50;
const VERSAO_MIGRACAO_114: u32 = 114;
const VERSAO_MIGRACAO_116: u32 = 116;
const VERSAO_MIGRACAO_119: u32 = 119;
const VERSAO_MIGRACAO_121: u32 = crate::esquema::VERSAO_MIGRACAO_AGENDA_FREIO_NUCLEO;
const MARCADOR_SECAO_6_1_C: &str = "-- @SECAO_6_1_C_POS_ORFAS";

const DDL_COFRES_EXTERNOS_NOVA_114: &str = "CREATE TABLE cofres_externos_nova (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 64),
    provedor                TEXT NOT NULL CHECK (provedor IN ('local_hkdf', 'proton_pass', 'onepassword', 'lastpass', 'bitwarden')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time')),
    dono_pessoa             TEXT,
    prioridade              INTEGER NOT NULL DEFAULT 100,
    credencial_enc          TEXT,
    estado                  TEXT NOT NULL DEFAULT 'nao_testado'
                            CHECK (estado IN ('ativo', 'erro', 'nao_testado')),
    cofres_visiveis_json    TEXT NOT NULL DEFAULT '[]',
    ultimo_teste_em         INTEGER,
    ultimo_erro_sanitizado  TEXT,
    criado_por              TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    etag                    TEXT NOT NULL,
    CHECK ((escopo = 'pessoal' AND dono_pessoa IS NOT NULL) OR (escopo IN ('restrito', 'time') AND dono_pessoa IS NULL)),
    CHECK (provedor = 'local_hkdf' OR credencial_enc IS NOT NULL)
);";

const DDL_POS_RECONSTRUCAO_COFRES_114: &str = "
CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos
BEFORE INSERT ON cofres_externos
WHEN NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;

CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos_upd
BEFORE UPDATE OF escopo ON cofres_externos
WHEN OLD.escopo != 'restrito'
 AND NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;

CREATE INDEX IF NOT EXISTS idx_cofres_escopo_prio ON cofres_externos(escopo, prioridade);
CREATE INDEX IF NOT EXISTS idx_cofres_dono        ON cofres_externos(dono_pessoa) WHERE dono_pessoa IS NOT NULL;
";

const DDL_TRG_CHAVES_COERENCIA_114: &str = "
CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_ins
BEFORE INSERT ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;

CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_upd
BEFORE UPDATE OF escopo, dono_ou_app_id, cofre_id, tipo_valor ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;
";

const DDL_AGENDA_ESPERAS_LIMITE_NOVA_V15: &str = "CREATE TABLE agenda_esperas_limite_nova (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id            TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota          TEXT NOT NULL DEFAULT 'padrao'
                        CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN (
                            'limitado_5h', 'limitado_semanal', 'todos_grupos_limitados', 'limitado_modelo'
                        )),
    modelo              TEXT CHECK (modelo IS NULL OR length(modelo) BETWEEN 1 AND 128),
    volta_em            INTEGER NOT NULL,
    retomar_em          INTEGER NOT NULL,
    tentativas          INTEGER NOT NULL DEFAULT 0,
    max_tentativas      INTEGER NOT NULL DEFAULT 5 CHECK (max_tentativas BETWEEN 1 AND 5),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'retomando', 'concluida', 'cancelada_manual', 'esgotada', 'suspensa_conta')),
    ultimo_disparo_em   INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    cancelado_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (motivo_limite != 'limitado_modelo' OR modelo IS NOT NULL),
    CHECK (retomar_em >= volta_em + 120),
    CHECK (tentativas BETWEEN 0 AND max_tentativas),
    CHECK (estado != 'retomando' OR fencing_token >= 1),
    CHECK (estado != 'cancelada_manual' OR cancelado_em IS NOT NULL)
)";

const DDL_POS_RECONSTRUCAO_ESPERAS_LIMITE: &str = "
CREATE INDEX IF NOT EXISTS idx_esp_lim_retomar ON agenda_esperas_limite(estado, retomar_em);
CREATE INDEX IF NOT EXISTS idx_esp_lim_sessao  ON agenda_esperas_limite(sessao_id, estado) WHERE sessao_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_esp_lim_pessoa  ON agenda_esperas_limite(pessoa, estado);
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_sessao_ativa
    ON agenda_esperas_limite(sessao_id)
    WHERE sessao_id IS NOT NULL AND estado IN ('aguardando', 'retomando');
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_item_ativo
    ON agenda_esperas_limite(item_id)
    WHERE item_id IS NOT NULL AND estado IN ('aguardando', 'retomando');
CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_teto_5
BEFORE UPDATE OF tentativas, estado, fencing_token ON agenda_esperas_limite
WHEN NEW.tentativas < OLD.tentativas
  OR NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') AND NEW.estado != OLD.estado)
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.transicao_invalida');
END;
CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_bloqueia_del
BEFORE DELETE ON agenda_esperas_limite
WHEN (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') OR OLD.fencing_token > 0 OR OLD.tentativas > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.delete_proibido');
END;
";

const DDL_TRG_SO_APPS_AGENDA: &str = "
CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps_agenda
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM agenda_itens WHERE pessoa = NEW.pessoa AND ligada = 1 AND suspensa_por = '')
     OR EXISTS (
         SELECT 1
           FROM agenda_leases l
           JOIN agenda_itens i ON i.id = l.item_id
          WHERE i.pessoa = NEW.pessoa
            AND l.estado = 'ativo'
     )
     OR EXISTS (SELECT 1 FROM agenda_esperas_limite WHERE pessoa = NEW.pessoa AND estado IN ('aguardando', 'retomando'))
     OR EXISTS (SELECT 1 FROM agenda_esperas_no WHERE pessoa = NEW.pessoa AND estado = 'aguardando')
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_agenda_ativa');
END;
";

const COLUNAS_AREAS_048: &[&str] = &[
    "arquivada",
    "arquivada_em",
    "atualizada_em",
    "caminho",
    "cor",
    "criada_em",
    "criada_por",
    "descricao",
    "etag",
    "id",
    "nome",
    "origem",
];

const COLUNAS_AREAS_MEMBROS_048: &[&str] = &["adicionado_em", "area_id", "papel_area", "pessoa"];

const COLUNAS_PESSOA_IDENTIDADES_048: &[&str] =
    &["atualizado_em", "email", "pessoa_casca", "usuario"];

const COLUNAS_AREAS_C3: &[&str] = &[
    "arquivada",
    "arquivada_em",
    "arquivada_por",
    "atualizado_em",
    "cor",
    "cota_bytes",
    "criado_em",
    "descricao",
    "dono_pessoa",
    "etag",
    "grupo_so",
    "id",
    "nome",
    "politica_acesso",
    "raiz_rel",
];

const COLUNAS_AREAS_MEMBROS_C3: &[&str] = &[
    "adicionado_em",
    "adicionado_por",
    "area_id",
    "notificacoes_ativas",
    "papel_area",
    "pessoa",
];

/// As 23 tabelas do CADERNO-3 §7.1 exceto `areas` e `areas_membros` (C3-40.5).
const TABELAS_C3_SECAO_7_1_SEM_AREAS: &[&str] = &[
    "ajudante_operacoes",
    "aparelhos_pareamento_desafios",
    "aparelhos_tokens_acesso",
    "aparelhos_tokens_avisos",
    "aparelhos_tokens_refresh",
    "auth_aparelhos_confiaveis",
    "auth_codigos_recuperacao",
    "auth_contas",
    "auth_convites",
    "auth_desafios",
    "auth_instalacao_estado",
    "auth_origens_conhecidas",
    "auth_passkeys",
    "auth_recuperacao_senha",
    "auth_tentativas_conta",
    "backup_config",
    "backup_execucoes",
    "diario_seguranca_a5",
    "nos_autorizados_so",
    "nos_usuarios_so",
    "pessoas_apps_acesso",
    "sessoes_dispositivo",
    "sessoes_web",
];

const DDL_AREAS_NOVA_C3: &str = "CREATE TABLE areas_nova (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
)";

const DDL_AREAS_MEMBROS_NOVA_C3: &str = "CREATE TABLE areas_membros_nova (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
)";

#[derive(Debug, Clone, PartialEq, Eq)]
enum EstadoAreasPre049 {
    Ausente,
    Forma048Exata,
    CanonC3,
    Incompleta(String),
}

async fn colunas_tabela(
    conn: &mut SqliteConnection,
    tabela: &str,
) -> Result<BTreeSet<String>, Recusa> {
    let rows = sqlx::Executor::fetch_all(
        &mut *conn,
        sqlx::raw_sql(&format!("PRAGMA table_info('{tabela}')")),
    )
    .await
    .map_err(|e| Recusa::erro_interno(format!("PRAGMA table_info({tabela}) falhou: {e}")))?;
    let mut cols = BTreeSet::new();
    for r in rows {
        let nome: String = r
            .try_get("name")
            .map_err(|e| Recusa::erro_interno(format!("table_info({tabela}).name: {e}")))?;
        cols.insert(nome);
    }
    Ok(cols)
}

async fn areas_membros_tem_fk_auth_contas(conn: &mut SqliteConnection) -> Result<bool, Recusa> {
    let rows = sqlx::Executor::fetch_all(
        &mut *conn,
        sqlx::raw_sql("PRAGMA foreign_key_list('areas_membros')"),
    )
    .await
    .map_err(|e| Recusa::erro_interno(format!("PRAGMA foreign_key_list(areas_membros): {e}")))?;
    for r in rows {
        let tabela: String = r
            .try_get("table")
            .map_err(|e| Recusa::erro_interno(format!("foreign_key_list.table: {e}")))?;
        let de: String = r
            .try_get("from")
            .map_err(|e| Recusa::erro_interno(format!("foreign_key_list.from: {e}")))?;
        let para: String = r
            .try_get("to")
            .map_err(|e| Recusa::erro_interno(format!("foreign_key_list.to: {e}")))?;
        if tabela == "auth_contas" && de == "pessoa" && para == "pessoa" {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn tabelas_existentes(conn: &mut SqliteConnection) -> Result<BTreeSet<String>, Recusa> {
    let rows = sqlx::query("SELECT name FROM sqlite_master WHERE type = 'table'")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Recusa::erro_interno(format!("consultar sqlite_master falhou: {e}")))?;
    let mut set = BTreeSet::new();
    for r in rows {
        let nome: String = r
            .try_get("name")
            .map_err(|e| Recusa::erro_interno(format!("sqlite_master.name: {e}")))?;
        set.insert(nome);
    }
    Ok(set)
}

/// Guarda fail-closed `C3-40.1` + reconhecimento exato `C3-40.5` da forma `048`.
async fn inspecionar_areas_pre_049(
    conn: &mut SqliteConnection,
    user_version_atual: u32,
) -> Result<EstadoAreasPre049, Recusa> {
    let areas_cols = colunas_tabela(&mut *conn, "areas").await?;
    let membros_cols = colunas_tabela(&mut *conn, "areas_membros").await?;

    if areas_cols.is_empty() && membros_cols.is_empty() {
        return Ok(EstadoAreasPre049::Ausente);
    }
    if areas_cols.is_empty() || membros_cols.is_empty() {
        return Ok(EstadoAreasPre049::Incompleta(format!(
            "migracao.ordem_invalida_areas_incompleta: estado parcial (areas={} colunas, areas_membros={} colunas)",
            areas_cols.len(),
            membros_cols.len()
        )));
    }

    let tem_fk_auth = areas_membros_tem_fk_auth_contas(&mut *conn).await?;

    let req_c3_areas: BTreeSet<String> = COLUNAS_AREAS_C3.iter().map(|s| (*s).to_owned()).collect();
    let req_c3_membros: BTreeSet<String> = COLUNAS_AREAS_MEMBROS_C3
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if req_c3_areas.is_subset(&areas_cols) && req_c3_membros.is_subset(&membros_cols) && tem_fk_auth
    {
        return Ok(EstadoAreasPre049::CanonC3);
    }

    let set_048_areas: BTreeSet<String> =
        COLUNAS_AREAS_048.iter().map(|s| (*s).to_owned()).collect();
    let set_048_membros: BTreeSet<String> = COLUNAS_AREAS_MEMBROS_048
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let set_048_pi: BTreeSet<String> = COLUNAS_PESSOA_IDENTIDADES_048
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let pi_cols = colunas_tabela(&mut *conn, "pessoa_identidades").await?;
    let existentes = tabelas_existentes(&mut *conn).await?;
    let outras_c3: Vec<&str> = TABELAS_C3_SECAO_7_1_SEM_AREAS
        .iter()
        .copied()
        .filter(|t| existentes.contains(*t))
        .collect();

    if user_version_atual == 48
        && areas_cols == set_048_areas
        && membros_cols == set_048_membros
        && !tem_fk_auth
        && pi_cols == set_048_pi
        && outras_c3.is_empty()
    {
        return Ok(EstadoAreasPre049::Forma048Exata);
    }

    Ok(EstadoAreasPre049::Incompleta(format!(
        "migracao.ordem_invalida_areas_incompleta: user_version={user_version_atual}, areas={areas_cols:?}, areas_membros={membros_cols:?}, pessoa_identidades={pi_cols:?}, fk_auth_contas={tem_fk_auth}, tabelas_c3_existentes={outras_c3:?}"
    )))
}

/// Extrai da migração 049 apenas os `CREATE TABLE IF NOT EXISTS` das 23 tabelas do
/// CADERNO-3 §7.1 (excluindo `areas` e `areas_membros`), sem índices, gatilhos nem visões (`C3-40.5(a)`).
fn extrair_tabelas_c3_sem_areas(sql_049: &str) -> String {
    let permitidas: BTreeSet<&str> = TABELAS_C3_SECAO_7_1_SEM_AREAS.iter().copied().collect();
    let mut out = String::new();
    let mut capturando = false;
    for linha in sql_049.lines() {
        let limpa = linha.trim();
        if !capturando {
            if let Some(resto) = limpa.strip_prefix("CREATE TABLE IF NOT EXISTS ") {
                let nome = resto
                    .split(|c: char| c.is_whitespace() || c == '(')
                    .next()
                    .unwrap_or("");
                if permitidas.contains(nome) {
                    capturando = true;
                    out.push_str(linha);
                    out.push('\n');
                    if limpa.ends_with(");") {
                        capturando = false;
                    }
                }
            }
        } else {
            out.push_str(linha);
            out.push('\n');
            if limpa == ");" || limpa.ends_with(");") {
                capturando = false;
            }
        }
    }
    out
}

fn normalizar_segundos_048(ts: i64) -> i64 {
    if ts >= 1_000_000_000_000 {
        ts / 1000
    } else {
        ts
    }
}

fn mapear_cor_048(cor: &str) -> Option<&'static str> {
    match cor {
        "ouro" => Some("ambar"),
        "laranja" => Some("coral"),
        "ardosia" => Some("neutro"),
        "neutro" => Some("neutro"),
        "azul" => Some("azul"),
        "verde" => Some("verde"),
        "ambar" => Some("ambar"),
        "coral" => Some("coral"),
        "roxo" => Some("roxo"),
        "ciano" => Some("ciano"),
        "rosa" => Some("rosa"),
        _ => None,
    }
}

fn validar_pessoa_048(pessoa: &str) -> Result<(), String> {
    if pessoa.is_empty() || pessoa.len() > 128 {
        return Err(format!("tamanho de pessoa inválido ({})", pessoa.len()));
    }
    if pessoa != pessoa.to_lowercase() {
        return Err(format!("pessoa contém letra maiúscula: {pessoa:?}"));
    }
    Ok(())
}

fn validar_email_048(email: &str) -> Result<(), String> {
    if email.len() < 3 || email.len() > 254 {
        return Err(format!("tamanho de e-mail inválido: {email:?}"));
    }
    let Some(pos) = email.find('@') else {
        return Err(format!("e-mail sem '@': {email:?}"));
    };
    if pos == 0 {
        return Err(format!("e-mail com '@' na primeira posição: {email:?}"));
    }
    Ok(())
}

/// Resolve um caminho real (resolvendo symlinks em todos os ancestrais existentes).
/// Recusa symlinks quebrados ou componentes `.`/`..` em partes ainda inexistentes.
fn resolver_caminho_real(p: &Path) -> Result<PathBuf, String> {
    if p.as_os_str().is_empty() {
        return Err("caminho vazio".to_owned());
    }
    if p.to_string_lossy().contains('\\') {
        return Err(format!("caminho contém barra invertida: {}", p.display()));
    }
    if let Ok(canon) = fs::canonicalize(p) {
        return Ok(canon);
    }
    // Se o próprio caminho existe como symlink (quebrado), recusa.
    if let Ok(meta) = fs::symlink_metadata(p)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "link simbólico quebrado ou inacessível: {}",
            p.display()
        ));
    }
    // Caminha para cima até o ancestral existente mais profundo.
    let mut sufixo: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for comp in sufixo.into_iter().rev() {
                out.push(comp);
            }
            return Ok(out);
        }
        if let Ok(meta) = fs::symlink_metadata(cur)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "link simbólico quebrado no caminho: {}",
                cur.display()
            ));
        }
        let Some(nome) = cur.file_name() else {
            return Err(format!("não foi possível resolver raiz de {}", p.display()));
        };
        let nome_str = nome.to_string_lossy();
        if nome_str.is_empty() || nome_str == "." || nome_str == ".." {
            return Err(format!("componente inválido em {}", p.display()));
        }
        sufixo.push(nome.to_os_string());
        let Some(pai) = cur.parent() else {
            return Err(format!("caminho sem ancestral existente: {}", p.display()));
        };
        if pai.as_os_str().is_empty() {
            return Err(format!("caminho relativo sem raiz: {}", p.display()));
        }
        cur = pai;
    }
}

/// Calcula `raiz_rel` comparando componente a componente com a raiz efetiva das áreas (`C3-40.5(d)`).
fn calcular_raiz_rel_048(raiz_real: &Path, caminho_str: &str) -> Result<String, String> {
    if caminho_str.is_empty() || caminho_str.contains('\\') {
        return Err(format!("caminho inválido: {caminho_str:?}"));
    }
    let cam_path = Path::new(caminho_str);
    for c in cam_path.components() {
        if matches!(c, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "caminho contém '.' ou '..' proibido: {caminho_str:?}"
            ));
        }
    }
    let cam_real = if cam_path.is_absolute() {
        resolver_caminho_real(cam_path)?
    } else {
        resolver_caminho_real(&raiz_real.join(cam_path))?
    };
    let rel = cam_real.strip_prefix(raiz_real).map_err(|_| {
        format!(
            "caminho {caminho_str:?} (real {}) fora da raiz {}",
            cam_real.display(),
            raiz_real.display()
        )
    })?;
    let mut partes: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| format!("componente não UTF-8 em {caminho_str:?}"))?;
                if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
                    return Err(format!("componente inválido {s:?} em {caminho_str:?}"));
                }
                partes.push(s.to_owned());
            }
            _ => {
                return Err(format!(
                    "componente não normal em raiz_rel de {caminho_str:?}"
                ));
            }
        }
    }
    if partes.is_empty() {
        return Err(format!(
            "caminho {caminho_str:?} coincide com a própria raiz das áreas"
        ));
    }
    Ok(partes.join("/"))
}

fn raiz_areas_padrao_para_arquivo(arquivo: &str) -> PathBuf {
    let p = Path::new(arquivo);
    let pai = p.parent().unwrap_or_else(|| Path::new("."));
    if pai.file_name().and_then(|s| s.to_str()) == Some("bancos")
        && let Some(avo) = pai.parent()
    {
        return avo.join("areas");
    }
    pai.join("areas")
}

struct ContaMigrada048 {
    pessoa: String,
    email: String,
    nome: String,
    criado_em: i64,
    usuario_confirmado: Option<String>,
}

struct AreaMigrada048 {
    id: String,
    nome: String,
    raiz_rel: String,
    arquivada: i64,
    criado_em: i64,
    atualizado_em: i64,
    descricao: String,
    cor: &'static str,
    arquivada_em: Option<i64>,
    etag: String,
}

struct MembroMigrado048 {
    area_id: String,
    pessoa: String,
    papel_area: String,
    adicionado_em: i64,
}

#[cfg(test)]
static TESTE_CANCELAMENTOS_FK_OFF_048: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
static TESTE_CANCELAMENTOS_FK_OFF_050: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
struct SondaJanelaFkOff {
    contador: &'static std::sync::atomic::AtomicUsize,
    armada: bool,
}

#[cfg(test)]
impl SondaJanelaFkOff {
    fn nova(contador: &'static std::sync::atomic::AtomicUsize) -> Self {
        Self {
            contador,
            armada: true,
        }
    }

    fn desarmar(&mut self) {
        self.armada = false;
    }
}

#[cfg(test)]
impl Drop for SondaJanelaFkOff {
    fn drop(&mut self) {
        if self.armada {
            self.contador
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Reconstrução da forma 048 em código conforme `C3-40.5` (procedimento de 12 passos do SQLite).
async fn reconstruir_048_em_codigo(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
    raiz_areas: &Path,
) -> Result<(), Recusa> {
    // PRAGMA foreign_keys = OFF fora da transação e verificação obrigatória de que retornou 0.
    sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = OFF"))
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao suspender foreign_keys: {e}",
                mig.nome
            ))
        })?;
    let fk_estado: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao verificar PRAGMA foreign_keys: {e}",
                mig.nome
            ))
        })?;
    if fk_estado != 0 {
        let _ =
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON")).await;
        return Err(Recusa::erro_interno(format!(
            "migração {}: PRAGMA foreign_keys permaneceu {fk_estado} após OFF",
            mig.nome
        )));
    }
    #[cfg(test)]
    let mut sonda_fk_off = SondaJanelaFkOff::nova(&TESTE_CANCELAMENTOS_FK_OFF_048);

    let res: Result<(), Recusa> = async {
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} falhou ao iniciar transação: {e}",
                    mig.nome
                ))
            })?;

        let aplicacao: Result<(), Recusa> = async {
            let conn: &mut SqliteConnection = &mut tx;
            // (a) Cria todas as tabelas do §7.1 exceto `areas` e `areas_membros`, sem índices/gatilhos/visões.
            let ddl_pre = extrair_tabelas_c3_sem_areas(mig.sql);
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(&ddl_pre))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} passo (a) falhou: {e}",
                        mig.nome
                    ))
                })?;

            // Leitura completa dos dados da 048 para validação fail-closed (`C3-40.5(f)`).
            let rows_pi = sqlx::query(
                "SELECT pessoa_casca, email, usuario, atualizado_em FROM pessoa_identidades ORDER BY pessoa_casca",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler pessoa_identidades: {e}")))?;

            let rows_membros = sqlx::query(
                "SELECT area_id, pessoa, papel_area, adicionado_em FROM areas_membros ORDER BY area_id, pessoa",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler areas_membros: {e}")))?;

            let rows_areas = sqlx::query(
                "SELECT id, nome, descricao, caminho, cor, arquivada, arquivada_em, etag, criada_em, atualizada_em FROM areas ORDER BY id",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler areas: {e}")))?;

            let mut erros: Vec<String> = Vec::new();
            let mut contas_por_pessoa: BTreeMap<String, ContaMigrada048> = BTreeMap::new();
            let mut emails_usados: BTreeMap<String, String> = BTreeMap::new();

            // (b) Valida `pessoa_identidades`.
            for r in &rows_pi {
                let pessoa_casca: String = r
                    .try_get("pessoa_casca")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let email_raw: String = r
                    .try_get("email")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let usuario: String = r
                    .try_get("usuario")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let atualizado_em: i64 = r
                    .try_get("atualizado_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                if let Err(msg) = validar_pessoa_048(&pessoa_casca) {
                    erros.push(format!("pessoa_identidades({pessoa_casca:?}): {msg}"));
                    continue;
                }
                let email_low = email_raw.trim().to_lowercase();
                if let Err(msg) = validar_email_048(&email_low) {
                    erros.push(format!("pessoa_identidades({pessoa_casca:?}): {msg}"));
                    continue;
                }
                if let Some(dono_ant) = emails_usados.get(&email_low) {
                    erros.push(format!(
                        "pessoa_identidades({pessoa_casca:?}): e-mail duplicado {email_low:?} (já usado por {dono_ant:?})"
                    ));
                    continue;
                }
                emails_usados.insert(email_low.clone(), pessoa_casca.clone());
                let nome: String = pessoa_casca.chars().take(120).collect();
                let u_conf = usuario.trim();
                contas_por_pessoa.insert(
                    pessoa_casca.clone(),
                    ContaMigrada048 {
                        pessoa: pessoa_casca,
                        email: email_low,
                        nome,
                        criado_em: normalizar_segundos_048(atualizado_em),
                        usuario_confirmado: if u_conf.is_empty() {
                            None
                        } else {
                            Some(u_conf.to_owned())
                        },
                    },
                );
            }

            // (c) + (e) Valida `areas_membros` e deriva contas provisórias para membros sem conta.
            let mut min_adicionado_por_membro: BTreeMap<String, i64> = BTreeMap::new();
            let mut membros_validos: Vec<MembroMigrado048> = Vec::with_capacity(rows_membros.len());
            for r in &rows_membros {
                let area_id: String = r
                    .try_get("area_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let pessoa: String = r
                    .try_get("pessoa")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let papel_area: String = r
                    .try_get("papel_area")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let adicionado_em: i64 = r
                    .try_get("adicionado_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                if let Err(msg) = validar_pessoa_048(&pessoa) {
                    erros.push(format!("areas_membros({area_id:?}, {pessoa:?}): {msg}"));
                }
                if !matches!(
                    papel_area.as_str(),
                    "administrador" | "operador" | "somente_leitura"
                ) {
                    erros.push(format!(
                        "areas_membros({area_id:?}, {pessoa:?}): papel_area fora da lista fechada: {papel_area:?}"
                    ));
                }
                let ts_s = normalizar_segundos_048(adicionado_em);
                min_adicionado_por_membro
                    .entry(pessoa.clone())
                    .and_modify(|cur| {
                        if ts_s < *cur {
                            *cur = ts_s;
                        }
                    })
                    .or_insert(ts_s);
                membros_validos.push(MembroMigrado048 {
                    area_id,
                    pessoa,
                    papel_area,
                    adicionado_em: ts_s,
                });
            }

            for (pessoa, min_ts) in min_adicionado_por_membro {
                if contas_por_pessoa.contains_key(&pessoa) {
                    continue;
                }
                if validar_pessoa_048(&pessoa).is_err() {
                    continue;
                }
                let email = if pessoa.find('@').is_some_and(|i| i >= 1) {
                    pessoa.clone()
                } else {
                    format!("{pessoa}@local.invalid")
                };
                if let Err(msg) = validar_email_048(&email) {
                    erros.push(format!("areas_membros({pessoa:?}): {msg}"));
                    continue;
                }
                if let Some(dono_ant) = emails_usados.get(&email) {
                    erros.push(format!(
                        "areas_membros({pessoa:?}): e-mail {email:?} colide com conta já existente {dono_ant:?}"
                    ));
                    continue;
                }
                emails_usados.insert(email.clone(), pessoa.clone());
                let nome: String = pessoa.chars().take(120).collect();
                contas_por_pessoa.insert(
                    pessoa.clone(),
                    ContaMigrada048 {
                        pessoa,
                        email,
                        nome,
                        criado_em: min_ts,
                        usuario_confirmado: None,
                    },
                );
            }

            // (d) Valida `areas` e resolve `raiz_rel` contra `raiz_areas`.
            let raiz_real_res = if rows_areas.is_empty() {
                Ok(raiz_areas.to_path_buf())
            } else {
                resolver_caminho_real(raiz_areas)
            };
            let mut areas_validas: Vec<AreaMigrada048> = Vec::with_capacity(rows_areas.len());
            let mut ids_areas: BTreeSet<String> = BTreeSet::new();
            let mut raizes_usadas: BTreeMap<String, String> = BTreeMap::new();

            for r in &rows_areas {
                let id: String = r
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let nome: String = r
                    .try_get("nome")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let descricao: String = r
                    .try_get("descricao")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let caminho: String = r
                    .try_get("caminho")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let cor_raw: String = r
                    .try_get("cor")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let arquivada: i64 = r
                    .try_get("arquivada")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let arquivada_em: Option<i64> = r
                    .try_get("arquivada_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let etag: String = r
                    .try_get("etag")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let criada_em: i64 = r
                    .try_get("criada_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let atualizada_em: i64 = r
                    .try_get("atualizada_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                if id.is_empty()
                    || id.len() > 63
                    || id != id.to_lowercase()
                    || id.contains('/')
                    || id.contains("..")
                {
                    erros.push(format!("areas({id:?}): id inválido para CHECK §7.1"));
                }
                if nome.is_empty() || nome.len() > 80 {
                    erros.push(format!("areas({id:?}): nome inválido ({} chars)", nome.len()));
                }
                if descricao.len() > 500 {
                    erros.push(format!(
                        "areas({id:?}): descricao excede 500 caracteres ({})",
                        descricao.len()
                    ));
                }
                if arquivada != 0 && arquivada != 1 {
                    erros.push(format!("areas({id:?}): arquivada inválida ({arquivada})"));
                }
                let cor = match mapear_cor_048(&cor_raw) {
                    Some(c) => c,
                    None => {
                        erros.push(format!(
                            "areas({id:?}): cor fora do §7.1 e do mapa fechado: {cor_raw:?}"
                        ));
                        "neutro"
                    }
                };
                let raiz_rel = match &raiz_real_res {
                    Ok(rr) => match calcular_raiz_rel_048(rr, &caminho) {
                        Ok(rel) => {
                            if let Some(outra) = raizes_usadas.get(&rel) {
                                erros.push(format!(
                                    "areas({id:?}): raiz_rel duplicada {rel:?} (já usada por {outra:?})"
                                ));
                            } else {
                                raizes_usadas.insert(rel.clone(), id.clone());
                            }
                            rel
                        }
                        Err(msg) => {
                            erros.push(format!("areas({id:?}): {msg}"));
                            String::new()
                        }
                    },
                    Err(msg) => {
                        erros.push(format!("areas({id:?}): raiz das áreas inválida: {msg}"));
                        String::new()
                    }
                };
                ids_areas.insert(id.clone());
                areas_validas.push(AreaMigrada048 {
                    id,
                    nome,
                    raiz_rel,
                    arquivada,
                    criado_em: normalizar_segundos_048(criada_em),
                    atualizado_em: normalizar_segundos_048(atualizada_em),
                    descricao,
                    cor,
                    arquivada_em: arquivada_em.map(normalizar_segundos_048),
                    etag,
                });
            }

            // Verifica se algum membro aponta para área inexistente.
            for m in &membros_validos {
                if !ids_areas.contains(&m.area_id) {
                    erros.push(format!(
                        "areas_membros({:?}, {:?}): area_id inexistente em areas",
                        m.area_id, m.pessoa
                    ));
                }
            }

            if !erros.is_empty() {
                return Err(Recusa::conflito(format!(
                    "migracao.areas_048_incompativel: {}",
                    erros.join("; ")
                )));
            }

            // (b) + (c) Grava `auth_contas` provisórias (`convite_pendente`, sem senha)
            // e atualiza `pessoas.usuario` somente por UPDATE quando confirmado.
            for c in contas_por_pessoa.values() {
                sqlx::query(
                    "INSERT INTO auth_contas \
                     (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, 'usuario', 'completo', 'convite_pendente', 'local', NULL, ?4, ?4)",
                )
                .bind(&c.pessoa)
                .bind(&c.email)
                .bind(&c.nome)
                .bind(c.criado_em)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::conflito(format!(
                        "migracao.areas_048_incompativel: auth_contas({:?}): {e}",
                        c.pessoa
                    ))
                })?;

                if let Some(ref usuario) = c.usuario_confirmado {
                    sqlx::query(
                        "UPDATE pessoas SET usuario = ?1 \
                         WHERE lower(email) = lower(?2) AND (usuario IS NULL OR trim(usuario) = '')",
                    )
                    .bind(usuario)
                    .bind(&c.email)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!(
                            "atualizar pessoas.usuario para {:?}: {e}",
                            c.email
                        ))
                    })?;
                }
            }

            // (d) Cria `areas_nova` com o DDL exato do §7.1 e copia as linhas.
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_AREAS_NOVA_C3))
                .await
                .map_err(|e| Recusa::erro_interno(format!("criar areas_nova: {e}")))?;

            for a in &areas_validas {
                sqlx::query(
                    "INSERT INTO areas_nova \
                     (id, nome, raiz_rel, arquivada, criado_em, atualizado_em, \
                      descricao, cor, grupo_so, politica_acesso, dono_pessoa, cota_bytes, \
                      arquivada_em, arquivada_por, etag) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', 'lista', NULL, NULL, ?9, NULL, ?10)",
                )
                .bind(&a.id)
                .bind(&a.nome)
                .bind(&a.raiz_rel)
                .bind(a.arquivada)
                .bind(a.criado_em)
                .bind(a.atualizado_em)
                .bind(&a.descricao)
                .bind(a.cor)
                .bind(a.arquivada_em)
                .bind(&a.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::conflito(format!(
                        "migracao.areas_048_incompativel: areas({:?}): {e}",
                        a.id
                    ))
                })?;
            }

            // (e) Cria `areas_membros_nova` com o DDL exato do §7.1 e copia as linhas.
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_AREAS_MEMBROS_NOVA_C3))
                .await
                .map_err(|e| Recusa::erro_interno(format!("criar areas_membros_nova: {e}")))?;

            for m in &membros_validos {
                sqlx::query(
                    "INSERT INTO areas_membros_nova \
                     (area_id, pessoa, papel_area, adicionado_por, adicionado_em, notificacoes_ativas) \
                     VALUES (?1, ?2, ?3, 'migracao', ?4, 1)",
                )
                .bind(&m.area_id)
                .bind(&m.pessoa)
                .bind(&m.papel_area)
                .bind(m.adicionado_em)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::conflito(format!(
                        "migracao.areas_048_incompativel: areas_membros({:?}, {:?}): {e}",
                        m.area_id, m.pessoa
                    ))
                })?;
            }

            // (g) Troca atômica e aplicação completa do §7.1 + N2c-0 (índices, gatilhos, visões).
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(
                "DROP TABLE areas_membros;
                 DROP TABLE areas;
                 DROP TABLE pessoa_identidades;
                 ALTER TABLE areas_nova RENAME TO areas;
                 ALTER TABLE areas_membros_nova RENAME TO areas_membros;",
            ))
            .await
            .map_err(|e| Recusa::erro_interno(format!("migração {} troca 048 falhou: {e}", mig.nome)))?;

            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(mig.sql))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} passo (g) falhou: {e}",
                        mig.nome
                    ))
                })?;

            let fk_errs = sqlx::Executor::fetch_all(&mut *conn, sqlx::raw_sql("PRAGMA foreign_key_check"))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} foreign_key_check falhou: {e}",
                        mig.nome
                    ))
                })?;
            if !fk_errs.is_empty() {
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou em foreign_key_check ({} violações)",
                    mig.nome,
                    fk_errs.len()
                )));
            }
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(&mut *conn)
                .await
                .and_then(|r| r.try_get(0))
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} integrity_check falhou: {e}",
                        mig.nome
                    ))
                })?;
            if ic != "ok" {
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou em integrity_check: {ic}",
                    mig.nome
                )));
            }
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} user_version falhou: {e}",
                        mig.nome
                    ))
                })?;
            Ok(())
        }
        .await;

        match aplicacao {
            Ok(()) => tx.commit().await.map_err(|e| {
                Recusa::erro_interno(format!("migração {} COMMIT falhou: {e}", mig.nome))
            }),
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }
    .await;

    // Restaura PRAGMA foreign_keys = ON em todo caminho (COMMIT e ROLLBACK) e confirma estado = 1.
    let reativar =
        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON")).await;
    #[cfg(test)]
    if reativar.is_ok() {
        sonda_fk_off.desarmar();
    }
    res?;
    reativar.map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {} falhou ao religar foreign_keys: {e}",
            mig.nome
        ))
    })?;
    let fk_final: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao confirmar PRAGMA foreign_keys = ON: {e}",
                mig.nome
            ))
        })?;
    if fk_final != 1 {
        return Err(Recusa::erro_interno(format!(
            "migração {}: PRAGMA foreign_keys permaneceu {fk_final} após reativação",
            mig.nome
        )));
    }
    Ok(())
}

/// Reconstrução em 12 passos (`C8-26.4` / `CADERNO-6` v1.5 `EP12-05`) de
/// `agenda_esperas_limite` v1.4 -> v1.5, incluindo `DROP`/`CREATE` do gatilho externo
/// `trg_auth_contas_rebaixamento_so_apps_agenda` antes de `DROP TABLE`/`RENAME`.
async fn reconstruir_agenda_esperas_limite_c8_26_4(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    let existentes = tabelas_existentes(&mut *conn).await?;
    let recriar_trg_externo = existentes.contains("agenda_itens")
        && existentes.contains("agenda_leases")
        && existentes.contains("agenda_esperas_no");

    sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = OFF"))
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao suspender foreign_keys: {e}",
                mig.nome
            ))
        })?;
    let fk_estado: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao verificar PRAGMA foreign_keys: {e}",
                mig.nome
            ))
        })?;
    if fk_estado != 0 {
        let _ =
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON")).await;
        return Err(Recusa::erro_interno(format!(
            "migração {}: PRAGMA foreign_keys permaneceu {fk_estado} após OFF",
            mig.nome
        )));
    }
    #[cfg(test)]
    let mut sonda_fk_off = SondaJanelaFkOff::nova(&TESTE_CANCELAMENTOS_FK_OFF_050);

    let res: Result<(), Recusa> = async {
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} falhou ao iniciar reconstrução C8-26.4: {e}",
                    mig.nome
                ))
            })?;

        let aplicacao: Result<(), Recusa> = async {
            let conn: &mut SqliteConnection = &mut tx;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("DROP TRIGGER IF EXISTS trg_auth_contas_rebaixamento_so_apps_agenda"))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} C8-26.4 passo 3 falhou: {e}",
                        mig.nome
                    ))
                })?;

            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_AGENDA_ESPERAS_LIMITE_NOVA_V15))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} C8-26.4 passo 4 falhou: {e}",
                        mig.nome
                    ))
                })?;

            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(
                "INSERT INTO agenda_esperas_limite_nova \
                 (id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
                  modelo, volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, \
                  ultimo_disparo_em, criado_em, atualizado_em, cancelado_em) \
                 SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
                        NULL, volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, \
                        ultimo_disparo_em, criado_em, atualizado_em, cancelado_em \
                   FROM agenda_esperas_limite",
            ))
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("migração {} C8-26.4 passo 5 falhou: {e}", mig.nome))
            })?;

            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(
                "DROP TABLE agenda_esperas_limite; \
                 ALTER TABLE agenda_esperas_limite_nova RENAME TO agenda_esperas_limite;",
            ))
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} C8-26.4 passos 6-7 falharam: {e}",
                    mig.nome
                ))
            })?;

            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_POS_RECONSTRUCAO_ESPERAS_LIMITE))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} C8-26.4 passos 8-9 falharam: {e}",
                        mig.nome
                    ))
                })?;

            if recriar_trg_externo {
                sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_TRG_SO_APPS_AGENDA))
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!(
                            "migração {} C8-26.4 passo 10 falhou: {e}",
                            mig.nome
                        ))
                    })?;
            }

            let fk_errs = sqlx::Executor::fetch_all(&mut *conn, sqlx::raw_sql("PRAGMA foreign_key_check"))
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} C8-26.4 foreign_key_check falhou: {e}",
                        mig.nome
                    ))
                })?;
            if !fk_errs.is_empty() {
                return Err(Recusa::erro_interno(format!(
                    "migração {} C8-26.4 falhou em foreign_key_check ({} violações)",
                    mig.nome,
                    fk_errs.len()
                )));
            }
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(&mut *conn)
                .await
                .and_then(|r| r.try_get(0))
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} C8-26.4 integrity_check falhou: {e}",
                        mig.nome
                    ))
                })?;
            if ic != "ok" {
                return Err(Recusa::erro_interno(format!(
                    "migração {} C8-26.4 falhou em integrity_check: {ic}",
                    mig.nome
                )));
            }
            Ok(())
        }
        .await;

        match aplicacao {
            Ok(()) => tx.commit().await.map_err(|e| {
                Recusa::erro_interno(format!("migração {} C8-26.4 COMMIT falhou: {e}", mig.nome))
            }),
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }
    .await;

    let reativar_fk =
        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON")).await;
    #[cfg(test)]
    if reativar_fk.is_ok() {
        sonda_fk_off.desarmar();
    }
    let reativar_rec =
        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA recursive_triggers = ON")).await;
    res?;
    reativar_fk.map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {} falhou ao religar foreign_keys: {e}",
            mig.nome
        ))
    })?;
    reativar_rec.map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {} falhou ao religar recursive_triggers: {e}",
            mig.nome
        ))
    })?;
    let fk_final: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao confirmar PRAGMA foreign_keys = ON: {e}",
                mig.nome
            ))
        })?;
    if fk_final != 1 {
        return Err(Recusa::erro_interno(format!(
            "migração {}: PRAGMA foreign_keys permaneceu {fk_final} após reativação C8-26.4",
            mig.nome
        )));
    }
    Ok(())
}

/// Guarda de linhas órfãs (`C10-33.2` / `C6-29.2` / `TC10-37`):
/// executada ANTES de qualquer escrita da migração `050` (inclusive antes do rebuild `C8-26.4`)
/// para garantir que o banco aborte sem gravar nada caso haja linha em `agentes_cotas_estado`
/// sem conta correspondente em `agentes_contas`.
pub(crate) async fn verificar_orfas_agentes_cotas_estado(
    conn: &mut SqliteConnection,
    mig_nome: &str,
) -> Result<(), Recusa> {
    let tem_cotas: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'agentes_cotas_estado'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {mig_nome} falhou ao inspecionar agentes_cotas_estado: {e}"
        ))
    })?;
    if tem_cotas.is_none() {
        return Ok(());
    }
    let tem_contas: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'agentes_contas'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {mig_nome} falhou ao inspecionar agentes_contas: {e}"
        ))
    })?;
    let sql_orfas = if tem_contas.is_some() {
        "SELECT c.id, c.escopo_conta, COALESCE(c.dono_pessoa, '') AS dono, \
                c.provedor, c.conta_id, c.grupo_cota \
           FROM agentes_cotas_estado c \
          WHERE NOT EXISTS ( \
              SELECT 1 FROM agentes_contas a \
               WHERE a.conta_id = c.conta_id \
                 AND a.provedor = c.provedor \
                 AND a.escopo_conta = c.escopo_conta \
                 AND a.dono_pessoa IS c.dono_pessoa \
          ) \
          ORDER BY c.id ASC"
    } else {
        "SELECT c.id, c.escopo_conta, COALESCE(c.dono_pessoa, '') AS dono, \
                c.provedor, c.conta_id, c.grupo_cota \
           FROM agentes_cotas_estado c \
          ORDER BY c.id ASC"
    };
    let orfas = sqlx::query(sql_orfas)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {mig_nome} falhou ao verificar órfãs em agentes_cotas_estado: {e}"
            ))
        })?;
    if !orfas.is_empty() {
        let mut lista = Vec::with_capacity(orfas.len());
        for r in &orfas {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let escopo: String = r
                .try_get("escopo_conta")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let dono: String = r
                .try_get("dono")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let prov: String = r
                .try_get("provedor")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let cid: String = r
                .try_get("conta_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let grupo: String = r
                .try_get("grupo_cota")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            lista.push(format!(
                "id={id} ({escopo}, dono={dono:?}, provedor={prov}, conta_id={cid}, grupo={grupo})"
            ));
        }
        return Err(Recusa::conflito(format!(
            "migracao.cotas_orfas: {} linha(s) órfã(s) em agentes_cotas_estado sem conta correspondente em agentes_contas (nenhuma linha foi apagada): {}",
            lista.len(),
            lista.join("; ")
        )));
    }
    Ok(())
}

/// Reconstrói `cofres_externos` na migração 114 para incluir `'lastpass'` e `'bitwarden'`
/// no `CHECK` de `provedor`, preservando FKs em `cofres_acessos` e `chaves_cofre`.
async fn aplicar_migracao_114(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    let ddl_cofres: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cofres_externos'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {} falhou ao inspecionar cofres_externos: {e}",
            mig.nome
        ))
    })?;

    let precisa_rebuild = ddl_cofres
        .as_deref()
        .is_some_and(|ddl| !ddl.contains("'bitwarden'"));

    if precisa_rebuild {
        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = OFF"))
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} falhou ao suspender foreign_keys: {e}",
                    mig.nome
                ))
            })?;
        let fk_estado: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} falhou ao verificar PRAGMA foreign_keys: {e}",
                    mig.nome
                ))
            })?;
        if fk_estado != 0 {
            let _ = sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON"))
                .await;
            return Err(Recusa::erro_interno(format!(
                "migração {}: PRAGMA foreign_keys permaneceu {fk_estado} após OFF",
                mig.nome
            )));
        }

        let res: Result<(), Recusa> = async {
            let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} falhou ao iniciar transação: {e}",
                        mig.nome
                    ))
                })?;

            let aplicacao: Result<(), Recusa> = async {
                let conn: &mut SqliteConnection = &mut tx;
                let tem_chaves_cofre = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'chaves_cofre'",
                )
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} inspecionar chaves_cofre falhou: {e}",
                        mig.nome
                    ))
                })?
                .flatten()
                .is_some();

                sqlx::Executor::execute(
                    &mut *conn,
                    sqlx::raw_sql(
                        "DROP TRIGGER IF EXISTS trg_chaves_coerencia_ins; \
                         DROP TRIGGER IF EXISTS trg_chaves_coerencia_upd; \
                         DROP TRIGGER IF EXISTS trg_cofres_limite_restritos; \
                         DROP TRIGGER IF EXISTS trg_cofres_limite_restritos_upd;",
                    ),
                )
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} remover gatilhos pré-rebuild falhou: {e}",
                        mig.nome
                    ))
                })?;

                sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(DDL_COFRES_EXTERNOS_NOVA_114))
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!(
                            "migração {} criar cofres_externos_nova falhou: {e}",
                            mig.nome
                        ))
                    })?;
                sqlx::Executor::execute(
                    &mut *conn,
                    sqlx::raw_sql(
                        "INSERT INTO cofres_externos_nova \
                         (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, \
                          estado, cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                          criado_por, criado_em, atualizado_em, etag) \
                         SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, \
                                estado, cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                                criado_por, criado_em, atualizado_em, etag \
                           FROM cofres_externos",
                    ),
                )
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} copiar cofres_externos falhou: {e}",
                        mig.nome
                    ))
                })?;
                sqlx::Executor::execute(
                    &mut *conn,
                    sqlx::raw_sql(
                        "DROP TABLE cofres_externos; \
                         ALTER TABLE cofres_externos_nova RENAME TO cofres_externos;",
                    ),
                )
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} trocar cofres_externos falhou: {e}",
                        mig.nome
                    ))
                })?;
                sqlx::Executor::execute(
                    &mut *conn,
                    sqlx::raw_sql(DDL_POS_RECONSTRUCAO_COFRES_114),
                )
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} recriar índices/gatilhos falhou: {e}",
                        mig.nome
                    ))
                })?;

                if tem_chaves_cofre {
                    sqlx::Executor::execute(
                        &mut *conn,
                        sqlx::raw_sql(DDL_TRG_CHAVES_COERENCIA_114),
                    )
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!(
                            "migração {} recriar gatilhos chaves_cofre falhou: {e}",
                            mig.nome
                        ))
                    })?;
                }

                let fk_errs =
                    sqlx::Executor::fetch_all(&mut *conn, sqlx::raw_sql("PRAGMA foreign_key_check"))
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!(
                                "migração {} foreign_key_check falhou: {e}",
                                mig.nome
                            ))
                        })?;
                if !fk_errs.is_empty() {
                    return Err(Recusa::erro_interno(format!(
                        "migração {} falhou em foreign_key_check ({} violações)",
                        mig.nome,
                        fk_errs.len()
                    )));
                }
                let ic: String = sqlx::query("PRAGMA integrity_check")
                    .fetch_one(&mut *conn)
                    .await
                    .and_then(|r| r.try_get(0))
                    .map_err(|e| {
                        Recusa::erro_interno(format!(
                            "migração {} integrity_check falhou: {e}",
                            mig.nome
                        ))
                    })?;
                if ic != "ok" {
                    return Err(Recusa::erro_interno(format!(
                        "migração {} falhou em integrity_check: {ic}",
                        mig.nome
                    )));
                }
                sqlx::Executor::execute(
                    &mut *conn,
                    sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
                )
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "migração {} user_version falhou: {e}",
                        mig.nome
                    ))
                })?;
                Ok(())
            }
            .await;

            match aplicacao {
                Ok(()) => tx.commit().await.map_err(|e| {
                    Recusa::erro_interno(format!("migração {} COMMIT falhou: {e}", mig.nome))
                }),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
        .await;

        let reativar_fk =
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA foreign_keys = ON")).await;
        res?;
        reativar_fk.map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao religar foreign_keys: {e}",
                mig.nome
            ))
        })?;
        return Ok(());
    }

    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao iniciar transação: {e}",
                mig.nome
            ))
        })?;
    sqlx::Executor::execute(
        &mut *tx,
        sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
    )
    .await
    .map_err(|e| Recusa::erro_interno(format!("migração {} user_version falhou: {e}", mig.nome)))?;
    tx.commit()
        .await
        .map_err(|e| Recusa::erro_interno(format!("migração {} COMMIT falhou: {e}", mig.nome)))
}

/// Tabelas da 050 com `CHECK (provedor IN (...))` dos provedores de agentes.
const TABELAS_PROVEDOR_AGENTE_116: &[&str] = &[
    "agentes_contas",
    "agentes_provedores_nos",
    "agentes_contas_regras",
    "agentes_contas_padrao",
    "agentes_contas_conversas",
    "agentes_contas_logins",
    "agentes_consumo_diario",
];
const CHECK_PROVEDOR_ANTES_116: &str =
    "provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')";
const CHECK_PROVEDOR_DEPOIS_116: &str =
    "provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini', 'deepseek')";

/// Migração 116: o `CHECK (provedor IN (...))` das sete tabelas de contas de agentes da 050 passa a
/// aceitar `'deepseek'`. Só afrouxa o CHECK (toda linha que existe continua válida), então troca o
/// texto dele em `sqlite_schema` pelo procedimento documentado pelo SQLite (ALTER TABLE, "Making
/// Other Kinds Of Table Schema Changes"), em vez de reconstruir as tabelas e os gatilhos, índices,
/// visões e chaves estrangeiras que dependem delas. Tudo numa transação: `writable_schema` liga,
/// o texto muda, `schema_version` sobe (as outras conexões releem o esquema), `writable_schema`
/// desliga e o `integrity_check` confirma antes do COMMIT. Idempotente: tabela que já tem
/// `'deepseek'` fica como está; tabela ausente ou com CHECK diferente do esperado recusa a migração.
///
/// O arquivo `116-agentes-provedor-deepseek.sql` traz a mesma troca de texto, e é ele que o banco
/// rascunho da guarda de forma executa (`rascunho_ate`/`objetos_da_migracao` rodam só o SQL de cada
/// migração): sem isso a forma final oficial ficaria com o CHECK antigo e um banco já migrado, de
/// `user_version` rebaixado, seria recusado como forma divergente quando a 113 fosse reavaliada.
/// Aqui, em banco real, o SQL do arquivo não roda: esta função confere antes, sobe o
/// `schema_version` e confere depois. O teste `sql_da_116_diz_o_mesmo_que_o_executor` amarra os dois.
async fn aplicar_migracao_116(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    let falha = |passo: &str, e: &dyn std::fmt::Display| {
        Recusa::erro_interno(format!("migração {} {passo} falhou: {e}", mig.nome))
    };
    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| falha("iniciar transação", &e))?;

    let aplicacao: Result<(), Recusa> = async {
        let conn: &mut SqliteConnection = &mut tx;
        let mut pendentes: Vec<&str> = Vec::new();
        for tabela in TABELAS_PROVEDOR_AGENTE_116 {
            let ddl: Option<String> = sqlx::query_scalar(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            )
            .bind(tabela)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| falha(&format!("inspecionar {tabela}"), &e))?;
            match ddl {
                Some(d) if d.contains(CHECK_PROVEDOR_DEPOIS_116) => {}
                Some(d) if d.contains(CHECK_PROVEDOR_ANTES_116) => pendentes.push(tabela),
                Some(_) => {
                    return Err(Recusa::erro_interno(format!(
                        "migração {}: {tabela} sem o CHECK de provedor esperado da 050",
                        mig.nome
                    )));
                }
                None => {
                    return Err(Recusa::erro_interno(format!(
                        "migração {}: tabela {tabela} ausente",
                        mig.nome
                    )));
                }
            }
        }

        if !pendentes.is_empty() {
            let versao_esquema: i64 = sqlx::query_scalar("PRAGMA schema_version")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| falha("ler schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = ON"))
                .await
                .map_err(|e| falha("ligar writable_schema", &e))?;
            for tabela in &pendentes {
                let r = sqlx::query(
                    "UPDATE sqlite_master SET sql = replace(sql, ?1, ?2) \
                     WHERE type = 'table' AND name = ?3",
                )
                .bind(CHECK_PROVEDOR_ANTES_116)
                .bind(CHECK_PROVEDOR_DEPOIS_116)
                .bind(tabela)
                .execute(&mut *conn)
                .await
                .map_err(|e| falha(&format!("trocar o CHECK de {tabela}"), &e))?;
                if r.rows_affected() != 1 {
                    return Err(Recusa::erro_interno(format!(
                        "migração {}: {tabela} mudou {} linhas do esquema (esperava 1)",
                        mig.nome,
                        r.rows_affected()
                    )));
                }
            }
            sqlx::Executor::execute(
                &mut *conn,
                sqlx::raw_sql(&format!("PRAGMA schema_version = {}", versao_esquema + 1)),
            )
            .await
            .map_err(|e| falha("subir schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = OFF"))
                .await
                .map_err(|e| falha("desligar writable_schema", &e))?;
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(&mut *conn)
                .await
                .and_then(|r| r.try_get(0))
                .map_err(|e| falha("integrity_check", &e))?;
            if ic != "ok" {
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou em integrity_check: {ic}",
                    mig.nome
                )));
            }
        }
        sqlx::Executor::execute(
            &mut *conn,
            sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
        )
        .await
        .map_err(|e| falha("gravar user_version", &e))?;
        Ok(())
    }
    .await;

    match aplicacao {
        Ok(()) => tx.commit().await.map_err(|e| falha("COMMIT", &e)),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

const CHECK_SUSPENSA_ANTES_120: &str = "'erro_aprovacao', 'area_arquivada', 'sem_acesso_area'";
const CHECK_SUSPENSA_DEPOIS_120: &str =
    "'erro_aprovacao', 'area_arquivada', 'freio', 'sem_acesso_area'";

/// Migração 120: aceita `suspensa_por = 'freio'` no `CHECK` de `agenda_itens`, seguindo o mesmo
/// procedimento `writable_schema` idempotente das migrações 116 e 119.
async fn aplicar_migracao_120(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    let falha = |passo: &str, e: &dyn std::fmt::Display| {
        Recusa::erro_interno(format!("migração {} {passo} falhou: {e}", mig.nome))
    };
    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| falha("iniciar transação", &e))?;

    let aplicacao: Result<(), Recusa> = async {
        let conn: &mut SqliteConnection = &mut tx;
        let ddl: Option<String> = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'agenda_itens'",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| falha("inspecionar agenda_itens", &e))?;

        let precisa = match ddl {
            Some(d) if d.contains(CHECK_SUSPENSA_DEPOIS_120) || d.contains("'freio'") => false,
            Some(d) if d.contains(CHECK_SUSPENSA_ANTES_120) => true,
            Some(_) => {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: agenda_itens sem o CHECK de suspensa_por esperado da 050",
                    mig.nome
                )));
            }
            None => {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: tabela agenda_itens ausente",
                    mig.nome
                )));
            }
        };

        if precisa {
            let versao_esquema: i64 = sqlx::query_scalar("PRAGMA schema_version")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| falha("ler schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = ON"))
                .await
                .map_err(|e| falha("ligar writable_schema", &e))?;
            let r = sqlx::query(
                "UPDATE sqlite_master SET sql = replace(sql, ?1, ?2) \
                 WHERE type = 'table' AND name = 'agenda_itens'",
            )
            .bind(CHECK_SUSPENSA_ANTES_120)
            .bind(CHECK_SUSPENSA_DEPOIS_120)
            .execute(&mut *conn)
            .await
            .map_err(|e| falha("trocar CHECK de agenda_itens", &e))?;
            if r.rows_affected() != 1 {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: agenda_itens mudou {} linhas do esquema (esperava 1)",
                    mig.nome,
                    r.rows_affected()
                )));
            }
            sqlx::Executor::execute(
                &mut *conn,
                sqlx::raw_sql(&format!("PRAGMA schema_version = {}", versao_esquema + 1)),
            )
            .await
            .map_err(|e| falha("subir schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = OFF"))
                .await
                .map_err(|e| falha("desligar writable_schema", &e))?;
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(&mut *conn)
                .await
                .and_then(|r| r.try_get(0))
                .map_err(|e| falha("integrity_check", &e))?;
            if ic != "ok" {
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou em integrity_check: {ic}",
                    mig.nome
                )));
            }
        }
        sqlx::Executor::execute(
            &mut *conn,
            sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
        )
        .await
        .map_err(|e| falha("gravar user_version", &e))?;
        Ok(())
    }
    .await;

    match aplicacao {
        Ok(()) => tx.commit().await.map_err(|e| falha("COMMIT", &e)),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

const CHECK_S24_TTL_ANTES_119: &str = "vence_em > criado_em AND vence_em <= criado_em + 600";
const CHECK_S24_TTL_DEPOIS_119: &str =
    "vence_em > criado_em AND vence_em <= criado_em + 315360000";

/// Migração 119: afrouxa o `CHECK` de `vence_em` em `servidores_ssh_pedidos_s24` (de 600 s para
/// 10 anos = `315360000` s), seguindo o mesmo procedimento `writable_schema` da 116.
async fn aplicar_migracao_119(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    let falha = |passo: &str, e: &dyn std::fmt::Display| {
        Recusa::erro_interno(format!("migração {} {passo} falhou: {e}", mig.nome))
    };
    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| falha("iniciar transação", &e))?;

    let aplicacao: Result<(), Recusa> = async {
        let conn: &mut SqliteConnection = &mut tx;
        let ddl: Option<String> = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'servidores_ssh_pedidos_s24'",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| falha("inspecionar servidores_ssh_pedidos_s24", &e))?;

        let precisa = match ddl {
            Some(d) if d.contains(CHECK_S24_TTL_DEPOIS_119) => false,
            Some(d) if d.contains(CHECK_S24_TTL_ANTES_119) => true,
            Some(_) => {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: servidores_ssh_pedidos_s24 sem o CHECK de TTL esperado da 055",
                    mig.nome
                )));
            }
            None => {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: tabela servidores_ssh_pedidos_s24 ausente",
                    mig.nome
                )));
            }
        };

        if precisa {
            let versao_esquema: i64 = sqlx::query_scalar("PRAGMA schema_version")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| falha("ler schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = ON"))
                .await
                .map_err(|e| falha("ligar writable_schema", &e))?;
            let r = sqlx::query(
                "UPDATE sqlite_master SET sql = replace(sql, ?1, ?2) \
                 WHERE type = 'table' AND name = 'servidores_ssh_pedidos_s24'",
            )
            .bind(CHECK_S24_TTL_ANTES_119)
            .bind(CHECK_S24_TTL_DEPOIS_119)
            .execute(&mut *conn)
            .await
            .map_err(|e| falha("trocar CHECK de servidores_ssh_pedidos_s24", &e))?;
            if r.rows_affected() != 1 {
                return Err(Recusa::erro_interno(format!(
                    "migração {}: servidores_ssh_pedidos_s24 mudou {} linhas do esquema (esperava 1)",
                    mig.nome,
                    r.rows_affected()
                )));
            }
            sqlx::Executor::execute(
                &mut *conn,
                sqlx::raw_sql(&format!("PRAGMA schema_version = {}", versao_esquema + 1)),
            )
            .await
            .map_err(|e| falha("subir schema_version", &e))?;
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = OFF"))
                .await
                .map_err(|e| falha("desligar writable_schema", &e))?;
            let ic: String = sqlx::query("PRAGMA integrity_check")
                .fetch_one(&mut *conn)
                .await
                .and_then(|r| r.try_get(0))
                .map_err(|e| falha("integrity_check", &e))?;
            if ic != "ok" {
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou em integrity_check: {ic}",
                    mig.nome
                )));
            }
        }
        sqlx::Executor::execute(
            &mut *conn,
            sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
        )
        .await
        .map_err(|e| falha("gravar user_version", &e))?;
        Ok(())
    }
    .await;

    match aplicacao {
        Ok(()) => tx.commit().await.map_err(|e| falha("COMMIT", &e)),
        Err(e) => {
            let _ = tx.rollback().await;
            let _ = sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("PRAGMA writable_schema = OFF"))
                .await;
            Err(e)
        }
    }
}

/// Aplica a migração `050-agentes-contas-e-limites.sql` com:
/// - guarda pré-escrita de linhas órfãs (`TC10-37` / `C10-33.2` / `C6-29.2`) ANTES de qualquer `COMMIT`;
/// - guarda `C8-26.4` (12 passos) caso `agenda_esperas_limite` pré-exista sem `'limitado_modelo'`/`modelo`;
/// - guarda idempotente `PRAGMA table_info(agentes_cotas_estado)` para as 4 colunas v1.5 (`EP12-05`).
pub(crate) async fn aplicar_migracao_050(
    conn: &mut SqliteConnection,
    mig: &MigracaoSql<'_>,
) -> Result<(), Recusa> {
    // (0) Guarda de órfãos ANTES de qualquer escrita (inclusive antes do rebuild C8-26.4).
    verificar_orfas_agentes_cotas_estado(&mut *conn, mig.nome).await?;

    // (a) Verifica se `agenda_esperas_limite` pré-existe em formato v1.4 (sem `'limitado_modelo'` ou sem coluna `modelo`).
    let ddl_esperas: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'agenda_esperas_limite'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!(
            "migração {} falhou ao inspecionar agenda_esperas_limite: {e}",
            mig.nome
        ))
    })?;
    if let Some(ddl) = ddl_esperas {
        let cols_esp = colunas_tabela(&mut *conn, "agenda_esperas_limite").await?;
        if !ddl.contains("'limitado_modelo'") || !cols_esp.contains("modelo") {
            reconstruir_agenda_esperas_limite_c8_26_4(&mut *conn, mig).await?;
        }
    }

    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou ao iniciar transação: {e}",
                mig.nome
            ))
        })?;

    let aplicacao: Result<(), Recusa> = async {
        let conn: &mut SqliteConnection = &mut tx;
        // (b) Guarda idempotente por PRAGMA table_info para as 4 colunas v1.5 em `agentes_cotas_estado`.
        let cols_cotas = colunas_tabela(&mut *conn, "agentes_cotas_estado").await?;
        if !cols_cotas.is_empty() {
            const COLUNAS_V15: &[(&str, &str)] = &[
                (
                    "fonte_ultima_marca",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN fonte_ultima_marca TEXT NOT NULL DEFAULT 'erro_turno' CHECK (fonte_ultima_marca IN ('erro_turno', 'leitura_uso'))",
                ),
                (
                    "marca_erro_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN marca_erro_em INTEGER",
                ),
                (
                    "medido_5h_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN medido_5h_em INTEGER",
                ),
                (
                    "medido_semanal_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN medido_semanal_em INTEGER",
                ),
            ];
            for (col, alter_sql) in COLUNAS_V15 {
                if !cols_cotas.contains(*col) {
                    sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(alter_sql))
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!(
                                "migração {} falhou ao adicionar coluna agentes_cotas_estado.{col}: {e}",
                                mig.nome
                            ))
                        })?;
                }
            }
        }

        // (c) Separa Parte 1..3 (pré-requisito + §7.1.B + semente) da Parte 4 (§6.1.C pós-órfãs).
        let (parte_1, parte_2) = match mig.sql.split_once(MARCADOR_SECAO_6_1_C) {
            Some((a, b)) => (a, Some(b)),
            None => (mig.sql, None),
        };
        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(parte_1)).await.map_err(|e| {
            Recusa::erro_interno(format!("migração {} parte 1 falhou: {e}", mig.nome))
        })?;

        // (d) Revalida guarda de linhas órfãs dentro da transação antes de aplicar §6.1.C.
        verificar_orfas_agentes_cotas_estado(&mut *conn, mig.nome).await?;

        // (e) Aplica §6.1.C (4 gatilhos EP10-13 + agentes_modelos_restricoes EP12-05).
        if let Some(p2) = parte_2 {
            sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(p2)).await.map_err(|e| {
                Recusa::erro_interno(format!("migração {} seção 6.1.C falhou: {e}", mig.nome))
            })?;
        }

        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)))
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} user_version falhou: {e}",
                    mig.nome
                ))
            })?;
        Ok(())
    }
    .await;

    match aplicacao {
        Ok(()) => tx
            .commit()
            .await
            .map_err(|e| Recusa::erro_interno(format!("migração {} COMMIT falhou: {e}", mig.nome))),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

async fn aplicar_migracoes_lista(
    conn: &mut SqliteConnection,
    arquivo: &str,
    todas: &[MigracaoSql<'_>],
    raiz_areas: Option<&Path>,
) -> Result<Vec<InfoSnapshot>, Recusa> {
    let atual = ler_user_version(&mut *conn).await?;
    let mut pendentes: Vec<&MigracaoSql<'_>> = todas.iter().filter(|m| m.versao > atual).collect();
    pendentes.sort_by_key(|m| m.versao);
    if pendentes.is_empty() {
        return Ok(Vec::new());
    }

    // Guarda fail-closed C3-40.1 / C3-40.5 antes de qualquer escrita (inclusive antes do snapshot
    // e antes da 048): se a 049 está pendente e `areas` ou `areas_membros` já existe em estado
    // incompatível (incluindo `user_version < 48` com tabelas da 048 já presentes), aborta sem gravar nada.
    if pendentes.iter().any(|m| m.versao == VERSAO_MIGRACAO_049)
        && let EstadoAreasPre049::Incompleta(msg) =
            inspecionar_areas_pre_049(&mut *conn, atual).await?
    {
        return Err(Recusa::conflito(msg));
    }

    // Guarda de forma das migrações consolidadas dos cadernos: objeto já presente em forma
    // divergente aborta antes do snapshot e de qualquer escrita.
    let mut adotadas = Vec::new();
    for mig in pendentes
        .iter()
        .filter(|m| crate::esquema::eh_migracao_consolidada_cadernos(m.nome))
    {
        if guardar_forma_migracao(&mut *conn, todas, mig, atual).await? == DecisaoForma::Adotar {
            adotadas.push(mig.versao);
        }
    }

    let mut snapshots = Vec::new();
    if arquivo != ":memory:"
        && atual > 0
        && let Some(ultima) = pendentes.last()
    {
        let snap =
            snapshot_antes_de_migrar(&mut *conn, Path::new(arquivo), atual, ultima.versao).await?;
        snapshots.push(snap);
    }

    let raiz_padrao = raiz_areas_padrao_para_arquivo(arquivo);
    let raiz_efetiva = raiz_areas.unwrap_or(raiz_padrao.as_path());

    for mig in pendentes {
        if mig.versao == VERSAO_MIGRACAO_049 {
            let uv_corrente = ler_user_version(&mut *conn).await?;
            let estado = inspecionar_areas_pre_049(&mut *conn, uv_corrente).await?;
            match estado {
                EstadoAreasPre049::Incompleta(msg) => {
                    return Err(Recusa::conflito(msg));
                }
                EstadoAreasPre049::Forma048Exata => {
                    reconstruir_048_em_codigo(&mut *conn, mig, raiz_efetiva).await?;
                    continue;
                }
                EstadoAreasPre049::Ausente | EstadoAreasPre049::CanonC3 => {
                    let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!(
                                "migração {} falhou ao iniciar transação: {e}",
                                mig.nome
                            ))
                        })?;
                    let aplicacao: Result<(), sqlx::Error> = async {
                        let conn: &mut SqliteConnection = &mut tx;
                        sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(mig.sql)).await?;
                        sqlx::Executor::execute(
                            &mut *conn,
                            sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
                        )
                        .await?;
                        Ok(())
                    }
                    .await;
                    match aplicacao {
                        Ok(()) => {
                            tx.commit().await.map_err(|e| {
                                Recusa::erro_interno(format!("migração {} falhou: {e}", mig.nome))
                            })?;
                        }
                        Err(e) => {
                            let _ = tx.rollback().await;
                            return Err(Recusa::erro_interno(format!(
                                "migração {} falhou: {e}",
                                mig.nome
                            )));
                        }
                    }
                    continue;
                }
            }
        }
        if mig.versao == VERSAO_MIGRACAO_050 {
            aplicar_migracao_050(&mut *conn, mig).await?;
            continue;
        }
        if mig.versao == VERSAO_MIGRACAO_114 {
            aplicar_migracao_114(&mut *conn, mig).await?;
            continue;
        }
        if mig.versao == VERSAO_MIGRACAO_116 {
            aplicar_migracao_116(&mut *conn, mig).await?;
            continue;
        }
        if mig.versao == VERSAO_MIGRACAO_119 {
            aplicar_migracao_119(&mut *conn, mig).await?;
            continue;
        }
        if mig.versao == VERSAO_MIGRACAO_121 {
            aplicar_migracao_120(&mut *conn, mig).await?;
            continue;
        }
        // Forma pós-migração já completa (guarda de forma): grava a versão e só a parte de dados
        // que a adoção pede (a de áreas põe a linha sem área na área padrão; as demais, nada).
        let sql_mig = if adotadas.contains(&mig.versao) {
            crate::esquema::sql_de_adocao(mig.nome)
        } else {
            mig.sql
        };

        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "migração {} falhou ao iniciar transação: {e}",
                    mig.nome
                ))
            })?;

        let aplicacao: Result<(), sqlx::Error> = async {
            let conn: &mut SqliteConnection = &mut tx;
            if !sql_mig.is_empty() {
                sqlx::Executor::execute(&mut *conn, sqlx::raw_sql(sql_mig)).await?;
            }
            sqlx::Executor::execute(
                &mut *conn,
                sqlx::raw_sql(&format!("PRAGMA user_version = {}", mig.versao)),
            )
            .await?;
            Ok(())
        }
        .await;

        match aplicacao {
            Ok(()) => {
                tx.commit().await.map_err(|e| {
                    Recusa::erro_interno(format!("migração {} falhou: {e}", mig.nome))
                })?;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(Recusa::erro_interno(format!(
                    "migração {} falhou: {e}",
                    mig.nome
                )));
            }
        }
    }

    Ok(snapshots)
}

/// Aplica as migrações pendentes de `todas` sem snapshot R7, para quem já tirou o snapshot da
/// operação maior (`migrar_legado_para_split`). Passa pelas mesmas guardas do executor canônico.
pub(crate) async fn aplicar_migracoes_pendentes_sem_snapshot(
    conn: &mut SqliteConnection,
    todas: &[MigracaoSql<'_>],
) -> Result<(), Recusa> {
    // `":memory:"` desliga o snapshot dentro de `aplicar_migracoes_lista`; a 049 já não está
    // pendente aqui, então a raiz das áreas não é usada.
    aplicar_migracoes_lista(conn, ":memory:", todas, None)
        .await
        .map(|_| ())
}

async fn migrar(
    conn: &mut SqliteConnection,
    arquivo: &str,
    dir_migracoes: &Path,
) -> Result<Vec<InfoSnapshot>, Recusa> {
    let arquivos = listar_migracoes(dir_migracoes)?;
    let mut carregadas: Vec<(u32, String, String)> = Vec::with_capacity(arquivos.len());
    for nome in arquivos {
        let ver = extrair_versao(&nome)?;
        let sql = fs::read_to_string(dir_migracoes.join(&nome)).map_err(|e| {
            Recusa::erro_interno(format!("falha ao ler arquivo de migração {nome}: {e}"))
        })?;
        carregadas.push((ver, nome, sql));
    }
    let refs: Vec<MigracaoSql<'_>> = carregadas
        .iter()
        .map(|(v, n, s)| MigracaoSql {
            versao: *v,
            nome: n.as_str(),
            sql: s.as_str(),
        })
        .collect();
    aplicar_migracoes_lista(&mut *conn, arquivo, &refs, None).await
}

async fn conectar_pool(arquivo: &str, max_conexoes: u32) -> Result<SqlitePool, Recusa> {
    let eh_memoria = arquivo == ":memory:";
    let connect_opts = if eh_memoria {
        SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(|e| Recusa::erro_interno(format!("URL SQLite em memória inválida: {e}")))?
            .busy_timeout(Duration::from_millis(15_000))
            .foreign_keys(true)
            .pragma("recursive_triggers", "ON")
    } else {
        let caminho = Path::new(arquivo);
        if let Some(pai) = caminho.parent()
            && !pai.as_os_str().is_empty()
        {
            fs::create_dir_all(pai).map_err(|e| {
                Recusa::erro_interno(format!(
                    "falha ao criar diretório do banco {}: {e}",
                    pai.display()
                ))
            })?;
        }
        SqliteConnectOptions::new()
            .filename(caminho)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(15_000))
            .foreign_keys(true)
            .pragma("recursive_triggers", "ON")
    };

    let max_con = if eh_memoria { 1 } else { max_conexoes.max(1) };
    SqlitePoolOptions::new()
        .max_connections(max_con)
        .after_release(|conn, _| {
            Box::pin(async move {
                if sqlx::Connection::is_in_transaction(conn) {
                    sqlx::Connection::ping(conn).await?;
                }
                Ok(!sqlx::Connection::is_in_transaction(conn))
            })
        })
        .connect_with(connect_opts)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir SQLite {arquivo}: {e}")))
}

async fn executar_migracoes_dir_em_pool(
    pool: &SqlitePool,
    arquivo: &str,
    dir: &Path,
) -> Result<Vec<InfoSnapshot>, Recusa> {
    let eh_memoria = arquivo == ":memory:";
    let mut guarda = GuardaConexaoMigracao::adquirir(pool, eh_memoria).await?;
    let snaps = migrar(guarda.conn_mut()?, arquivo, dir).await?;
    guarda.finalizar().await?;
    Ok(snaps)
}

async fn executar_migracoes_em_pool(
    pool: &SqlitePool,
    arquivo: &str,
    migracoes: &[MigracaoSql<'_>],
    raiz_areas: Option<&Path>,
) -> Result<Vec<InfoSnapshot>, Recusa> {
    let eh_memoria = arquivo == ":memory:";
    let mut guarda = GuardaConexaoMigracao::adquirir(pool, eh_memoria).await?;
    let snaps = aplicar_migracoes_lista(guarda.conn_mut()?, arquivo, migracoes, raiz_areas).await?;
    guarda.finalizar().await?;
    Ok(snaps)
}

/// Abre o banco SQLite configurado com WAL, `busy_timeout = 15s`, `foreign_keys = ON`
/// e aplica migrações pendentes (com snapshot prévio quando `arquivo != ":memory:"` e `atual > 0`).
pub async fn abrir_banco(arquivo: &str, opcoes: OpcoesBanco) -> Result<Banco, Recusa> {
    let pool = conectar_pool(arquivo, opcoes.max_conexoes).await?;

    let mut snapshots = Vec::new();
    if let Some(dir) = opcoes.migracoes_dir.as_deref() {
        match executar_migracoes_dir_em_pool(&pool, arquivo, dir).await {
            Ok(snaps) => snapshots = snaps,
            Err(e) => {
                pool.close().await;
                return Err(e);
            }
        }
    }

    Ok(Banco { pool, snapshots })
}

/// Abre o banco SQLite e aplica uma lista ordenada de migrações SQL embutidas,
/// mantendo WAL, `busy_timeout = 15s`, `foreign_keys = ON` e snapshot R7 pré-migração.
pub async fn abrir_banco_com_migracoes(
    arquivo: &str,
    max_conexoes: u32,
    migracoes: &[MigracaoSql<'_>],
) -> Result<Banco, Recusa> {
    abrir_banco_com_migracoes_e_raiz(arquivo, max_conexoes, migracoes, None).await
}

/// Igual a [`abrir_banco_com_migracoes`], permitindo informar a raiz efetiva das áreas
/// para a reconstrução `C3-40.5` de bancos vindos da migração `048`.
pub async fn abrir_banco_com_migracoes_e_raiz(
    arquivo: &str,
    max_conexoes: u32,
    migracoes: &[MigracaoSql<'_>],
    raiz_areas: Option<&Path>,
) -> Result<Banco, Recusa> {
    let pool = conectar_pool(arquivo, max_conexoes).await?;
    let mut snapshots = Vec::new();
    if !migracoes.is_empty() {
        match executar_migracoes_em_pool(&pool, arquivo, migracoes, raiz_areas).await {
            Ok(snaps) => snapshots = snaps,
            Err(e) => {
                pool.close().await;
                return Err(e);
            }
        }
    }
    Ok(Banco { pool, snapshots })
}

// =========================================================================
// Assinatura estrutural do esquema e guarda de forma das migrações consolidadas
// =========================================================================

/// Pontuação em torno da qual a normalização remove espaços.
const PONTUACAO_SQL_ASSINATURA: &str = "(),;=<>+-*/|";

fn empurrar_token_normalizado(saida: &mut String, espaco_pendente: &mut bool, c: char) {
    let eh_pontuacao = PONTUACAO_SQL_ASSINATURA.contains(c);
    let anterior_pontuacao = saida
        .chars()
        .last()
        .is_some_and(|p| PONTUACAO_SQL_ASSINATURA.contains(p));
    if *espaco_pendente && !saida.is_empty() && !eh_pontuacao && !anterior_pontuacao {
        saida.push(' ');
    }
    *espaco_pendente = false;
    saida.extend(c.to_lowercase());
}

/// Normaliza o texto SQL de um objeto para comparação estrutural: tira comentários `--`, crases e
/// aspas duplas de identificadores, colapsa espaços, tira espaço em volta de pontuação, põe em
/// minúsculas tudo o que está fora de literais `'...'` (literais ficam intactos) e remove
/// `IF NOT EXISTS`.
pub fn normalizar_sql_assinatura(sql: &str) -> String {
    let mut saida = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut espaco_pendente = false;
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                empurrar_token_normalizado(&mut saida, &mut espaco_pendente, c);
                while let Some(l) = chars.next() {
                    saida.push(l);
                    if l == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                            saida.push('\'');
                        } else {
                            break;
                        }
                    }
                }
            }
            '-' if chars.peek() == Some(&'-') => {
                for l in chars.by_ref() {
                    if l == '\n' {
                        break;
                    }
                }
                espaco_pendente = true;
            }
            '`' | '"' => {}
            c if c.is_whitespace() => espaco_pendente = true,
            c => empurrar_token_normalizado(&mut saida, &mut espaco_pendente, c),
        }
    }
    saida.replace("if not exists ", "")
}

/// Extrai, ordenadas, as cláusulas `check(...)` de um SQL já normalizado (parênteses dentro de
/// literais não contam).
fn extrair_checks_normalizados(sql_norm: &str) -> Vec<String> {
    let mut checks = Vec::new();
    let bytes = sql_norm.as_bytes();
    let mut i = 0usize;
    let mut em_literal = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            em_literal = !em_literal;
            i += 1;
            continue;
        }
        if !em_literal
            && bytes[i..].starts_with(b"check(")
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let inicio = i;
            let mut j = i + "check".len();
            let mut nivel = 0i32;
            let mut lit = false;
            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\'' {
                    lit = !lit;
                } else if !lit && c == b'(' {
                    nivel += 1;
                } else if !lit && c == b')' {
                    nivel -= 1;
                    if nivel == 0 {
                        break;
                    }
                }
                j += 1;
            }
            let fim = (j + 1).min(bytes.len());
            checks.push(sql_norm[inicio..fim].to_owned());
            i = fim;
            continue;
        }
        i += 1;
    }
    checks.sort();
    checks
}

fn extrair_collates_normalizados(sql_norm: &str) -> Vec<String> {
    let mut v: Vec<String> = sql_norm
        .split(|c: char| c == ' ' || PONTUACAO_SQL_ASSINATURA.contains(c))
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0] == "collate")
        .map(|w| format!("collate {}", w[1]))
        .collect();
    v.sort();
    v
}

/// Assinatura estrutural de uma tabela. Nomes de coluna, de tabela referenciada e de coluna de
/// índice entram dobrados para minúsculas ASCII (o SQLite os compara sem caixa).
///
/// Limites da normalização, conhecidos e aceitos:
/// - falso "diferente" (duas formas equivalentes com assinaturas distintas, por exemplo um default
///   escrito de outro jeito) só faz a guarda abortar, que é o lado seguro;
/// - falso "igual": a assinatura **não** vê a expressão de coluna `GENERATED` (só a marca `hidden`
///   de `pragma_table_xinfo`) nem a cláusula `ON CONFLICT` de `UNIQUE`/`PRIMARY KEY`/`NOT NULL`.
///   Nenhuma tabela das migrações oficiais usa uma ou outra; o teste
///   `migracoes_oficiais_sem_coluna_gerada_nem_on_conflict_em_restricao` falha se alguém
///   introduzir uma, e aí esse trecho do SQL tem de entrar na assinatura.
async fn assinatura_tabela(
    conn: &mut SqliteConnection,
    nome: &str,
    sql: &str,
) -> Result<String, Recusa> {
    let erro = |o: &str, e: sqlx::Error| {
        Recusa::erro_interno(format!("assinatura do esquema: {o}({nome}) falhou: {e}"))
    };
    let mut colunas = Vec::new();
    for r in sqlx::query(
        "SELECT name, type, \"notnull\", dflt_value, pk, hidden FROM pragma_table_xinfo(?1) ORDER BY cid",
    )
    .bind(nome)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| erro("table_xinfo", e))?
    {
        let n: String = r.try_get(0).map_err(|e| erro("table_xinfo.name", e))?;
        let t: String = r.try_get(1).map_err(|e| erro("table_xinfo.type", e))?;
        let nn: i64 = r.try_get(2).map_err(|e| erro("table_xinfo.notnull", e))?;
        let d: Option<String> = r.try_get(3).map_err(|e| erro("table_xinfo.dflt", e))?;
        let pk: i64 = r.try_get(4).map_err(|e| erro("table_xinfo.pk", e))?;
        let h: i64 = r.try_get(5).map_err(|e| erro("table_xinfo.hidden", e))?;
        colunas.push(format!(
            "{}:{}:{nn}:{:?}:{pk}:{h}",
            n.to_ascii_lowercase(),
            t.to_uppercase(),
            d.as_deref().map(normalizar_sql_assinatura)
        ));
    }
    let mut fks: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for r in sqlx::query(
        "SELECT id, seq, \"table\", \"from\", \"to\", on_update, on_delete, \"match\" \
           FROM pragma_foreign_key_list(?1) ORDER BY id, seq",
    )
    .bind(nome)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| erro("foreign_key_list", e))?
    {
        let id: i64 = r.try_get(0).map_err(|e| erro("fk.id", e))?;
        let tabela: String = r.try_get(2).map_err(|e| erro("fk.table", e))?;
        let de: String = r.try_get(3).map_err(|e| erro("fk.from", e))?;
        let para: Option<String> = r.try_get(4).map_err(|e| erro("fk.to", e))?;
        let upd: String = r.try_get(5).map_err(|e| erro("fk.on_update", e))?;
        let del: String = r.try_get(6).map_err(|e| erro("fk.on_delete", e))?;
        let mt: String = r.try_get(7).map_err(|e| erro("fk.match", e))?;
        fks.entry(id).or_default().push(format!(
            "{}.{}->{:?}:{upd}:{del}:{mt}",
            tabela.to_ascii_lowercase(),
            de.to_ascii_lowercase(),
            para.map(|p| p.to_ascii_lowercase())
        ));
    }
    let mut fks: Vec<String> = fks.into_values().map(|g| g.join(",")).collect();
    fks.sort();
    let mut restricoes = Vec::new();
    let indices: Vec<(String, i64, String)> = sqlx::query(
        "SELECT name, \"unique\", origin FROM pragma_index_list(?1) WHERE origin != 'c'",
    )
    .bind(nome)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| erro("index_list", e))?
    .into_iter()
    .map(|r| -> Result<(String, i64, String), Recusa> {
        Ok((
            r.try_get(0).map_err(|e| erro("index_list.name", e))?,
            r.try_get(1).map_err(|e| erro("index_list.unique", e))?,
            r.try_get(2).map_err(|e| erro("index_list.origin", e))?,
        ))
    })
    .collect::<Result<_, _>>()?;
    for (idx, unico, origem) in indices {
        let mut cols = Vec::new();
        for r in sqlx::query("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
            .bind(&idx)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| erro("index_info", e))?
        {
            let c: Option<String> = r.try_get(0).map_err(|e| erro("index_info.name", e))?;
            cols.push(c.unwrap_or_default().to_ascii_lowercase());
        }
        restricoes.push(format!("{origem}:{unico}:{}", cols.join(",")));
    }
    restricoes.sort();
    let lista = sqlx::query("SELECT strict, wr FROM pragma_table_list(?1)")
        .bind(nome)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| erro("table_list", e))?;
    let (strict, wr): (i64, i64) = match lista {
        Some(r) => (
            r.try_get(0).map_err(|e| erro("table_list.strict", e))?,
            r.try_get(1).map_err(|e| erro("table_list.wr", e))?,
        ),
        None => (0, 0),
    };
    let norm = normalizar_sql_assinatura(sql);
    let autoinc = norm.contains("autoincrement");
    Ok(format!(
        "colunas={colunas:?} fks={fks:?} restricoes={restricoes:?} checks={:?} collates={:?} strict={strict} sem_rowid={wr} autoincrement={autoinc}",
        extrair_checks_normalizados(&norm),
        extrair_collates_normalizados(&norm)
    ))
}

/// Assinatura estrutural de todos os objetos de usuário (`table`, `index`, `trigger`, `view`) de
/// uma conexão: chave `tipo:nome` (nome dobrado para minúsculas ASCII, como o SQLite compara), valor com colunas (tipo, `NOT NULL`, default, PK), FKs,
/// restrições `UNIQUE`/PK, `CHECK`s, `STRICT`/`WITHOUT ROWID`/`AUTOINCREMENT` (tabelas) e o SQL
/// normalizado (índices, gatilhos e visões). Duas formas com a mesma assinatura são
/// estruturalmente iguais, ainda que escritas com espaçamento, crases ou comentários diferentes.
pub async fn assinatura_esquema(
    conn: &mut SqliteConnection,
) -> Result<BTreeMap<String, String>, Recusa> {
    let objetos: Vec<(String, String, String, String)> = sqlx::query(
        "SELECT type, name, tbl_name, sql FROM sqlite_master \
          WHERE name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY type, name",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| Recusa::erro_interno(format!("assinatura do esquema: sqlite_master: {e}")))?
    .into_iter()
    .map(|r| -> Result<(String, String, String, String), Recusa> {
        let f = |e: sqlx::Error| {
            Recusa::erro_interno(format!(
                "assinatura do esquema: linha de sqlite_master: {e}"
            ))
        };
        Ok((
            r.try_get(0).map_err(f)?,
            r.try_get(1).map_err(f)?,
            r.try_get(2).map_err(f)?,
            r.try_get(3).map_err(f)?,
        ))
    })
    .collect::<Result<_, _>>()?;
    let mut mapa = BTreeMap::new();
    for (tipo, nome, tabela, sql) in objetos {
        let valor = if tipo == "table" {
            assinatura_tabela(&mut *conn, &nome, &sql).await?
        } else {
            format!(
                "tabela={} sql={}",
                tabela.to_ascii_lowercase(),
                normalizar_sql_assinatura(&sql)
            )
        };
        // Nome de objeto no SQLite é insensível a maiúsculas (dobra ASCII): a chave usa o nome
        // dobrado, senão `Hospedagem_Config` passaria por ausente diante de `hospedagem_config`.
        mapa.insert(format!("{tipo}:{}", nome.to_ascii_lowercase()), valor);
    }
    Ok(mapa)
}

/// Igual a [`assinatura_esquema`], adquirindo uma conexão do pool.
pub async fn assinatura_esquema_pool(
    pool: &SqlitePool,
) -> Result<BTreeMap<String, String>, Recusa> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(format!("assinatura do esquema: acquire: {e}")))?;
    assinatura_esquema(&mut conn).await
}

/// Conjunto de objetos que uma migração cria ou altera, com a forma esperada de cada um.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjetosDaMigracao {
    /// Objetos criados pela migração (`tipo:nome` → assinatura após a migração).
    pub criados: BTreeMap<String, String>,
    /// Objetos que já existiam e a migração altera (`tipo:nome` → (forma antes, forma depois)).
    pub alterados: BTreeMap<String, (String, String)>,
}

async fn conectar_rascunho_memoria() -> Result<SqliteConnection, Recusa> {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .map_err(|e| Recusa::erro_interno(format!("URL do banco rascunho inválida: {e}")))?
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    SqliteConnection::connect_with(&opts)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir banco rascunho em memória: {e}")))
}

/// Calcula, num banco rascunho em memória, os objetos que `alvo` cria ou altera sobre o esquema
/// resultante das migrações anteriores de `todas` (versões `< alvo.versao`). O rascunho aplica o
/// SQL de cada anterior em ordem; quando a `049` está na lista, a `048` é pulada (num banco vazio a
/// `049` já cria `areas`/`areas_membros` na forma canônica, que é o que a reconstrução em código
/// produziria), sem passar pelo executor (nada de snapshot, guarda ou recursão).
pub async fn objetos_da_migracao(
    todas: &[MigracaoSql<'_>],
    alvo: &MigracaoSql<'_>,
) -> Result<ObjetosDaMigracao, Recusa> {
    let mut rascunho = rascunho_ate(todas, alvo.versao).await?;
    let antes = assinatura_esquema(&mut rascunho).await?;
    sqlx::Executor::execute(&mut rascunho, sqlx::raw_sql(alvo.sql))
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "migração {} falhou no banco rascunho: {e}",
                alvo.nome
            ))
        })?;
    let depois = assinatura_esquema(&mut rascunho).await?;
    let _ = rascunho.close().await;
    let mut objetos = ObjetosDaMigracao::default();
    for (chave, forma) in depois {
        match antes.get(&chave) {
            None => {
                objetos.criados.insert(chave, forma);
            }
            Some(anterior) if *anterior != forma => {
                objetos.alterados.insert(chave, (anterior.clone(), forma));
            }
            Some(_) => {}
        }
    }
    Ok(objetos)
}

/// Banco rascunho em memória com as migrações de `todas` de versão `< limite` aplicadas em ordem
/// (a `048` é pulada quando a `049` também entra; ver [`objetos_da_migracao`]).
async fn rascunho_ate(todas: &[MigracaoSql<'_>], limite: u32) -> Result<SqliteConnection, Recusa> {
    let mut rascunho = conectar_rascunho_memoria().await?;
    let mut anteriores: Vec<&MigracaoSql<'_>> =
        todas.iter().filter(|m| m.versao < limite).collect();
    anteriores.sort_by_key(|m| m.versao);
    let tem_049 = anteriores.iter().any(|m| m.versao == VERSAO_MIGRACAO_049);
    for m in anteriores {
        if tem_049 && m.versao == VERSAO_MIGRACAO_049 - 1 {
            continue;
        }
        sqlx::Executor::execute(&mut rascunho, sqlx::raw_sql(m.sql))
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("migração {} falhou no banco rascunho: {e}", m.nome))
            })?;
    }
    Ok(rascunho)
}

/// `true` se o banco tem algum objeto de usuário (fora `sqlite_*`).
async fn banco_tem_objeto_de_usuario(conn: &mut SqliteConnection) -> Result<bool, Recusa> {
    sqlx::query_scalar::<_, i64>(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%')",
    )
    .fetch_one(&mut *conn)
    .await
    .map(|v| v != 0)
    .map_err(|e| Recusa::erro_interno(format!("guarda de forma: sqlite_master: {e}")))
}

fn nome_da_chave(chave: &str) -> &str {
    chave.split_once(':').map_or(chave, |(_, n)| n)
}

/// O que o executor faz com uma migração consolidada depois da guarda de forma.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecisaoForma {
    /// Roda o SQL: o que já existe está na forma da migração (o `IF NOT EXISTS` adota) e as
    /// tabelas que ela altera estão na forma anterior.
    Aplicar,
    /// O banco já tem a forma completa pós-migração (todo objeto criado idêntico e toda tabela
    /// alterada já na forma posterior): só a versão é gravada, sem rodar o SQL (a `ALTER TABLE`
    /// não é idempotente). Caso típico: banco do esquema atual com `user_version` rebaixado.
    Adotar,
}

/// Guarda fail-closed das migrações consolidadas dos cadernos (`051` núcleo / `005` eventos):
/// todo objeto que a migração cria e que já exista no banco tem de estar exatamente na forma da
/// migração (então o `IF NOT EXISTS` o adota), e toda tabela que ela altera tem de estar na forma
/// que o banco deve ter na versão `atual` (a forma anterior, quando nenhuma migração intermediária
/// a toca; a forma da versão `atual`, conferida no rascunho, quando alguma toca), ou o banco
/// inteiro já na forma posterior ([`DecisaoForma::Adotar`], só se nenhuma intermediária toca as
/// alteradas). Qualquer divergência, inclusive forma mista (parte alterada, parte não), aborta
/// antes do snapshot e antes de qualquer escrita. Vale também para upgrade de mais de um passo e
/// para `user_version = 0`: só banco sem nenhum objeto de usuário pula a guarda.
/// Assinatura do esquema com todas as migrações de `todas` aplicadas (a forma final oficial).
async fn forma_final_oficial(
    todas: &[MigracaoSql<'_>],
    alvo: &MigracaoSql<'_>,
) -> Result<BTreeMap<String, String>, Recusa> {
    let limite = todas
        .iter()
        .map(|m| m.versao)
        .max()
        .unwrap_or(alvo.versao)
        .saturating_add(1);
    let mut rascunho = rascunho_ate(todas, limite).await?;
    let assinatura = assinatura_esquema(&mut rascunho).await;
    let _ = rascunho.close().await;
    assinatura
}

/// `true` se `forma` é a forma oficial de `chave` em alguma versão de `atual + 1` até a anterior à
/// `alvo` (aplicando, num rascunho só, as migrações entre elas uma a uma).
async fn forma_oficial_entre(
    todas: &[MigracaoSql<'_>],
    atual: u32,
    alvo: &MigracaoSql<'_>,
    chave: &str,
    forma: &str,
) -> Result<bool, Recusa> {
    let mut rascunho = rascunho_ate(todas, atual.saturating_add(1)).await?;
    let mut seguintes: Vec<&MigracaoSql<'_>> = todas
        .iter()
        .filter(|m| m.versao > atual && m.versao < alvo.versao)
        .collect();
    seguintes.sort_by_key(|m| m.versao);
    let tem_049 = todas.iter().any(|m| m.versao == VERSAO_MIGRACAO_049);
    let mut achou = false;
    for m in seguintes {
        let assinatura = match assinatura_esquema(&mut rascunho).await {
            Ok(a) => a,
            Err(e) => {
                let _ = rascunho.close().await;
                return Err(e);
            }
        };
        if assinatura.get(chave).map(String::as_str) == Some(forma) {
            achou = true;
            break;
        }
        if tem_049 && m.versao == VERSAO_MIGRACAO_049 - 1 {
            continue;
        }
        if let Err(e) = sqlx::Executor::execute(&mut rascunho, sqlx::raw_sql(m.sql)).await {
            let _ = rascunho.close().await;
            return Err(Recusa::erro_interno(format!(
                "migração {} falhou no banco rascunho: {e}",
                m.nome
            )));
        }
    }
    let _ = rascunho.close().await;
    Ok(achou)
}

async fn guardar_forma_migracao(
    conn: &mut SqliteConnection,
    todas: &[MigracaoSql<'_>],
    alvo: &MigracaoSql<'_>,
    atual: u32,
) -> Result<DecisaoForma, Recusa> {
    if atual == 0 && !banco_tem_objeto_de_usuario(&mut *conn).await? {
        return Ok(DecisaoForma::Aplicar);
    }
    let objetos = objetos_da_migracao(todas, alvo).await?;
    let real = assinatura_esquema(&mut *conn).await?;
    // Forma que cada tabela alterada deve ter no banco real, na versão `atual`. Upgrade de um passo:
    // é a forma "antes" da própria migração. Mais de um passo: a do rascunho na versão `atual`, para
    // não presumir que as intermediárias deixam a tabela intacta.
    let no_atual = if atual + 1 >= alvo.versao {
        None
    } else {
        let mut rascunho = rascunho_ate(todas, atual + 1).await?;
        let assinatura = assinatura_esquema(&mut rascunho).await;
        let _ = rascunho.close().await;
        Some(assinatura?)
    };
    let nomes_reais: BTreeMap<&str, &str> = real
        .keys()
        .map(|k| (nome_da_chave(k), k.as_str()))
        .collect();
    let mut divergencias = Vec::new();
    let mut criados_ausentes = Vec::new();
    let mut ja_alteradas = Vec::new();
    // Forma final oficial (todas as migrações aplicadas), calculada só se for preciso.
    let mut final_oficial = None;
    for (chave, forma) in &objetos.criados {
        let nome = nome_da_chave(chave);
        match real.get(chave) {
            Some(existente) if existente != forma => {
                // Objeto que a alvo cria e uma migração posterior altera (a 058 cria
                // `aparelhos_atestacoes`, a 060 soma uma coluna): o banco que já está na forma
                // final oficial conta como "já alterado", e a regra da forma mista abaixo só
                // adota se o resto da alvo também já estiver lá. Qualquer outra forma diverge.
                if final_oficial.is_none() {
                    final_oficial = Some(forma_final_oficial(todas, alvo).await?);
                }
                if final_oficial.as_ref().and_then(|m| m.get(chave)) == Some(existente) {
                    ja_alteradas.push(chave.as_str());
                } else {
                    divergencias.push(format!("{chave} já existe em forma divergente"));
                }
            }
            Some(_) => {}
            None => {
                if let Some(outra) = nomes_reais.get(nome) {
                    divergencias.push(format!("{chave} colide com {outra} já existente"));
                } else {
                    criados_ausentes.push(chave.as_str());
                }
            }
        }
    }
    let mut por_alterar = Vec::new();
    for (chave, (antes, depois)) in &objetos.alterados {
        let esperado = match &no_atual {
            None => Some(antes),
            Some(mapa) => mapa.get(chave),
        };
        let intermediarias_tocam = esperado != Some(antes);
        // Tabela que esta migração altera e uma posterior altera de novo (a 105 e a 106 somam
        // colunas a `hospedagem_config`): o banco de `user_version` rebaixado que já está na
        // forma final oficial não bate com o "antes" nem com o "depois" desta, e conta como já
        // alterado. A regra da forma mista abaixo segue recusando se faltar outro objeto.
        // A guarda de todas as pendentes olha o banco antes de qualquer uma rodar (`atual` é a
        // versão de partida): a forma final oficial, inclusive igual ao "depois" desta quando uma
        // intermediária também altera a tabela, conta como já alterada; e uma forma oficial de uma
        // versão entre `atual` e esta (a 051 em `user_version=50` diante da 106, com a 105 no meio)
        // é a que as intermediárias levam ao "antes" desta: ainda tem de alterar.
        if let Some(existente) = real.get(chave)
            && existente != antes
            && esperado != Some(existente)
        {
            if final_oficial.is_none() {
                final_oficial = Some(forma_final_oficial(todas, alvo).await?);
            }
            if final_oficial.as_ref().and_then(|m| m.get(chave)) == Some(existente) {
                ja_alteradas.push(chave.as_str());
                continue;
            }
            if existente != depois
                && forma_oficial_entre(todas, atual, alvo, chave, existente).await?
            {
                por_alterar.push(chave.as_str());
                continue;
            }
        }
        match (real.get(chave), esperado) {
            (Some(existente), Some(forma)) if existente == forma => {
                por_alterar.push(chave.as_str())
            }
            // Uma migração intermediária cria a tabela; a alvo a altera depois.
            (None, None) => por_alterar.push(chave.as_str()),
            (Some(existente), _) if existente == depois && !intermediarias_tocam => {
                ja_alteradas.push(chave.as_str())
            }
            // A tabela nasce numa migração intermediária (a 058 cria, a 060 altera) e o banco, de
            // `user_version` rebaixado, já a tem na forma posterior a esta: conta como já alterada.
            // A intermediária que a cria passa pela própria guarda, e a forma mista abaixo recusa
            // se faltar qualquer outro objeto desta migração.
            (Some(existente), None) if existente == depois => ja_alteradas.push(chave.as_str()),
            // Mesmo caso, com a tabela ainda na forma anterior a esta migração (banco parado na
            // versão da intermediária, rebaixado): esta ainda tem de alterar.
            (Some(existente), None) if existente == antes => por_alterar.push(chave.as_str()),
            (Some(_), None) => divergencias.push(format!(
                "{chave} já existe em user_version={atual}, antes da migração que a cria"
            )),
            (Some(_), Some(_)) => {
                divergencias.push(format!("{chave} está em forma divergente da oficial"))
            }
            (None, Some(_)) => {
                divergencias.push(format!("{chave} ausente (a {} a altera)", alvo.nome))
            }
        }
    }
    let mut decisao = DecisaoForma::Aplicar;
    if !ja_alteradas.is_empty() {
        if por_alterar.is_empty() && criados_ausentes.is_empty() {
            decisao = DecisaoForma::Adotar;
        } else {
            divergencias.push(format!(
                "forma mista: {} já está alterada (forma posterior à {}), mas falta {}",
                ja_alteradas.join(", "),
                alvo.nome,
                por_alterar
                    .iter()
                    .chain(criados_ausentes.iter())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if divergencias.is_empty() {
        Ok(decisao)
    } else {
        Err(Recusa::conflito(format!(
            "migração {} abortada sem gravar nada: {}",
            alvo.nome,
            divergencias.join("; ")
        )))
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    type Res = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn nome_snapshot_utf8_multibyte_nao_panica() {
        // UTF-8 multi-byte cruzando o índice de byte 10 em `resto` (antes panicava em `&resto[3..10]`)
        assert!(!eh_nome_snapshot_pre_mig("pre-mig-v001ééééééééé.db"));
        assert!(!eh_nome_snapshot_pre_mig("pre-mig-v001ççççççççç.db"));
        assert!(!eh_nome_snapshot_pre_mig("pre-mig-v001-para-v002.db"));
        assert!(eh_nome_snapshot_pre_mig(
            "pre-mig-v001-para-v002-20261128T180000Z-1234-0123456789abcdef.db"
        ));
    }

    /// O executor da 116 (`aplicar_migracao_116`) e o SQL do arquivo (o que a guarda de forma roda
    /// no banco rascunho) trocam o mesmo texto nas mesmas sete tabelas. Se um lado mudar sem o
    /// outro, a forma final oficial deixa de bater com a de um banco migrado de verdade.
    #[test]
    fn sql_da_116_diz_o_mesmo_que_o_executor() {
        let sql = crate::esquema::SQL_NUCLEO_AGENTES_DEEPSEEK;
        // Dentro de um literal `'...'` do SQL, cada aspa simples vai dobrada.
        let literal = |texto: &str| format!("'{}'", texto.replace('\'', "''"));
        assert!(
            sql.contains(&literal(CHECK_PROVEDOR_ANTES_116)),
            "falta o CHECK antigo no SQL da 116"
        );
        assert!(
            sql.contains(&literal(CHECK_PROVEDOR_DEPOIS_116)),
            "falta o CHECK novo no SQL da 116"
        );
        for &tabela in TABELAS_PROVEDOR_AGENTE_116 {
            assert!(
                sql.contains(&literal(tabela)),
                "{tabela} não está no SQL da 116"
            );
        }
        // O CHECK novo não contém o antigo, então repetir a troca não muda nada.
        assert!(!CHECK_PROVEDOR_DEPOIS_116.contains(CHECK_PROVEDOR_ANTES_116));
        // E o SQL não nomeia tabela que o executor não confere.
        let lista = sql
            .split("name IN (")
            .nth(1)
            .and_then(|r| r.split(')').next())
            .unwrap_or_default();
        assert_eq!(
            lista.matches('\'').count(),
            TABELAS_PROVEDOR_AGENTE_116.len() * 2,
            "o SQL da 116 nomeia outro número de tabelas: {lista}"
        );
    }

    #[test]
    fn sql_da_119_diz_o_mesmo_que_o_executor() {
        let sql = crate::esquema::SQL_NUCLEO_S24_SEM_LIMITE;
        let literal = |texto: &str| format!("'{}'", texto.replace('\'', "''"));
        assert!(
            sql.contains(&literal(CHECK_S24_TTL_ANTES_119)),
            "falta o CHECK antigo no SQL da 119"
        );
        assert!(
            sql.contains(&literal(CHECK_S24_TTL_DEPOIS_119)),
            "falta o CHECK novo no SQL da 119"
        );
        assert!(sql.contains("'servidores_ssh_pedidos_s24'"));
        assert!(!CHECK_S24_TTL_DEPOIS_119.contains(CHECK_S24_TTL_ANTES_119));
    }

    #[test]
    fn sql_da_120_diz_o_mesmo_que_o_executor() {
        let sql = crate::esquema::SQL_NUCLEO_AGENDA_FREIO;
        let literal = |texto: &str| format!("'{}'", texto.replace('\'', "''"));
        assert!(
            sql.contains(&literal(CHECK_SUSPENSA_ANTES_120)),
            "falta o CHECK antigo no SQL da 120"
        );
        assert!(
            sql.contains(&literal(CHECK_SUSPENSA_DEPOIS_120)),
            "falta o CHECK novo no SQL da 120"
        );
        assert!(sql.contains("'agenda_itens'"));
        assert!(!CHECK_SUSPENSA_DEPOIS_120.contains(CHECK_SUSPENSA_ANTES_120));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vacuum_recusa_symlink_quebrado_e_nao_cria_alvo() -> Res {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir()?;
        let db_arq = tmp.path().join("app.db");
        let opcoes = SqliteConnectOptions::new()
            .filename(&db_arq)
            .create_if_missing(true);
        let mut conn = SqliteConnection::connect_with(&opcoes).await?;
        sqlx::raw_sql("CREATE TABLE t (id INTEGER); PRAGMA user_version = 1;")
            .execute(&mut conn)
            .await?;

        let dir_backups = tmp.path().join("backups");
        garantir_dir_backups(&dir_backups)?;

        // Symlink quebrado no destino final
        let alvo_fora = tmp.path().join("nao-deve-ser-criado.db");
        let link_destino = dir_backups.join("pre-mig-v001-para-v002-fixo.db");
        symlink(&alvo_fora, &link_destino)?;
        let tmp_snap = dir_backups.join(".tmp-snap-teste.db");

        let res = vacuum_para_destino_seguro(&mut conn, &tmp_snap, &link_destino, 1).await;
        assert!(
            res.is_err(),
            "symlink quebrado no destino deve ser recusado"
        );
        assert!(
            !alvo_fora.exists(),
            "VACUUM INTO não pode criar o alvo apontado por symlink quebrado"
        );
        assert!(
            fs::symlink_metadata(&link_destino)?
                .file_type()
                .is_symlink()
        );
        assert!(
            !tmp_snap.exists(),
            "temporário deve ser limpo em caso de erro"
        );

        // Symlink quebrado no caminho temporário
        let link_tmp = dir_backups.join(".tmp-symlink-quebrado.db");
        let destino_ok = dir_backups.join("pre-mig-v001-para-v002-outro.db");
        symlink(&alvo_fora, &link_tmp)?;
        let res_tmp = vacuum_para_destino_seguro(&mut conn, &link_tmp, &destino_ok, 1).await;
        assert!(
            res_tmp.is_err(),
            "symlink quebrado no tmp deve ser recusado"
        );
        assert!(!alvo_fora.exists());
        assert!(!destino_ok.exists());

        conn.close().await?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn podar_ignora_symlinks_e_garantir_dir_corrige_permissao() -> Res {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir()?;
        let dir_backups = tmp.path().join("backups");
        fs::create_dir_all(&dir_backups)?;
        fs::set_permissions(&dir_backups, fs::Permissions::from_mode(0o755))?;

        garantir_dir_backups(&dir_backups)?;
        let modo = fs::symlink_metadata(&dir_backups)?.permissions().mode() & 0o777;
        assert_eq!(modo, 0o750);

        let alvo = tmp.path().join("externo.db");
        fs::write(&alvo, b"externo")?;
        let sym = dir_backups.join("pre-mig-v001-para-v002-20200101T000000Z-1.db");
        symlink(&alvo, &sym)?;

        for i in 1..=12u32 {
            let f = dir_backups.join(format!(
                "pre-mig-v001-para-v002-20261101T0000{i:02}Z-999.db"
            ));
            fs::write(&f, b"snap")?;
        }
        podar_snapshots_antigos(&dir_backups);

        assert!(fs::symlink_metadata(&sym)?.file_type().is_symlink());
        assert!(alvo.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn garantir_dir_backups_preserva_0700_sem_afrouxar_bancos() -> Res {
        let tmp = tempfile::tempdir()?;
        let bancos = tmp.path().join("bancos");
        fs::create_dir_all(&bancos)?;
        fs::set_permissions(&bancos, fs::Permissions::from_mode(0o700))?;

        let dir_backups = bancos.join("backups");
        garantir_dir_backups(&dir_backups)?;

        assert_eq!(
            fs::symlink_metadata(&bancos)?.permissions().mode() & 0o777,
            0o700,
            "bancos/ deve permanecer 0700 ao criar backups/"
        );
        assert_eq!(
            fs::symlink_metadata(&dir_backups)?.permissions().mode() & 0o777,
            0o700,
            "backups/ dentro de bancos/ 0700 deve nascer 0700"
        );

        // Chamada repetida em backups/ já 0700 nunca afrouxa para 0750.
        garantir_dir_backups(&dir_backups)?;
        assert_eq!(
            fs::symlink_metadata(&dir_backups)?.permissions().mode() & 0o777,
            0o700
        );
        Ok(())
    }

    fn assert_send<T: Send>(_: &T) {}

    #[tokio::test]
    async fn guarda_tx_imediata_send_e_descarta_conexao_suja_em_pool_externo() -> Res {
        use std::task::{Context, Waker};

        let tmp = tempfile::tempdir()?;
        let arq = tmp.path().join("guarda_raii.db");
        let opts = SqliteConnectOptions::new()
            .filename(&arq)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        // Pool externo propositalmente SEM `.after_release` e com `max_connections = 1`.
        let pool_cru = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;

        sqlx::raw_sql("CREATE TABLE itens (id INTEGER PRIMARY KEY, val TEXT NOT NULL);")
            .execute(&pool_cru)
            .await?;

        // 1. Verifica `Send` em tempo de compilação e execução dentro de `tokio::spawn`.
        let fut_acq = adquirir_conexao_tx_limpa(&pool_cru);
        assert_send(&fut_acq);
        let guarda = fut_acq.await?;
        assert_send(&guarda);
        assert!(!guarda.esta_em_transacao());
        assert!(!guarda.esta_limpa());
        drop(guarda); // Não marcada como limpa -> close_on_drop()

        // 2. Simula conexão suja (em transação) devolvida ao pool cru sem `.after_release`:
        //    poll-stepping `begin_with` até entrar em transação e descartar o future no meio.
        {
            let mut conn_suja = pool_cru.acquire().await?;
            let mut entrou_em_tx = false;
            'reproduzir_suja: for _tentativa in 0..32usize {
                for passo_limite in 1..=3usize {
                    let mut concluiu = false;
                    let mut fut = Box::pin(sqlx::Connection::begin_with(
                        &mut *conn_suja,
                        "BEGIN IMMEDIATE",
                    ));
                    let notif = std::sync::Arc::new(WakerNotificacao(tokio::sync::Notify::new()));
                    let waker = Waker::from(std::sync::Arc::clone(&notif));
                    let mut cx = Context::from_waker(&waker);
                    for passo in 0..passo_limite {
                        if fut.as_mut().poll(&mut cx).is_ready() {
                            concluiu = true;
                            break;
                        }
                        if passo + 1 < passo_limite {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(2), notif.0.notified())
                                    .await;
                        } else {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    }
                    drop(fut);
                    sqlx::Connection::ping(&mut *conn_suja).await?;
                    if !concluiu && sqlx::Connection::is_in_transaction(&*conn_suja) {
                        entrou_em_tx = true;
                        break 'reproduzir_suja;
                    }
                }
            }
            assert!(
                entrou_em_tx,
                "deve reproduzir a janela de transação aberta de sqlx-sqlite 0.8.6"
            );
            // Devolve `conn_suja` ao pool cru SEM `.after_release`!
            drop(conn_suja);
        }

        // `adquirir_conexao_tx_limpa` DEVE detectar `is_in_transaction`, descartar via
        // `close_on_drop()` e entregar uma conexão limpa utilizável em `tokio::spawn`.
        let pool_spawn = pool_cru.clone();
        let handle = tokio::spawn(async move {
            let mut guarda = adquirir_conexao_tx_limpa(&pool_spawn).await?;
            let mut tx = sqlx::Connection::begin_with(&mut *guarda, "BEGIN IMMEDIATE").await?;
            sqlx::query("INSERT INTO itens (id, val) VALUES (1, 'ok')")
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            let limpa = guarda.marcar_limpa_se_fora_tx();
            assert!(limpa, "após commit deve ficar limpa fora de transação");
            Ok::<(), sqlx::Error>(())
        });
        handle.await??;

        let qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM itens")
            .fetch_one(&pool_cru)
            .await?;
        assert_eq!(qtd, 1);

        // 3. Confirma que `:memory:` continua íntegro com migrações reais.
        let b_mem =
            abrir_banco_com_migracoes(":memory:", 1, crate::esquema::MIGRACOES_NUCLEO).await?;
        let fk_mem: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&b_mem.pool)
            .await?;
        assert_eq!(fk_mem, 1);
        let uv_mem: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&b_mem.pool)
            .await?;
        assert_eq!(uv_mem, i64::from(crate::esquema::VERSAO_ESQUEMA_NUCLEO));
        let ic_mem: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&b_mem.pool)
            .await?;
        assert_eq!(ic_mem, "ok");

        b_mem.pool.close().await;
        pool_cru.close().await;
        Ok(())
    }

    struct WakerNotificacao(tokio::sync::Notify);

    impl std::task::Wake for WakerNotificacao {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.notify_one();
        }

        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[tokio::test]
    async fn cancelamento_executar_migracoes_048_e_050_em_pool_1_jamais_vaza_foreign_keys_0() -> Res
    {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use std::task::{Context, Waker};

        let tmp = tempfile::tempdir()?;
        let raiz = tmp.path().join("areas");
        fs::create_dir_all(raiz.join("trabalho"))?;
        let raiz_real = fs::canonicalize(&raiz)?;

        // --- Fixture 1: banco v48 (dispara `reconstruir_048_em_codigo` com `PRAGMA foreign_keys = OFF`) ---
        let base_048 = tmp.path().join("base_048.db");
        let base_048_s = base_048.to_str().ok_or("utf8")?;
        let b48 = abrir_banco_com_migracoes(base_048_s, 1, &crate::esquema::MIGRACOES_NUCLEO[..3])
            .await?;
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

        let antes_048 = TESTE_CANCELAMENTOS_FK_OFF_048.load(Ordering::SeqCst);
        let mut concluiu_048 = false;
        for passo_limite in 1..=1024usize {
            let sub = tmp.path().join(format!("step_048_{passo_limite}"));
            fs::create_dir_all(&sub)?;
            let arq = sub.join("nucleo.db");
            fs::copy(&base_048, &arq)?;
            let arq_s = arq.to_str().ok_or("utf8")?;

            let pool = conectar_pool(arq_s, 1).await?;
            let mut concluiu = false;
            {
                let mut fut = Box::pin(executar_migracoes_em_pool(
                    &pool,
                    arq_s,
                    &crate::esquema::MIGRACOES_NUCLEO[..4],
                    Some(&raiz_real),
                ));
                let notif = Arc::new(WakerNotificacao(tokio::sync::Notify::new()));
                let waker = Waker::from(Arc::clone(&notif));
                let mut cx = Context::from_waker(&waker);
                for passo in 0..passo_limite {
                    if let std::task::Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                        let _ = res?;
                        concluiu = true;
                        break;
                    }
                    if passo + 1 < passo_limite {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(2), notif.0.notified()).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
                drop(fut);
            }

            // O MESMO pool (`max_connections = 1`) jamais pode devolver conexão com FK = 0 ou em tx!
            let mut conn = pool.acquire().await?;
            assert!(
                !sqlx::Connection::is_in_transaction(&*conn),
                "048 step {passo_limite}: conexão em pool=1 não pode ficar em transação"
            );
            let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
                .fetch_one(&mut *conn)
                .await?;
            assert_eq!(
                fk, 1,
                "048 step {passo_limite}: PRAGMA foreign_keys jamais pode vazar 0 no pool=1"
            );
            let rec: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
                .fetch_one(&mut *conn)
                .await?;
            assert_eq!(rec, 1);
            drop(conn);
            pool.close().await;
            let _ = fs::remove_dir_all(&sub);
            if concluiu {
                concluiu_048 = true;
                break;
            }
        }
        assert!(
            concluiu_048,
            "048: laço poll-stepping deve avançar até is_ready()"
        );
        let cancelamentos_048 = TESTE_CANCELAMENTOS_FK_OFF_048
            .load(Ordering::SeqCst)
            .saturating_sub(antes_048);
        assert!(
            cancelamentos_048 >= 1,
            "048: cancelamento deve atingir a janela PRAGMA foreign_keys = OFF (observado {cancelamentos_048})"
        );

        // --- Fixture 2: banco v49 + agenda_esperas_limite v1.4 (dispara `reconstruir_agenda_esperas_limite_c8_26_4`) ---
        let base_050 = tmp.path().join("base_050.db");
        let base_050_s = base_050.to_str().ok_or("utf8")?;
        let ate_49: Vec<MigracaoSql<'static>> = crate::esquema::MIGRACOES_NUCLEO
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
        // Só até a 050: a consolidada dos cadernos (051) monta um banco rascunho na guarda de forma
        // e multiplicaria os passos de poll sem tocar o caminho da 050 que este teste cancela.
        let ate_50: Vec<MigracaoSql<'static>> = crate::esquema::MIGRACOES_NUCLEO
            .iter()
            .copied()
            .filter(|m| m.versao <= 50)
            .collect();

        let antes_050 = TESTE_CANCELAMENTOS_FK_OFF_050.load(Ordering::SeqCst);
        let mut concluiu_050 = false;
        for passo_limite in 1..=1024usize {
            let sub = tmp.path().join(format!("step_050_{passo_limite}"));
            fs::create_dir_all(&sub)?;
            let arq = sub.join("nucleo.db");
            fs::copy(&base_050, &arq)?;
            let arq_s = arq.to_str().ok_or("utf8")?;

            let pool = conectar_pool(arq_s, 1).await?;
            let mut concluiu = false;
            {
                let mut fut = Box::pin(executar_migracoes_em_pool(&pool, arq_s, &ate_50, None));
                let notif = Arc::new(WakerNotificacao(tokio::sync::Notify::new()));
                let waker = Waker::from(Arc::clone(&notif));
                let mut cx = Context::from_waker(&waker);
                for passo in 0..passo_limite {
                    if let std::task::Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                        let _ = res?;
                        concluiu = true;
                        break;
                    }
                    if passo + 1 < passo_limite {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(2), notif.0.notified()).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
                drop(fut);
            }

            let mut conn = pool.acquire().await?;
            assert!(
                !sqlx::Connection::is_in_transaction(&*conn),
                "050 step {passo_limite}: conexão em pool=1 não pode ficar em transação"
            );
            let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
                .fetch_one(&mut *conn)
                .await?;
            assert_eq!(
                fk, 1,
                "050 step {passo_limite}: PRAGMA foreign_keys jamais pode vazar 0 no pool=1"
            );
            let rec: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
                .fetch_one(&mut *conn)
                .await?;
            assert_eq!(rec, 1);
            drop(conn);
            pool.close().await;
            let _ = fs::remove_dir_all(&sub);
            if concluiu {
                concluiu_050 = true;
                break;
            }
        }
        assert!(
            concluiu_050,
            "050: laço poll-stepping deve avançar até is_ready()"
        );
        let cancelamentos_050 = TESTE_CANCELAMENTOS_FK_OFF_050
            .load(Ordering::SeqCst)
            .saturating_sub(antes_050);
        assert!(
            cancelamentos_050 >= 1,
            "050: cancelamento deve atingir a janela PRAGMA foreign_keys = OFF (observado {cancelamentos_050})"
        );

        Ok(())
    }

    #[tokio::test]
    async fn migracao_120_upgrade_idempotente_e_aceita_freio() -> Result<(), Box<dyn std::error::Error>> {
        use crate::esquema::{MIGRACOES_NUCLEO, VERSAO_ESQUEMA_NUCLEO, ler_versao_esquema};

        let dir = tempfile::tempdir()?;
        let db = dir.path().join("nucleo-120.db");
        let db_str = db.to_str().ok_or("caminho inválido")?;

        // 1. Banco existente antes da 121 (versão 120): recusa `'freio'`.
        let ate_119: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
            .iter()
            .copied()
            .filter(|m| m.versao < VERSAO_MIGRACAO_121)
            .collect();
        let b119 = abrir_banco_com_migracoes(db_str, 2, &ate_119).await?;
        assert_eq!(ler_versao_esquema(&b119.pool).await?, VERSAO_MIGRACAO_121 - 1);
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES ('ana', 'ana@empresa.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', \
                     '$argon2id$v=19$m=19456,t=2,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI', \
                     1700000000, 1700000000)",
        )
        .execute(&b119.pool)
        .await?;
        assert!(
            sqlx::query(
                "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, suspensa_por, criado_em, atualizado_em) \
                 VALUES ('item_freio_01', 'script', 'ana', 'scr-freio', 'Script freio', 'freio', 1700000000, 1700000000)",
            )
            .execute(&b119.pool)
            .await
            .is_err(),
            "antes da 120, suspensa_por = 'freio' deve ser recusado pelo CHECK"
        );
        b119.pool.close().await;

        // 2. Sobe até a 120: aceita `'freio'` e segue recusando motivo inválido.
        let b120 = abrir_banco_com_migracoes(db_str, 2, MIGRACOES_NUCLEO).await?;
        assert_eq!(ler_versao_esquema(&b120.pool).await?, VERSAO_ESQUEMA_NUCLEO);
        sqlx::query(
            "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, suspensa_por, criado_em, atualizado_em) \
             VALUES ('item_freio_01', 'script', 'ana', 'scr-freio', 'Script freio', 'freio', 1700000000, 1700000000)",
        )
        .execute(&b120.pool)
        .await?;
        assert!(
            sqlx::query(
                "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, suspensa_por, criado_em, atualizado_em) \
                 VALUES ('item_inval_01', 'script', 'ana', 'scr-inval', 'Script inval', 'invalido', 1700000000, 1700000000)",
            )
            .execute(&b120.pool)
            .await
            .is_err(),
            "motivo fora do CHECK deve continuar recusado"
        );

        // 3. Rebaixar `user_version` para 119 e reabrir deve ser idempotente (adota e preserva dados).
        sqlx::query("PRAGMA user_version = 119")
            .execute(&b120.pool)
            .await?;
        b120.pool.close().await;
        let b120_re = abrir_banco_com_migracoes(db_str, 2, MIGRACOES_NUCLEO).await?;
        assert_eq!(ler_versao_esquema(&b120_re.pool).await?, VERSAO_ESQUEMA_NUCLEO);
        let susp: String =
            sqlx::query_scalar("SELECT suspensa_por FROM agenda_itens WHERE id = 'item_freio_01'")
                .fetch_one(&b120_re.pool)
                .await?;
        assert_eq!(susp, "freio");
        b120_re.pool.close().await;
        Ok(())
    }
}
