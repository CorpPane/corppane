//! Armazenamento unificado do `servico` em SQLite (`nucleo.db` e `eventos.db`, CM-2).
//!
//! Substitui a decisão `P-33` (`estado.redb` e `eventos.redb`) pelo esquema canônico
//! em `crates/fundacao` (`WAL`, `busy_timeout = 15s`, `PRAGMA foreign_keys = ON`,
//! `PRAGMA recursive_triggers = ON`, pasta `0700`, arquivos `0600`):
//! - `nucleo.db`: contas (`auth_contas`), sessões web (`sessoes_web`), áreas e membros,
//!   idempotência unificada (`idempotencia_http`), estado operacional do `servico`
//!   (`servico_*`) e outbox transacional (`eventos_outbox` e `servico_auditoria_outbox`);
//! - `eventos.db`: linha do tempo pública (`eventos_consumo` com cursor `seq_global`),
//!   contadores O(1) (`eventos_consumo_meta`), trilha de auditoria (`registro`) e `push_entregas`;
//! - `busca.db`: índices FTS5 reconstruíveis do domínio N2.
//!
//! Toda gravação de evento de contrato nasce em `eventos_outbox` na mesma transação
//! `BEGIN IMMEDIATE` da atualização de projeção/nó no `nucleo.db`, e o repassador
//! copia em ordem para `eventos_consumo` no `eventos.db` sem pular nem duplicar (`CM-2.4`).
//! Nenhum arquivo `.redb` é aberto ou escrito em execução normal.

use std::fs::OpenOptions;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use nucleo_fundacao::esquema::{
    ConjuntoBancos, abrir_conjunto_bancos_com_raiz_e_integridade, conferir_integridade,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, SqlitePool};

/// Tupla `(seq_global, evento_id, envelope_json)` devolvida pelas consultas de histórico de sessão.
pub type EventoSessao = (u64, u64, Value);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Meta,
    Nos,
    Codigos,
    Tentativas,
    Sessoes,
    Permissoes,
    Idem,
    Credenciais,
    Contas,
    SessoesWeb,
}

pub const META: Tab = Tab::Meta;
pub const NOS: Tab = Tab::Nos;
pub const CODIGOS: Tab = Tab::Codigos;
pub const TENTATIVAS: Tab = Tab::Tentativas;
pub const SESSOES: Tab = Tab::Sessoes;
pub const PERMISSOES: Tab = Tab::Permissoes;
pub const IDEM: Tab = Tab::Idem;
/// S-26: credenciais de servidores de ferramentas, pela chave `SHA-256` em hexadecimal.
pub const CREDENCIAIS: Tab = Tab::Credenciais;
/// C-10 / C3 §7.1: contas locais (`auth_contas`).
pub const CONTAS: Tab = Tab::Contas;
/// C-11 / C3 §7.1: sessões de navegador (`sessoes_web`).
pub const SESSOES_WEB: Tab = Tab::SessoesWeb;

pub type Res<T> = Result<T, String>;

/// Resultado de cada evento gravado atomicamente no outbox transacional (`CM-2.4`).
#[derive(Debug, Clone)]
pub struct EventoGravado {
    pub seq_global: u64,
    pub evento_id: u64,
    pub envelope: Value,
    pub novo: bool,
}

/// Entrada da tabela unificada `idempotencia_http` (`CM-31`).
#[derive(Debug, Clone)]
pub struct RegistroIdempotenciaHttp {
    pub pessoa: String,
    pub metodo: String,
    pub rota: String,
    pub idempotency_key: String,
    pub corpo_sha256: String,
    pub status_http: u16,
    pub resposta_json: String,
    pub criado_em: i64,
}

fn erro(e: impl std::fmt::Display) -> String {
    format!("banco: {e}")
}

fn para_json<T: Serialize>(v: &T) -> Res<String> {
    serde_json::to_string(v).map_err(erro)
}

fn de_json<T: DeserializeOwned>(s: &str) -> Res<T> {
    serde_json::from_str(s).map_err(erro)
}

/// Pasta só do dono: cria `0700` ou recusa uma que outros possam ler.
pub fn pasta_privada(p: &Path) -> Res<()> {
    if !p.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(p)
            .map_err(|e| format!("pasta {}: {e}", p.display()))?;
    }
    let m = std::fs::metadata(p).map_err(|e| format!("pasta {}: {e}", p.display()))?;
    // SAFETY: getuid não tem pré-condição e não falha.
    let eu = unsafe { libc::getuid() };
    if !m.is_dir() || m.uid() != eu || m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "a pasta {} tem de ser do usuário do servidor e 0700",
            p.display()
        ));
    }
    Ok(())
}

/// Cria o arquivo `0600` antes de o banco abrir.
pub fn arquivo_privado(p: &Path) -> Res<()> {
    if !p.exists() {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} tem de ser 0600", p.display()));
    }
    Ok(())
}

struct PonteSync {
    handle: tokio::runtime::Handle,
    parar: Mutex<Option<mpsc::Sender<()>>>,
    fio: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Quantas vezes código síncrono atravessou a ponte ([`Banco::travessias_da_ponte`]).
    travessias: std::sync::atomic::AtomicU64,
}

impl PonteSync {
    fn nova() -> Res<Arc<Self>> {
        let (parar_tx, parar_rx) = mpsc::channel::<()>();
        let (pronto_tx, pronto_rx) = mpsc::sync_channel::<Res<tokio::runtime::Handle>>(1);
        let fio = std::thread::Builder::new()
            .name("servico-db-rt".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .max_blocking_threads(16)
                    .thread_name("servico-db-w")
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = pronto_tx.send(Err(format!("runtime SQLite: {e}")));
                        return;
                    }
                };
                let _ = pronto_tx.send(Ok(rt.handle().clone()));
                let _ = parar_rx.recv();
                drop(rt);
            })
            .map_err(|e| format!("fio SQLite: {e}"))?;
        match pronto_rx.recv() {
            Ok(Ok(handle)) => Ok(Arc::new(Self {
                handle,
                parar: Mutex::new(Some(parar_tx)),
                fio: Mutex::new(Some(fio)),
                travessias: std::sync::atomic::AtomicU64::new(0),
            })),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(format!("inicialização do fio SQLite: {e}")),
        }
    }

    /// Executa `f` sem criar thread de SO por chamada em produção (`MultiThread`) nem fora de
    /// runtime Tokio: dentro de `MultiThread`, `tokio::task::block_in_place` libera o worker para
    /// outras tarefas e executa `f(&self.handle)` direto na thread atual (sem `std::thread::spawn`,
    /// evitando panic em `EAGAIN` sob `pids_limit`). Em testes `CurrentThread`, onde
    /// `block_in_place` não é suportado pelo Tokio, usa `Builder::spawn_scoped` (retornando `Err`
    /// em vez de pânico caso o SO negue a thread).
    fn executar<R, F>(&self, f: F) -> Res<R>
    where
        R: Send,
        F: FnOnce(&tokio::runtime::Handle) -> Res<R> + Send,
    {
        self.travessias
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(cur) = tokio::runtime::Handle::try_current() {
            if matches!(
                cur.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return tokio::task::block_in_place(|| f(&self.handle));
            }
            let h = self.handle.clone();
            return std::thread::scope(|s| {
                let fio = std::thread::Builder::new()
                    .name("servico-db-ct".to_owned())
                    .spawn_scoped(s, move || f(&h))
                    .map_err(|e| format!("banco: fio auxiliar: {e}"))?;
                fio.join()
                    .unwrap_or_else(|_| Err("banco: tarefa de banco interrompida".to_owned()))
            });
        }
        f(&self.handle)
    }
}

impl Drop for PonteSync {
    fn drop(&mut self) {
        if let Ok(mut g) = self.parar.lock() {
            g.take();
        }
        if let Ok(mut g) = self.fio.lock()
            && let Some(h) = g.take()
        {
            let _ = h.join();
        }
    }
}

/// Transação de escrita exclusiva (`BEGIN IMMEDIATE`) no `nucleo.db`.
pub struct Tx<'a> {
    conn: &'a mut SqliteConnection,
    rt: &'a tokio::runtime::Handle,
    tem_outbox_eventos: bool,
    tem_outbox_auditoria: bool,
}

impl<'a> Tx<'a> {
    pub fn conexao(&mut self) -> (&mut SqliteConnection, &tokio::runtime::Handle) {
        (self.conn, self.rt)
    }
}

/// Wrapper de banco único SQLite do `servico` (`nucleo.db`, `eventos.db`, `busca.db`).
#[derive(Clone)]
pub struct Banco {
    pasta: PathBuf,
    conjunto: ConjuntoBancos,
    ponte: Arc<PonteSync>,
    trava_outbox: Arc<tokio::sync::Mutex<()>>,
}

fn email_canonico_para_conta(pessoa: &str, email_opt: Option<&str>) -> String {
    if let Some(e) = email_opt {
        let limpo = e.trim().to_ascii_lowercase();
        if limpo.len() >= 3 && limpo.len() <= 254 && limpo.find('@').is_some_and(|i| i > 0) {
            return limpo;
        }
    }
    let p = pessoa.trim().to_ascii_lowercase();
    if p.len() >= 3 && p.len() <= 254 && p.find('@').is_some_and(|i| i > 0) {
        p
    } else {
        let base: String = p
            .chars()
            .map(|c| if c == '@' { '.' } else { c })
            .take(200)
            .collect();
        let base = if base.is_empty() {
            "conta".to_owned()
        } else {
            base
        };
        format!("{base}@local.invalid")
    }
}

fn unix_de_rfc3339_ou_agora(s: Option<&str>) -> i64 {
    s.and_then(|t| {
        time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
    })
    .map(|dt| dt.unix_timestamp())
    .unwrap_or_else(crate::util::agora_unix)
}

fn rfc3339_de_unix(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(crate::util::agora)
}

fn parse_chave_permissao(k: &str) -> (&str, &str) {
    match k.split_once('\u{1f}') {
        Some((s, p)) => (s, p),
        None => ("", k),
    }
}

fn normalizar_chave_idem(chave: &str) -> String {
    if (16..=128).contains(&chave.len()) {
        chave.to_owned()
    } else {
        let h = crate::util::sha256_hex(chave.as_bytes());
        format!("k256:{}", &h[..48])
    }
}

fn extrair_texto_json(v: &Value, campo: &str) -> String {
    v.get(campo)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn extrair_i64_json(v: &Value, campo: &str) -> i64 {
    v.get(campo).and_then(Value::as_i64).unwrap_or(0)
}

async fn ler_valor_raw_conn(conn: &mut SqliteConnection, t: Tab, k: &str) -> Res<Option<String>> {
    match t {
        Tab::Meta => sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
            .bind(k)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro),
        Tab::Nos => sqlx::query_scalar("SELECT dados_json FROM servico_nos WHERE no_id = ?1")
            .bind(k)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro),
        Tab::Codigos => sqlx::query_scalar(
            "SELECT dados_json FROM servico_pareamento_codigos WHERE resumo = ?1",
        )
        .bind(k)
        .fetch_optional(&mut *conn)
        .await
        .map_err(erro),
        Tab::Tentativas => {
            sqlx::query_scalar("SELECT dados_json FROM servico_pareamento_tentativas WHERE id = ?1")
                .bind(k)
                .fetch_optional(&mut *conn)
                .await
                .map_err(erro)
        }
        Tab::Sessoes => {
            sqlx::query_scalar("SELECT dados_json FROM servico_sessoes WHERE sessao_id = ?1")
                .bind(k)
                .fetch_optional(&mut *conn)
                .await
                .map_err(erro)
        }
        Tab::Permissoes => {
            let (s, p) = parse_chave_permissao(k);
            sqlx::query_scalar(
                "SELECT dados_json FROM servico_permissoes WHERE sessao_id = ?1 AND pedido_id = ?2",
            )
            .bind(s)
            .bind(p)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro)
        }
        Tab::Credenciais => sqlx::query_scalar(
            "SELECT dados_json FROM servico_ferramentas_credenciais WHERE resumo = ?1",
        )
        .bind(k)
        .fetch_optional(&mut *conn)
        .await
        .map_err(erro),
        Tab::Idem => {
            let kn = normalizar_chave_idem(k);
            sqlx::query_scalar(
                "SELECT resposta_json FROM idempotencia_http WHERE idempotency_key = ?1 LIMIT 1",
            )
            .bind(&kn)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro)
        }
        Tab::Contas => {
            let row = sqlx::query(
                "SELECT pessoa, email, nome, papel, escopo_acesso, estado, senha_hash, \
                        versao_seguranca, epoca_aparelhos, criado_em, atualizado_em \
                 FROM auth_contas WHERE pessoa = ?1",
            )
            .bind(k)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro)?;
            match row {
                None => Ok(None),
                Some(r) => Ok(Some(conta_row_para_json(&r)?)),
            }
        }
        Tab::SessoesWeb => {
            let hash_64 = if k.len() == 64 {
                k.to_owned()
            } else {
                crate::util::sha256_hex(k.as_bytes())
            };
            let row = sqlx::query(
                "SELECT sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                        ip_criacao, ip_ultimo, ua_resumo, mfa_verificado_em, mfa_metodo, \
                        criado_em, ultimo_uso_em, expira_em, revogada_em \
                 FROM sessoes_web WHERE sessao_hash = ?1",
            )
            .bind(&hash_64)
            .fetch_optional(&mut *conn)
            .await
            .map_err(erro)?;
            match row {
                None => Ok(None),
                Some(r) => Ok(Some(sessao_web_row_para_json(&r)?)),
            }
        }
    }
}

fn conta_row_para_json(r: &sqlx::sqlite::SqliteRow) -> Res<String> {
    let pessoa: String = r.try_get("pessoa").map_err(erro)?;
    let email: String = r.try_get("email").map_err(erro)?;
    let nome: String = r.try_get("nome").map_err(erro)?;
    let papel: String = r.try_get("papel").map_err(erro)?;
    let escopo_acesso: String = r.try_get("escopo_acesso").map_err(erro)?;
    let estado: String = r.try_get("estado").map_err(erro)?;
    let senha_hash: Option<String> = r.try_get("senha_hash").map_err(erro)?;
    let versao_seguranca: i64 = r.try_get("versao_seguranca").map_err(erro)?;
    let criado_em: i64 = r.try_get("criado_em").map_err(erro)?;
    let atualizado_em: i64 = r.try_get("atualizado_em").map_err(erro)?;
    let v = json!({
        "pessoa": pessoa,
        "email": email,
        "nome": nome,
        "papel": papel,
        "escopo_acesso": escopo_acesso,
        "estado": estado,
        "senha_hash": senha_hash.unwrap_or_default(),
        "versao_seguranca": versao_seguranca,
        "criada_em": rfc3339_de_unix(criado_em),
        "atualizada_em": rfc3339_de_unix(atualizado_em),
    });
    para_json(&v)
}

fn sessao_web_row_para_json(r: &sqlx::sqlite::SqliteRow) -> Res<String> {
    let pessoa: String = r.try_get("pessoa").map_err(erro)?;
    let versao_seguranca: i64 = r.try_get("versao_seguranca").map_err(erro)?;
    let epoca_seguranca_global: i64 = r.try_get("epoca_seguranca_global").map_err(erro)?;
    let ip_criacao: String = r.try_get("ip_criacao").map_err(erro)?;
    let mfa_verificado_em: Option<i64> = r.try_get("mfa_verificado_em").map_err(erro)?;
    let mfa_metodo: Option<String> = r.try_get("mfa_metodo").map_err(erro)?;
    let criado_em: i64 = r.try_get("criado_em").map_err(erro)?;
    let ultimo_uso_em: i64 = r.try_get("ultimo_uso_em").map_err(erro)?;
    let expira_em: i64 = r.try_get("expira_em").map_err(erro)?;
    let revogada_em: Option<i64> = r.try_get("revogada_em").map_err(erro)?;
    let v = json!({
        "pessoa": pessoa,
        "criado_em": rfc3339_de_unix(criado_em),
        "expira_em": rfc3339_de_unix(expira_em),
        "ultimo_uso": rfc3339_de_unix(ultimo_uso_em),
        "criado_unix": criado_em,
        "expira_unix": expira_em,
        "ultimo_uso_unix": ultimo_uso_em,
        "revogada_unix": revogada_em,
        "versao_seguranca": versao_seguranca,
        "epoca_seguranca_global": epoca_seguranca_global,
        "ip_criacao": ip_criacao,
        "mfa_verificado_em": mfa_verificado_em,
        "mfa_metodo": mfa_metodo,
    });
    para_json(&v)
}

async fn listar_raw_conn(conn: &mut SqliteConnection, t: Tab) -> Res<Vec<(String, String)>> {
    let mut saida = Vec::new();
    match t {
        Tab::Meta => {
            let rows = sqlx::query("SELECT chave, valor_json FROM servico_meta ORDER BY chave")
                .fetch_all(&mut *conn)
                .await
                .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("chave").map_err(erro)?,
                    r.try_get("valor_json").map_err(erro)?,
                ));
            }
        }
        Tab::Nos => {
            let rows = sqlx::query("SELECT no_id, dados_json FROM servico_nos ORDER BY no_id")
                .fetch_all(&mut *conn)
                .await
                .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("no_id").map_err(erro)?,
                    r.try_get("dados_json").map_err(erro)?,
                ));
            }
        }
        Tab::Codigos => {
            let rows = sqlx::query(
                "SELECT resumo, dados_json FROM servico_pareamento_codigos ORDER BY resumo",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("resumo").map_err(erro)?,
                    r.try_get("dados_json").map_err(erro)?,
                ));
            }
        }
        Tab::Tentativas => {
            let rows =
                sqlx::query("SELECT id, dados_json FROM servico_pareamento_tentativas ORDER BY id")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("id").map_err(erro)?,
                    r.try_get("dados_json").map_err(erro)?,
                ));
            }
        }
        Tab::Sessoes => {
            let rows =
                sqlx::query("SELECT sessao_id, dados_json FROM servico_sessoes ORDER BY sessao_id")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("sessao_id").map_err(erro)?,
                    r.try_get("dados_json").map_err(erro)?,
                ));
            }
        }
        Tab::Permissoes => {
            let rows = sqlx::query(
                "SELECT sessao_id, pedido_id, dados_json FROM servico_permissoes ORDER BY sessao_id, pedido_id",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                let s: String = r.try_get("sessao_id").map_err(erro)?;
                let p: String = r.try_get("pedido_id").map_err(erro)?;
                let d: String = r.try_get("dados_json").map_err(erro)?;
                saida.push((format!("{s}\u{1f}{p}"), d));
            }
        }
        Tab::Credenciais => {
            let rows = sqlx::query(
                "SELECT resumo, dados_json FROM servico_ferramentas_credenciais ORDER BY resumo",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("resumo").map_err(erro)?,
                    r.try_get("dados_json").map_err(erro)?,
                ));
            }
        }
        Tab::Idem => {
            let rows = sqlx::query(
                "SELECT idempotency_key, resposta_json FROM idempotencia_http ORDER BY criado_em",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                saida.push((
                    r.try_get("idempotency_key").map_err(erro)?,
                    r.try_get("resposta_json").map_err(erro)?,
                ));
            }
        }
        Tab::Contas => {
            let rows = sqlx::query(
                "SELECT pessoa, email, nome, papel, escopo_acesso, estado, senha_hash, \
                        versao_seguranca, epoca_aparelhos, criado_em, atualizado_em \
                 FROM auth_contas ORDER BY pessoa",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                let pessoa: String = r.try_get("pessoa").map_err(erro)?;
                saida.push((pessoa, conta_row_para_json(&r)?));
            }
        }
        Tab::SessoesWeb => {
            let rows = sqlx::query(
                "SELECT sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, \
                        ip_criacao, ip_ultimo, ua_resumo, mfa_verificado_em, mfa_metodo, \
                        criado_em, ultimo_uso_em, expira_em, revogada_em \
                 FROM sessoes_web ORDER BY sessao_hash",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(erro)?;
            for r in rows {
                let h: String = r.try_get("sessao_hash").map_err(erro)?;
                saida.push((h, sessao_web_row_para_json(&r)?));
            }
        }
    }
    Ok(saida)
}

async fn gravar_valor_conn(
    conn: &mut SqliteConnection,
    t: Tab,
    k: &str,
    v_str: &str,
    v_val: &Value,
) -> Res<()> {
    let agora = crate::util::agora_unix();
    match t {
        Tab::Meta => {
            sqlx::query(
                "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
            )
            .bind(k)
            .bind(v_str)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Nos => {
            let dono = extrair_texto_json(v_val, "dono");
            let estado = extrair_texto_json(v_val, "estado");
            let ultimo_seq = extrair_i64_json(v_val, "ultimo_seq").max(0);
            let epoca = extrair_i64_json(v_val, "epoca").max(0);
            let criado_em = extrair_texto_json(v_val, "criado_em");
            sqlx::query(
                "INSERT INTO servico_nos (no_id, dono, estado, ultimo_seq, epoca, dados_json, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(no_id) DO UPDATE SET \
                     dono = excluded.dono, estado = excluded.estado, \
                     ultimo_seq = excluded.ultimo_seq, epoca = excluded.epoca, \
                     dados_json = excluded.dados_json, atualizado_em = excluded.atualizado_em",
            )
            .bind(k)
            .bind(&dono)
            .bind(&estado)
            .bind(ultimo_seq)
            .bind(epoca)
            .bind(v_str)
            .bind(&criado_em)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Codigos => {
            let criador = extrair_texto_json(v_val, "criador");
            let expira = extrair_i64_json(v_val, "expira_unix");
            sqlx::query(
                "INSERT INTO servico_pareamento_codigos (resumo, criado_por, expira_unix, dados_json) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(resumo) DO UPDATE SET \
                     criado_por = excluded.criado_por, expira_unix = excluded.expira_unix, \
                     dados_json = excluded.dados_json",
            )
            .bind(k)
            .bind(&criador)
            .bind(expira)
            .bind(v_str)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Tentativas => {
            let dono = extrair_texto_json(v_val, "criador");
            let expira = extrair_i64_json(v_val, "expira_unix");
            sqlx::query(
                "INSERT INTO servico_pareamento_tentativas (id, dono, expira_unix, dados_json) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(id) DO UPDATE SET \
                     dono = excluded.dono, expira_unix = excluded.expira_unix, \
                     dados_json = excluded.dados_json",
            )
            .bind(k)
            .bind(&dono)
            .bind(expira)
            .bind(v_str)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Sessoes => {
            let no_id = extrair_texto_json(v_val, "no");
            let dono = extrair_texto_json(v_val, "dono_sessao");
            let area_id = extrair_texto_json(v_val, "area");
            let estado = extrair_texto_json(v_val, "estado");
            sqlx::query(
                "INSERT INTO servico_sessoes (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(sessao_id) DO UPDATE SET \
                     no_id = excluded.no_id, dono_sessao = excluded.dono_sessao, \
                     area_id = excluded.area_id, estado = excluded.estado, \
                     dados_json = excluded.dados_json, atualizado_em = excluded.atualizado_em",
            )
            .bind(k)
            .bind(&no_id)
            .bind(&dono)
            .bind(&area_id)
            .bind(&estado)
            .bind(v_str)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
            let sessao_mae = extrair_texto_json(v_val, "sessao_mae");
            if !sessao_mae.is_empty() && sessao_mae != k {
                sqlx::query(
                    "INSERT INTO servico_sessoes_filhas (mae_sessao, filha_sessao) VALUES (?1, ?2) \
                     ON CONFLICT(mae_sessao, filha_sessao) DO NOTHING",
                )
                .bind(&sessao_mae)
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
            }
        }
        Tab::Permissoes => {
            let (s, p) = parse_chave_permissao(k);
            let no_id = extrair_texto_json(v_val, "no");
            sqlx::query(
                "INSERT INTO servico_permissoes (sessao_id, pedido_id, no_id, dados_json, criado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(sessao_id, pedido_id) DO UPDATE SET \
                     no_id = excluded.no_id, dados_json = excluded.dados_json",
            )
            .bind(s)
            .bind(p)
            .bind(&no_id)
            .bind(v_str)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Credenciais => {
            let sessao_id = extrair_texto_json(v_val, "sessao");
            let expira = extrair_i64_json(v_val, "expira_unix");
            sqlx::query(
                "INSERT INTO servico_ferramentas_credenciais (resumo, sessao_id, expira_unix, dados_json) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(resumo) DO UPDATE SET \
                     sessao_id = excluded.sessao_id, expira_unix = excluded.expira_unix, \
                     dados_json = excluded.dados_json",
            )
            .bind(k)
            .bind(&sessao_id)
            .bind(expira)
            .bind(v_str)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Idem => {
            let pessoa = extrair_texto_json(v_val, "pessoa");
            let rota = extrair_texto_json(v_val, "rota");
            let metodo = v_val
                .get("metodo")
                .and_then(Value::as_str)
                .filter(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"))
                .unwrap_or("POST");
            let kn = normalizar_chave_idem(k);
            let corpo_sha256 = v_val
                .get("corpo_sha256")
                .and_then(Value::as_str)
                .filter(|s| s.len() == 64)
                .map(str::to_owned)
                .unwrap_or_else(|| crate::util::sha256_hex(v_str.as_bytes()));
            let status_http = v_val
                .get("status_http")
                .and_then(Value::as_i64)
                .filter(|&s| (100..=599).contains(&s))
                .unwrap_or(102);
            let criado_em = v_val
                .get("criada_unix")
                .and_then(Value::as_i64)
                .or_else(|| v_val.get("criado_em").and_then(Value::as_i64))
                .unwrap_or(agora);
            sqlx::query(
                "INSERT INTO idempotencia_http \
                 (pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(pessoa, metodo, rota, idempotency_key) DO UPDATE SET \
                     corpo_sha256 = excluded.corpo_sha256, status_http = excluded.status_http, \
                     resposta_json = excluded.resposta_json",
            )
            .bind(&pessoa)
            .bind(metodo)
            .bind(&rota)
            .bind(&kn)
            .bind(&corpo_sha256)
            .bind(status_http)
            .bind(v_str)
            .bind(criado_em)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::Contas => {
            let pessoa = v_val
                .get("pessoa")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(k);
            let email_explicito = v_val.get("email").and_then(Value::as_str);
            // Preserva e-mail já gravado em `auth_contas` caso a escrita não informe outro.
            let email_existente: Option<String> =
                sqlx::query_scalar("SELECT email FROM auth_contas WHERE pessoa = ?1")
                    .bind(pessoa)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(erro)?;
            let email = match email_explicito {
                Some(e) if !e.trim().is_empty() => email_canonico_para_conta(pessoa, Some(e)),
                _ => email_existente.unwrap_or_else(|| email_canonico_para_conta(pessoa, None)),
            };
            let nome_raw = extrair_texto_json(v_val, "nome");
            let nome: String = if nome_raw.is_empty() {
                pessoa.chars().take(120).collect()
            } else {
                nome_raw.chars().take(120).collect()
            };
            let papel = match v_val.get("papel").and_then(Value::as_str) {
                Some("administrador") => "administrador",
                _ => "usuario",
            };
            let escopo_acesso = match v_val.get("escopo_acesso").and_then(Value::as_str) {
                Some("so_apps") if papel != "administrador" => "so_apps",
                _ => "completo",
            };
            let senha_opt = v_val
                .get("senha_hash")
                .and_then(Value::as_str)
                .filter(|s| s.starts_with("$argon2id$v=19$"));
            let estado = match v_val.get("estado").and_then(Value::as_str) {
                Some("convite_pendente") => "convite_pendente",
                Some("suspensa") => "suspensa",
                Some("ativa") if senha_opt.is_some() => "ativa",
                _ if senha_opt.is_some() => "ativa",
                _ => "convite_pendente",
            };
            let desativado_em = if estado == "suspensa" {
                Some(agora)
            } else {
                None
            };
            let versao_seguranca = v_val
                .get("versao_seguranca")
                .and_then(Value::as_i64)
                .unwrap_or(1)
                .max(1);
            let criado_em =
                unix_de_rfc3339_ou_agora(v_val.get("criada_em").and_then(Value::as_str));
            let atualizado_em =
                unix_de_rfc3339_ou_agora(v_val.get("atualizada_em").and_then(Value::as_str));
            sqlx::query(
                "INSERT INTO auth_contas \
                 (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
                  versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'local', ?7, ?8, 1, ?9, ?10, ?11) \
                 ON CONFLICT(pessoa) DO UPDATE SET \
                     email = excluded.email, \
                     nome = excluded.nome, \
                     papel = excluded.papel, \
                     escopo_acesso = excluded.escopo_acesso, \
                     estado = excluded.estado, \
                     senha_hash = COALESCE(excluded.senha_hash, auth_contas.senha_hash), \
                     versao_seguranca = MAX(auth_contas.versao_seguranca, excluded.versao_seguranca), \
                     atualizado_em = excluded.atualizado_em, \
                     desativado_em = excluded.desativado_em",
            )
            .bind(pessoa)
            .bind(&email)
            .bind(&nome)
            .bind(papel)
            .bind(escopo_acesso)
            .bind(estado)
            .bind(senha_opt)
            .bind(versao_seguranca)
            .bind(criado_em)
            .bind(atualizado_em)
            .bind(desativado_em)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
        }
        Tab::SessoesWeb => {
            let pessoa = extrair_texto_json(v_val, "pessoa");
            let criado_em = v_val
                .get("criado_unix")
                .or_else(|| v_val.get("criada_unix"))
                .and_then(Value::as_i64)
                .unwrap_or(agora);
            let ultimo_uso_em = v_val
                .get("ultimo_uso_unix")
                .and_then(Value::as_i64)
                .unwrap_or(criado_em);
            let expira_bruto = v_val
                .get("expira_unix")
                .and_then(Value::as_i64)
                .unwrap_or(criado_em.saturating_add(7 * 86_400));
            // Respeita o CHECK canônico do C3 (`expira_em > criado_em AND expira_em <= criado_em + 2592000`).
            let expira_em = expira_bruto
                .max(criado_em.saturating_add(1))
                .min(criado_em.saturating_add(2_592_000));
            let revogada_em = v_val
                .get("revogada_unix")
                .and_then(Value::as_i64)
                .or_else(|| {
                    if v_val
                        .get("revogada")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        Some(agora)
                    } else {
                        None
                    }
                });
            let versao_seguranca = v_val
                .get("versao_seguranca")
                .and_then(Value::as_i64)
                .unwrap_or(1)
                .max(1);
            let epoca_global = v_val
                .get("epoca_seguranca_global")
                .and_then(Value::as_i64)
                .unwrap_or(1)
                .max(1);
            let ip_criacao = extrair_texto_json(v_val, "ip_criacao");
            let mfa_verificado_em = v_val.get("mfa_verificado_em").and_then(Value::as_i64);
            let mfa_metodo = v_val
                .get("mfa_metodo")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let hash_64 = if k.len() == 64 {
                k.to_owned()
            } else {
                crate::util::sha256_hex(k.as_bytes())
            };
            sqlx::query(
                "INSERT INTO sessoes_web \
                 (sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, ip_criacao, \
                  ip_ultimo, ua_resumo, mfa_verificado_em, mfa_metodo, \
                  criado_em, ultimo_uso_em, expira_em, revogada_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5, '', ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(sessao_hash) DO UPDATE SET \
                     ultimo_uso_em = excluded.ultimo_uso_em, \
                     expira_em = excluded.expira_em, \
                     revogada_em = excluded.revogada_em, \
                     mfa_verificado_em = excluded.mfa_verificado_em, \
                     mfa_metodo = excluded.mfa_metodo",
            )
            .bind(&hash_64)
            .bind(&pessoa)
            .bind(versao_seguranca)
            .bind(epoca_global)
            .bind(&ip_criacao)
            .bind(mfa_verificado_em)
            .bind(mfa_metodo)
            .bind(criado_em)
            .bind(ultimo_uso_em)
            .bind(expira_em)
            .bind(revogada_em)
            .execute(&mut *conn)
            .await
            .map_err(erro)?;
            // M1-WIRE-2: sessão de navegador encerrada (Sair, revogação da
            // pessoa) leva junto as inscrições de push dela, na mesma transação.
            if revogada_em.is_some() {
                sqlx::query("DELETE FROM push_inscricoes WHERE sessao_web_hash = ?1")
                    .bind(&hash_64)
                    .execute(&mut *conn)
                    .await
                    .map_err(erro)?;
            }
        }
    }
    Ok(())
}

async fn remover_conn(conn: &mut SqliteConnection, t: Tab, k: &str) -> Res<()> {
    match t {
        Tab::Meta => {
            sqlx::query("DELETE FROM servico_meta WHERE chave = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Nos => {
            sqlx::query("DELETE FROM servico_nos WHERE no_id = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Codigos => {
            sqlx::query("DELETE FROM servico_pareamento_codigos WHERE resumo = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Tentativas => {
            sqlx::query("DELETE FROM servico_pareamento_tentativas WHERE id = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Sessoes => {
            sqlx::query("DELETE FROM servico_sessoes WHERE sessao_id = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Permissoes => {
            let (s, p) = parse_chave_permissao(k);
            sqlx::query("DELETE FROM servico_permissoes WHERE sessao_id = ?1 AND pedido_id = ?2")
                .bind(s)
                .bind(p)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Credenciais => {
            sqlx::query("DELETE FROM servico_ferramentas_credenciais WHERE resumo = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Idem => {
            let kn = normalizar_chave_idem(k);
            sqlx::query("DELETE FROM idempotencia_http WHERE idempotency_key = ?1")
                .bind(&kn)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::Contas => {
            sqlx::query("DELETE FROM auth_contas WHERE pessoa = ?1")
                .bind(k)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
        Tab::SessoesWeb => {
            let hash_64 = if k.len() == 64 {
                k.to_owned()
            } else {
                crate::util::sha256_hex(k.as_bytes())
            };
            sqlx::query("DELETE FROM sessoes_web WHERE sessao_hash = ?1")
                .bind(&hash_64)
                .execute(&mut *conn)
                .await
                .map_err(erro)?;
        }
    }
    Ok(())
}

/// Copia em ordem estrita todas as pendências de `eventos_outbox` → `eventos_consumo`
/// e de `servico_auditoria_outbox` → `registro` (idempotente por `seq_global` e por
/// `eventos_consumo_meta.ultimo_auditoria_outbox_id`, serializada por `trava_outbox`).
async fn drenar_outbox_async(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    trava_outbox: &tokio::sync::Mutex<()>,
) -> Res<(u64, u64)> {
    let _guarda = trava_outbox.lock().await;
    let mut eventos_copiados = 0u64;
    let mut auditoria_copiada = 0u64;
    let agora = crate::util::agora_unix();

    // 1. Outbox de eventos (`eventos_outbox` -> `eventos_consumo`)
    loop {
        let pendentes = sqlx::query(
            "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                    envelope_json, criado_em \
             FROM eventos_outbox \
             WHERE copiado_em IS NULL \
             ORDER BY seq_global ASC \
             LIMIT 500",
        )
        .fetch_all(pool_nucleo)
        .await
        .map_err(erro)?;

        if pendentes.is_empty() {
            break;
        }

        let mut ultimo_seq = 0i64;
        // D3 (Z3): escrita exclusiva desde o início, como a tx imediata dos repositórios: a
        // deferred subia de leitura para escrita no meio e dava `SQLITE_BUSY` sob contenção.
        let mut tx_ev = pool_eventos
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(erro)?;
        for r in &pendentes {
            let seq_global: i64 = r.try_get("seq_global").map_err(erro)?;
            let evento_id: Option<i64> = r.try_get("evento_id").map_err(erro)?;
            let sessao_id: String = r.try_get("sessao_id").map_err(erro)?;
            let no_id: String = r.try_get("no_id").map_err(erro)?;
            let area_id: String = r.try_get("area_id").map_err(erro)?;
            let pessoa: String = r.try_get("pessoa").map_err(erro)?;
            let nome: String = r.try_get("nome").map_err(erro)?;
            let hora: String = r.try_get("hora").map_err(erro)?;
            let envelope_json: String = r.try_get("envelope_json").map_err(erro)?;
            let criado_em: i64 = r.try_get("criado_em").map_err(erro)?;
            let tam = envelope_json.len() as i64;
            sqlx::query(
                "INSERT INTO eventos_consumo \
                 (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                  envelope_json, tamanho_bytes, criado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(seq_global) DO NOTHING",
            )
            .bind(seq_global)
            .bind(evento_id)
            .bind(&sessao_id)
            .bind(&no_id)
            .bind(&area_id)
            .bind(&pessoa)
            .bind(&nome)
            .bind(&hora)
            .bind(&envelope_json)
            .bind(tam)
            .bind(criado_em)
            .execute(&mut *tx_ev)
            .await
            .map_err(erro)?;
            ultimo_seq = seq_global;
            eventos_copiados += 1;
        }
        tx_ev.commit().await.map_err(erro)?;

        // Marca como copiado e remove entradas antigas já copiadas (`AUTOINCREMENT` preserva `sqlite_sequence`).
        sqlx::query(
            "UPDATE eventos_outbox SET copiado_em = ?1 WHERE seq_global <= ?2 AND copiado_em IS NULL",
        )
        .bind(agora)
        .bind(ultimo_seq)
        .execute(pool_nucleo)
        .await
        .map_err(erro)?;

        if pendentes.len() < 500 {
            break;
        }
    }

    // Poda linhas do outbox já copiadas há mais de 60 s (mantendo o último seq_global em sqlite_sequence).
    sqlx::query("DELETE FROM eventos_outbox WHERE copiado_em IS NOT NULL AND copiado_em < ?1")
        .bind(agora.saturating_sub(60))
        .execute(pool_nucleo)
        .await
        .map_err(erro)?;

    // 2. Outbox de auditoria (`servico_auditoria_outbox` -> `registro` em `eventos.db`),
    // deduplicado atomicamente via `eventos_consumo_meta.ultimo_auditoria_outbox_id` para resistir
    // tanto a drenagens concorrentes quanto a queda entre `tx_ev.commit()` e `DELETE`.
    loop {
        let pendentes = sqlx::query(
            "SELECT id, email, via, acao, alvo, detalhe, em \
             FROM servico_auditoria_outbox \
             WHERE copiado_em IS NULL \
             ORDER BY id ASC \
             LIMIT 500",
        )
        .fetch_all(pool_nucleo)
        .await
        .map_err(erro)?;

        if pendentes.is_empty() {
            break;
        }

        let mut ultimo_id = 0i64;
        // D3 (Z3): escrita exclusiva desde o início, como a tx imediata dos repositórios: a
        // deferred subia de leitura para escrita no meio e dava `SQLITE_BUSY` sob contenção.
        let mut tx_ev = pool_eventos
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(erro)?;
        let ultimo_ja_copiado: i64 = sqlx::query_scalar(
            "SELECT COALESCE(ultimo_auditoria_outbox_id, 0) FROM eventos_consumo_meta WHERE id = 1",
        )
        .fetch_optional(&mut *tx_ev)
        .await
        .map_err(erro)?
        .unwrap_or(0);
        let mut novo_marco = ultimo_ja_copiado;
        for r in &pendentes {
            let id: i64 = r.try_get("id").map_err(erro)?;
            ultimo_id = id;
            if id <= ultimo_ja_copiado {
                continue;
            }
            let email: String = r.try_get("email").map_err(erro)?;
            let via: String = r.try_get("via").map_err(erro)?;
            let acao: String = r.try_get("acao").map_err(erro)?;
            let alvo: String = r.try_get("alvo").map_err(erro)?;
            let detalhe: String = r.try_get("detalhe").map_err(erro)?;
            let em: i64 = r.try_get("em").map_err(erro)?;
            sqlx::query(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(&email)
            .bind(&via)
            .bind(&acao)
            .bind(&alvo)
            .bind(&detalhe)
            .bind(em)
            .execute(&mut *tx_ev)
            .await
            .map_err(erro)?;
            if id > novo_marco {
                novo_marco = id;
            }
            auditoria_copiada += 1;
        }
        if novo_marco > ultimo_ja_copiado {
            sqlx::query(
                "UPDATE eventos_consumo_meta SET ultimo_auditoria_outbox_id = ?1 WHERE id = 1",
            )
            .bind(novo_marco)
            .execute(&mut *tx_ev)
            .await
            .map_err(erro)?;
        }
        tx_ev.commit().await.map_err(erro)?;

        sqlx::query("DELETE FROM servico_auditoria_outbox WHERE id <= ?1")
            .bind(ultimo_id)
            .execute(pool_nucleo)
            .await
            .map_err(erro)?;

        if pendentes.len() < 500 {
            break;
        }
    }

    Ok((eventos_copiados, auditoria_copiada))
}

/// Guarda de partida (`CM-2`): impede subir o serviço ou gravar contas enquanto houver
/// arquivos `.redb` legados ou `nucleo-n2/bancos/*.db` pendentes de `servico importar-redb`.
fn verificar_legado_pendente(pasta_bancos: &Path) -> Res<()> {
    let mut pendentes: Vec<String> = Vec::new();
    for nome in ["estado.redb", "eventos.redb"] {
        let p = pasta_bancos.join(nome);
        if p.exists() {
            pendentes.push(p.display().to_string());
        }
    }
    if let Some(pai) = pasta_bancos.parent() {
        let n2 = pai.join("nucleo-n2").join("bancos");
        for nome in ["nucleo.db", "eventos.db", "busca.db"] {
            let p = n2.join(nome);
            if p.is_file() {
                pendentes.push(p.display().to_string());
            }
        }
    }
    if !pendentes.is_empty() {
        return Err(format!(
            "banco: migração legada pendente ({}); execute `servico importar-redb --config <arquivo.toml>` antes de iniciar",
            pendentes.join(", ")
        ));
    }
    Ok(())
}

/// : lê em sequência `nucleo.db`, `eventos.db` e `busca.db` (e os `-wal`) para o cache de
/// páginas do sistema, antes de o SQLite abrir. Com o cache frio (depois de pressão de memória),
/// o `PRAGMA quick_check` da subida lê as páginas fora de ordem e levava dezenas de segundos;
/// com o arquivo já lido em sequência, leva menos de um. A conferência continua inteira: isto
/// só antecipa a leitura. Devolve os bytes lidos; erro de leitura não impede a subida (o SQLite
/// abre e confere como antes).
///
/// **Só antes de qualquer conexão SQLite deste processo nesses arquivos:** fechar um descritor
/// do mesmo arquivo solta as travas POSIX que o SQLite tenha nele. Por isso quem chama é só o
/// `executar`, logo depois da trava da pasta e antes do `Srv::novo`.
pub fn aquecer_cache_bancos(pasta: &Path) -> u64 {
    use std::io::Read;
    let mut total = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    for nome in [
        "nucleo.db",
        "nucleo.db-wal",
        "eventos.db",
        "eventos.db-wal",
        "busca.db",
        "busca.db-wal",
    ] {
        let caminho = pasta.join(nome);
        // Só arquivo comum: link simbólico é recusado depois pelo próprio `abrir_conjunto`.
        let comum = std::fs::symlink_metadata(&caminho).is_ok_and(|m| m.file_type().is_file());
        if !comum {
            continue;
        }
        let Ok(mut f) = std::fs::File::open(&caminho) else {
            continue;
        };
        loop {
            match f.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n as u64,
            }
        }
    }
    total
}

/// Quantos eventos a poda da retenção (S-38) apaga por transação de escrita em `eventos.db`.
pub const LOTE_PODA_EVENTOS: usize = 200;

/// Quantas entradas de `servico_eventos_dedup` a poda inspeciona/apaga por lote em `nucleo.db`.
pub const LOTE_PODA_DEDUP: usize = 500;

/// Folga depois de cada lote da poda, para as outras gravações entrarem.
pub const FOLGA_ENTRE_LOTES_PODA: std::time::Duration = std::time::Duration::from_millis(25);

/// Um lote da poda: apaga as linhas `(seq_global, evento_id, tamanho_bytes)` de `eventos_consumo`
/// numa transação curta e, depois dela, as entradas de `servico_eventos_dedup` dos eventos que
/// saíram. Devolve `(apagados, bytes)` só do que foi de fato removido.
async fn apagar_lote_de_eventos(
    pool_eventos: &SqlitePool,
    pool_nucleo: &SqlitePool,
    lote: &[(i64, Option<i64>, i64)],
) -> Res<(u64, u64)> {
    if lote.is_empty() {
        return Ok((0, 0));
    }
    let (mut n, mut bytes) = (0u64, 0u64);
    let mut ids_apagados: Vec<i64> = Vec::with_capacity(lote.len());
    // `BEGIN IMMEDIATE`: escrita desde o início, sem subir de leitura para escrita no meio.
    let mut tx_e = pool_eventos
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(erro)?;
    for (seq_global, evento_id, tamanho) in lote {
        let r = sqlx::query("DELETE FROM eventos_consumo WHERE seq_global = ?1")
            .bind(seq_global)
            .execute(&mut *tx_e)
            .await
            .map_err(erro)?;
        // Outra passada (a rota de administrador) pode ter apagado a linha depois da leitura.
        if r.rows_affected() == 0 {
            continue;
        }
        n += 1;
        bytes = bytes.saturating_add((*tamanho).max(0) as u64);
        if let Some(id) = evento_id {
            ids_apagados.push(*id);
        }
    }
    tx_e.commit().await.map_err(erro)?;

    if !ids_apagados.is_empty() {
        let mut tx_n = pool_nucleo
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(erro)?;
        for id in ids_apagados {
            sqlx::query("DELETE FROM servico_eventos_dedup WHERE evento_id = ?1")
                .bind(id)
                .execute(&mut *tx_n)
                .await
                .map_err(erro)?;
        }
        tx_n.commit().await.map_err(erro)?;
    }
    Ok((n, bytes))
}

impl Banco {
    pub fn abrir(pasta: &Path) -> Res<Banco> {
        Self::abrir_com_raiz(pasta, None)
    }

    pub fn abrir_com_raiz(pasta: &Path, raiz_areas: Option<&Path>) -> Res<Banco> {
        pasta_privada(pasta)?;
        verificar_legado_pendente(pasta)?;
        let ponte = PonteSync::nova()?;
        let trava_outbox = Arc::new(tokio::sync::Mutex::new(()));
        let trava_init = trava_outbox.clone();
        let pasta_buf = pasta.to_path_buf();
        let pasta_abrir = pasta_buf.clone();
        let raiz_buf = raiz_areas.map(Path::to_path_buf);
        let conferir_no_boot = std::env::var_os("ORQ_QUICK_CHECK_BOOT").is_some_and(|v| v == "1");
        let existia_nao_vazio = |nome: &str| {
            std::fs::symlink_metadata(pasta_abrir.join(nome))
                .is_ok_and(|m| m.file_type().is_file() && m.len() > 0)
        };
        let existia_nucleo = existia_nao_vazio("nucleo.db");
        let existia_eventos = existia_nao_vazio("eventos.db");
        let existia_busca = existia_nao_vazio("busca.db");
        let conjunto = ponte.executar(move |rt| {
            rt.block_on(async move {
                let c = abrir_conjunto_bancos_com_raiz_e_integridade(
                    &pasta_abrir,
                    raiz_buf.as_deref(),
                    conferir_no_boot,
                )
                .await
                .map_err(|e| format!("banco: {}", e.mensagem))?;
                let conferido_nucleo =
                    conferir_no_boot || !existia_nucleo || !c.nucleo.snapshots.is_empty();
                let conferido_eventos =
                    conferir_no_boot || !existia_eventos || !c.eventos.snapshots.is_empty();
                let conferido_busca =
                    conferir_no_boot || !existia_busca || !c.busca.snapshots.is_empty();
                let migraram: Vec<&str> = [
                    (!c.nucleo.snapshots.is_empty()).then_some("nucleo.db"),
                    (!c.eventos.snapshots.is_empty()).then_some("eventos.db"),
                    (!c.busca.snapshots.is_empty()).then_some("busca.db"),
                ]
                .into_iter()
                .flatten()
                .collect();
                if !migraram.is_empty() {
                    crate::util::registrar(&format!(
                        "bancos: migração aplicada em {} (integridade conferida no boot; demais bancos conferidos pós-subida)",
                        migraram.join(", ")
                    ));
                }
                let mut adiar: Vec<(&'static str, SqlitePool)> = Vec::new();
                if !conferido_nucleo {
                    adiar.push(("nucleo.db", c.nucleo.pool.clone()));
                }
                if !conferido_eventos {
                    adiar.push(("eventos.db", c.eventos.pool.clone()));
                }
                if !conferido_busca {
                    adiar.push(("busca.db", c.busca.pool.clone()));
                }
                if !adiar.is_empty() {
                    rt.spawn(async move {
                        for (nome, pool) in adiar {
                            if let Err(e) = conferir_integridade(&pool).await {
                                crate::util::registrar(&format!(
                                    "integridade pós-subida ({nome}): {}",
                                    e.mensagem
                                ));
                            }
                        }
                    });
                }
                // Garante permissão restrita 0700 na pasta de bancos do `servico` (S-37 / TC3-02).
                std::fs::set_permissions(&pasta_abrir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("pasta {}: {e}", pasta_abrir.display()))?;
                // Recuperação na partida: drena qualquer evento/auditoria pendente do outbox (CM-2.4).
                let _ = drenar_outbox_async(&c.nucleo.pool, &c.eventos.pool, &trava_init).await?;
                // Sincroniza contador `ultimo_evento_id` no `nucleo.db` e piso AUTOINCREMENT de
                // `eventos_outbox` com `max(ultimo_evento_id, MAX(seq_global))` de `eventos.db`
                // (defesa em profundidade contra lacunas de retenção S-38).
                let ult_ev: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(ultimo_evento_id), 0) FROM eventos_consumo_meta WHERE id = 1",
                )
                .fetch_one(&c.eventos.pool)
                .await
                .map_err(erro)?;
                let max_seq_ev: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo",
                )
                .fetch_one(&c.eventos.pool)
                .await
                .map_err(erro)?;
                let piso_seq = ult_ev.max(max_seq_ev);
                if piso_seq > 0 {
                    let seq_atual_outbox: i64 = sqlx::query_scalar(
                        "SELECT COALESCE(seq, 0) FROM sqlite_sequence WHERE name = 'eventos_outbox'",
                    )
                    .fetch_optional(&c.nucleo.pool)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                    if seq_atual_outbox < piso_seq {
                        let agora = crate::util::agora_unix();
                        let hora = crate::util::agora();
                        sqlx::query(
                            "INSERT INTO eventos_outbox \
                             (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em, copiado_em) \
                             VALUES (?1, NULL, '', '', '', '', 'boot.marcador', ?2, '{}', ?3, ?3) \
                             ON CONFLICT(seq_global) DO NOTHING",
                        )
                        .bind(piso_seq)
                        .bind(&hora)
                        .bind(agora)
                        .execute(&c.nucleo.pool)
                        .await
                        .map_err(erro)?;
                        sqlx::query(
                            "DELETE FROM eventos_outbox WHERE seq_global = ?1 AND nome = 'boot.marcador'",
                        )
                        .bind(piso_seq)
                        .execute(&c.nucleo.pool)
                        .await
                        .map_err(erro)?;
                    }
                }
                if ult_ev > 0 {
                    let atual_meta: i64 = sqlx::query_scalar(
                        "SELECT COALESCE(CAST(valor_json AS INTEGER), 0) FROM servico_meta WHERE chave = 'ultimo_evento_id'",
                    )
                    .fetch_optional(&c.nucleo.pool)
                    .await
                    .map_err(erro)?
                    .unwrap_or(0);
                    if ult_ev > atual_meta {
                        sqlx::query(
                            "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES ('ultimo_evento_id', ?1, ?2) \
                             ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
                        )
                        .bind(ult_ev.to_string())
                        .bind(crate::util::agora_unix())
                        .execute(&c.nucleo.pool)
                        .await
                        .map_err(erro)?;
                    }
                }
                Ok(c)
            })
        })?;
        Ok(Banco {
            pasta: pasta_buf,
            conjunto,
            ponte,
            trava_outbox,
        })
    }

    pub fn pasta(&self) -> &Path {
        &self.pasta
    }

    pub fn conjunto(&self) -> &ConjuntoBancos {
        &self.conjunto
    }

    pub fn pool_nucleo(&self) -> &SqlitePool {
        &self.conjunto.nucleo.pool
    }

    pub fn pool_eventos(&self) -> &SqlitePool {
        &self.conjunto.eventos.pool
    }

    /// Quantas leituras e gravações síncronas já atravessaram a ponte para o runtime do banco
    /// desde a abertura. Cada travessia segura o fio de quem chama (`block_in_place` numa
    /// tarefa assíncrona), então rota quente tem de manter este número fixo por pedido, sem
    /// crescer com o tamanho da resposta: é o que os testes de regressão conferem.
    pub fn travessias_da_ponte(&self) -> u64 {
        self.ponte
            .travessias
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Executa um futuro assíncrono no runtime dedicado do banco sem abrir transação exclusiva.
    pub fn executar_async<R, Fut>(&self, f: impl FnOnce() -> Fut + Send) -> Res<R>
    where
        R: Send,
        Fut: std::future::Future<Output = Res<R>> + Send,
    {
        self.ponte.executar(|rt| rt.block_on(f()))
    }

    /// Eventos persistidos sem sessão (ex.: `agente_conta.*`, `limite.*`) destinados à `pessoa`
    /// a partir de `desde_seq` (`C10-32.1`, `TC10-33`).
    pub fn eventos_consumo_pessoa_desde(
        &self,
        pessoa: &str,
        desde_seq: u64,
        limite: usize,
    ) -> Res<Vec<(u64, String, Value)>> {
        let pool_e = self.conjunto.eventos.pool.clone();
        let p = pessoa.to_owned();
        let lim = limite.min(1000) as i64;
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let rows = sqlx::query(
                    "SELECT seq_global, nome, envelope_json \
                       FROM eventos_consumo \
                      WHERE sessao_id = '' AND pessoa = ?1 AND seq_global > ?2 \
                      ORDER BY seq_global ASC LIMIT ?3",
                )
                .bind(&p)
                .bind(desde_seq as i64)
                .bind(lim)
                .fetch_all(&pool_e)
                .await
                .map_err(erro)?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let sg: i64 = r.try_get("seq_global").map_err(erro)?;
                    let nome: String = r.try_get("nome").map_err(erro)?;
                    let raw: String = r.try_get("envelope_json").map_err(erro)?;
                    if let Ok(v) = de_json::<Value>(&raw) {
                        out.push((sg.max(0) as u64, nome, v));
                    }
                }
                Ok(out)
            })
        })
    }

    pub fn ler<T: DeserializeOwned>(&self, t: Tab, k: &str) -> Res<Option<T>> {
        let pool = self.conjunto.nucleo.pool.clone();
        let chave = k.to_owned();
        let raw = self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let mut conn = pool.acquire().await.map_err(erro)?;
                ler_valor_raw_conn(&mut conn, t, &chave).await
            })
        })?;
        match raw {
            Some(s) => Ok(Some(de_json(&s)?)),
            None => Ok(None),
        }
    }

    pub fn listar<T: DeserializeOwned>(&self, t: Tab) -> Res<Vec<(String, T)>> {
        let pool = self.conjunto.nucleo.pool.clone();
        let linhas = self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let mut conn = pool.acquire().await.map_err(erro)?;
                listar_raw_conn(&mut conn, t).await
            })
        })?;
        let mut saida = Vec::with_capacity(linhas.len());
        for (k, s) in linhas {
            if let Ok(x) = de_json(&s) {
                saida.push((k, x));
            }
        }
        Ok(saida)
    }

    pub fn gravar<T: Serialize>(&self, t: Tab, k: &str, v: &T) -> Res<()> {
        let val = serde_json::to_value(v).map_err(erro)?;
        let raw = para_json(&val)?;
        let chave = k.to_owned();
        self.transacao(move |tx| {
            let (conn, rt) = tx.conexao();
            rt.block_on(gravar_valor_conn(conn, t, &chave, &raw, &val))
        })
    }

    /// Uma transação atômica `BEGIN IMMEDIATE` no `nucleo.db`.
    /// Se a transação gravou itens de outbox, drena-os ao `eventos.db` imediatamente após o `COMMIT`.
    pub fn transacao<R, F>(&self, f: F) -> Res<R>
    where
        R: Send,
        F: FnOnce(&mut Tx<'_>) -> Res<R> + Send,
    {
        let pool_n = self.conjunto.nucleo.pool.clone();
        let pool_e = self.conjunto.eventos.pool.clone();
        let trava = self.trava_outbox.clone();
        self.ponte.executar(move |rt| {
            // `PoolConnection::drop` no sqlx 0.8 agenda retorno ao pool via `tokio::spawn`,
            // exigindo contexto Tokio ativo ao soltar a conexão em qualquer caminho (inclusive erro).
            struct ConnNoRt<'a> {
                conn: Option<sqlx::pool::PoolConnection<sqlx::Sqlite>>,
                rt: &'a tokio::runtime::Handle,
            }
            impl Drop for ConnNoRt<'_> {
                fn drop(&mut self) {
                    let _g = self.rt.enter();
                    drop(self.conn.take());
                }
            }
            let (res, drenar) = {
                let mut guarda = ConnNoRt {
                    conn: Some(rt.block_on(pool_n.acquire()).map_err(erro)?),
                    rt,
                };
                let conn = guarda
                    .conn
                    .as_mut()
                    .ok_or_else(|| "banco: conexão indisponível".to_owned())?;
                rt.block_on(sqlx::raw_sql("BEGIN IMMEDIATE").execute(&mut **conn))
                    .map_err(erro)?;
                let mut tx = Tx {
                    conn: &mut *conn,
                    rt,
                    tem_outbox_eventos: false,
                    tem_outbox_auditoria: false,
                };
                match f(&mut tx) {
                    Ok(v) => {
                        let precisa_drenar = tx.tem_outbox_eventos || tx.tem_outbox_auditoria;
                        if let Err(e) = rt.block_on(sqlx::raw_sql("COMMIT").execute(&mut **conn)) {
                            let _ = rt.block_on(sqlx::raw_sql("ROLLBACK").execute(&mut **conn));
                            return Err(erro(e));
                        }
                        (v, precisa_drenar)
                    }
                    Err(e) => {
                        let _ = rt.block_on(sqlx::raw_sql("ROLLBACK").execute(&mut **conn));
                        return Err(e);
                    }
                }
            };
            if drenar && !pausar_outbox_para_teste() {
                let mut res_drenar = rt.block_on(drenar_outbox_async(&pool_n, &pool_e, &trava));
                if let Err(ref e) = res_drenar
                    && (e.contains("database is locked") || e.contains("(code: 5)"))
                {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    res_drenar = rt.block_on(drenar_outbox_async(&pool_n, &pool_e, &trava));
                }
                if let Err(e) = res_drenar {
                    crate::util::registrar(&format!("erro ao drenar outbox para eventos.db: {e}"));
                }
            }
            Ok(res)
        })
    }

    /// Drena manualmente o outbox transacional (`eventos_outbox` e `servico_auditoria_outbox`)
    /// para `eventos.db` (`eventos_consumo` e `registro`).
    pub fn repassar_outbox(&self) -> Res<(u64, u64)> {
        let pool_n = self.conjunto.nucleo.pool.clone();
        let pool_e = self.conjunto.eventos.pool.clone();
        let trava = self.trava_outbox.clone();
        self.ponte
            .executar(move |rt| rt.block_on(drenar_outbox_async(&pool_n, &pool_e, &trava)))
    }

    /// Trilha de auditoria append-only (`registro` em `eventos.db`, via outbox transacional).
    pub fn auditar(&self, mut registro: Value) {
        if registro.get("hora").is_none() {
            registro["hora"] = Value::String(crate::util::agora());
        }
        let r = self.transacao(move |tx| auditar(tx, &registro));
        if let Err(e) = r {
            crate::util::registrar(&format!("falha ao gravar auditoria: {e}"));
        }
    }

    pub fn auditoria(&self) -> Res<Vec<Value>> {
        let _ = self.repassar_outbox();
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let rows = sqlx::query("SELECT detalhe FROM registro ORDER BY id ASC")
                    .fetch_all(&pool_e)
                    .await
                    .map_err(erro)?;
                let mut v = Vec::with_capacity(rows.len());
                for r in rows {
                    let d: String = r.try_get("detalhe").map_err(erro)?;
                    if let Ok(j) = serde_json::from_str::<Value>(&d) {
                        v.push(j);
                    }
                }
                Ok(v)
            })
        })
    }

    /// Grava um lote de eventos do contrato E executa a atualização de estado/projeção
    /// na **mesma transação atômica** do `nucleo.db` (`CM-2.4`), e em seguida copia o outbox
    /// para `eventos_consumo` no `eventos.db`.
    ///
    /// Deduplicação atômica por `(no, epoca, seq)` via `servico_eventos_dedup`: reenvio do
    /// mesmo evento mantém o mesmo `(seq_global, evento_id)` e devolve `novo = false`.
    pub fn gravar_lote_e_estado<F>(
        &self,
        no: &str,
        lote: &[Value],
        atualizar_estado: F,
    ) -> Res<Vec<EventoGravado>>
    where
        F: FnOnce(&mut Tx<'_>, &[EventoGravado]) -> Res<()> + Send,
    {
        let no_s = no.to_owned();
        let lote_v = lote.to_vec();
        self.transacao(move |tx| {
            let agora = crate::util::agora_unix();
            let mut saida = Vec::with_capacity(lote_v.len());
            let mut gravou_algum = false;

            for e in &lote_v {
                let epoca = e["epoca"].as_str().unwrap_or_default();
                let seq = e["seq"].as_i64().unwrap_or(0);
                let existente: Option<(i64, i64)> = {
                    let (conn, rt) = tx.conexao();
                    rt.block_on(
                        sqlx::query_as(
                            "SELECT evento_id, seq_global FROM servico_eventos_dedup \
                             WHERE no_id = ?1 AND epoca = ?2 AND seq = ?3",
                        )
                        .bind(&no_s)
                        .bind(epoca)
                        .bind(seq)
                        .fetch_optional(&mut *conn),
                    )
                    .map_err(erro)?
                };
                if let Some((ev_id, sg)) = existente {
                    let mut env = e.clone();
                    env["evento_id"] = Value::from(ev_id as u64);
                    env["no"] = Value::String(no_s.clone());
                    saida.push(EventoGravado {
                        seq_global: sg as u64,
                        evento_id: ev_id as u64,
                        envelope: env,
                        novo: false,
                    });
                    continue;
                }

                let sessao_id = e["sessao"].as_str().unwrap_or_default();
                let nome = e["nome"].as_str().unwrap_or("evento");
                let hora = e["hora"].as_str().unwrap_or_default();
                let area_id = e["dados"]["area"]
                    .as_str()
                    .or_else(|| e["area"].as_str())
                    .unwrap_or_default();

                // Atribui `seq_global` via AUTOINCREMENT no outbox e usa o mesmo número
                // como `evento_id` para que `id: g1:<seq_global>` e `evento_id` do
                // histórico/SSE coincidam exatamente (CM-2.4, CM-29).
                let sg: i64 = {
                    let (conn, rt) = tx.conexao();
                    rt.block_on(
                        sqlx::query_scalar(
                            "INSERT INTO eventos_outbox \
                             (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
                             VALUES (NULL, ?1, ?2, ?3, '', ?4, ?5, '', ?6) \
                             RETURNING seq_global",
                        )
                        .bind(sessao_id)
                        .bind(&no_s)
                        .bind(area_id)
                        .bind(nome)
                        .bind(hora)
                        .bind(agora)
                        .fetch_one(&mut *conn),
                    )
                    .map_err(erro)?
                };
                let ev_id = sg;
                let mut env = e.clone();
                env["evento_id"] = Value::from(ev_id as u64);
                env["no"] = Value::String(no_s.clone());
                let env_str = para_json(&env)?;

                {
                    let (conn, rt) = tx.conexao();
                    rt.block_on(
                        sqlx::query(
                            "UPDATE eventos_outbox SET evento_id = ?1, envelope_json = ?2 WHERE seq_global = ?1",
                        )
                        .bind(sg)
                        .bind(&env_str)
                        .execute(&mut *conn),
                    )
                    .map_err(erro)?;
                }

                {
                    let (conn, rt) = tx.conexao();
                    rt.block_on(
                        sqlx::query(
                            "INSERT INTO servico_eventos_dedup \
                             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                             ON CONFLICT(no_id, epoca, seq) DO NOTHING",
                        )
                        .bind(&no_s)
                        .bind(epoca)
                        .bind(seq)
                        .bind(ev_id)
                        .bind(sg)
                        .bind(sessao_id)
                        .bind(agora)
                        .execute(&mut *conn),
                    )
                    .map_err(erro)?;
                }

                gravou_algum = true;
                saida.push(EventoGravado {
                    seq_global: sg as u64,
                    evento_id: ev_id as u64,
                    envelope: env,
                    novo: true,
                });
            }

            if gravou_algum {
                tx.tem_outbox_eventos = true;
                let ultimo_gravado = saida
                    .iter()
                    .map(|g| g.evento_id)
                    .max()
                    .unwrap_or(0);
                let (conn, rt) = tx.conexao();
                rt.block_on(
                    sqlx::query(
                        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                         VALUES ('ultimo_evento_id', ?1, ?2) \
                         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
                    )
                    .bind(ultimo_gravado.to_string())
                    .bind(agora)
                    .execute(&mut *conn),
                )
                .map_err(erro)?;
            }

            atualizar_estado(tx, &saida)?;
            Ok(saida)
        })
    }

    /// Grava um evento de sistema (aviso, mudança de área/nó/leitura) no outbox transacional
    /// e copia para `eventos_consumo` com `seq_global` monotônico (`CM-29`).
    pub fn publicar_aviso_outbox(
        &self,
        nome: &str,
        area_id: &str,
        pessoa: &str,
        no_id: &str,
        dados: &Value,
    ) -> Res<u64> {
        let nome_s = nome.to_owned();
        let area_s = area_id.to_owned();
        let pessoa_s = pessoa.to_owned();
        let no_s = no_id.to_owned();
        let env_str = para_json(dados)?;
        self.transacao(move |tx| {
            let agora = crate::util::agora_unix();
            let hora = crate::util::agora();
            let sg: i64 = {
                let (conn, rt) = tx.conexao();
                rt.block_on(
                    sqlx::query_scalar(
                        "INSERT INTO eventos_outbox \
                         (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
                         VALUES (NULL, '', ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                         RETURNING seq_global",
                    )
                    .bind(&no_s)
                    .bind(&area_s)
                    .bind(&pessoa_s)
                    .bind(&nome_s)
                    .bind(&hora)
                    .bind(&env_str)
                    .bind(agora)
                    .fetch_one(&mut *conn),
                )
                .map_err(erro)?
            };
            tx.tem_outbox_eventos = true;
            Ok(sg as u64)
        })
    }

    /// Grava um evento sintético de sessão (ex.: `thread.troca_*`) no outbox transacional,
    /// atribuindo `evento_id = seq_global` para coexistir em ordem estritamente monotônica com
    /// os eventos vindos do nó (`CM-29`).
    pub fn publicar_evento_sintetico_sessao(
        &self,
        sessao_id: &str,
        no_id: &str,
        area_id: &str,
        pessoa: &str,
        nome: &str,
        dados: &Value,
    ) -> Res<(u64, Value)> {
        let sess_s = sessao_id.to_owned();
        let no_s = no_id.to_owned();
        let area_s = area_id.to_owned();
        let pessoa_s = pessoa.to_owned();
        let nome_s = nome.to_owned();
        let dados_v = dados.clone();
        self.transacao(move |tx| {
            let agora = crate::util::agora_unix();
            let hora = crate::util::agora();
            let sg: i64 = {
                let (conn, rt) = tx.conexao();
                rt.block_on(
                    sqlx::query_scalar(
                        "INSERT INTO eventos_outbox \
                         (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
                         VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, '', ?7) \
                         RETURNING seq_global",
                    )
                    .bind(&sess_s)
                    .bind(&no_s)
                    .bind(&area_s)
                    .bind(&pessoa_s)
                    .bind(&nome_s)
                    .bind(&hora)
                    .bind(agora)
                    .fetch_one(&mut *conn),
                )
                .map_err(erro)?
            };
            let ev_id = sg as u64;
            let env = serde_json::json!({
                "evento_id": ev_id,
                "sessao": sess_s,
                "no": no_s,
                "nome": nome_s,
                "hora": hora,
                "dados": dados_v,
            });
            let env_str = para_json(&env)?;
            {
                let (conn, rt) = tx.conexao();
                rt.block_on(
                    sqlx::query(
                        "UPDATE eventos_outbox SET evento_id = ?1, envelope_json = ?2 WHERE seq_global = ?1",
                    )
                    .bind(sg)
                    .bind(&env_str)
                    .execute(&mut *conn),
                )
                .map_err(erro)?;
            }
            {
                let (conn, rt) = tx.conexao();
                rt.block_on(
                    sqlx::query(
                        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                         VALUES ('ultimo_evento_id', ?1, ?2) \
                         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
                    )
                    .bind(ev_id.to_string())
                    .bind(agora)
                    .execute(&mut *conn),
                )
                .map_err(erro)?;
            }
            tx.tem_outbox_eventos = true;
            Ok((ev_id, env))
        })
    }

    /// Consulta a tabela unificada `idempotencia_http` por `(pessoa, metodo, rota, key)` (`CM-31`).
    pub fn ler_idempotencia_http(
        &self,
        pessoa: &str,
        metodo: &str,
        rota: &str,
        chave_bruta: &str,
    ) -> Res<Option<RegistroIdempotenciaHttp>> {
        let pool = self.conjunto.nucleo.pool.clone();
        let p = pessoa.to_owned();
        let m = metodo.to_owned();
        let r = rota.to_owned();
        let k = normalizar_chave_idem(chave_bruta);
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let row = sqlx::query(
                    "SELECT pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em \
                     FROM idempotencia_http \
                     WHERE pessoa = ?1 AND metodo = ?2 AND rota = ?3 AND idempotency_key = ?4",
                )
                .bind(&p)
                .bind(&m)
                .bind(&r)
                .bind(&k)
                .fetch_optional(&pool)
                .await
                .map_err(erro)?;
                match row {
                    None => Ok(None),
                    Some(rw) => Ok(Some(RegistroIdempotenciaHttp {
                        pessoa: rw.try_get("pessoa").map_err(erro)?,
                        metodo: rw.try_get("metodo").map_err(erro)?,
                        rota: rw.try_get("rota").map_err(erro)?,
                        idempotency_key: rw.try_get("idempotency_key").map_err(erro)?,
                        corpo_sha256: rw.try_get("corpo_sha256").map_err(erro)?,
                        status_http: rw.try_get::<i64, _>("status_http").map_err(erro)? as u16,
                        resposta_json: rw.try_get("resposta_json").map_err(erro)?,
                        criado_em: rw.try_get("criado_em").map_err(erro)?,
                    })),
                }
            })
        })
    }

    /// Grava ou atualiza resposta na tabela unificada `idempotencia_http` (`CM-31`).
    #[allow(clippy::too_many_arguments)]
    pub fn gravar_idempotencia_http(
        &self,
        pessoa: &str,
        metodo: &str,
        rota: &str,
        chave_bruta: &str,
        corpo_sha256: &str,
        status_http: u16,
        resposta_json: &str,
    ) -> Res<()> {
        let p = pessoa.to_owned();
        let m = metodo.to_owned();
        let r = rota.to_owned();
        let k = normalizar_chave_idem(chave_bruta);
        let h = corpo_sha256.to_owned();
        let resp = resposta_json.to_owned();
        self.transacao(move |tx| {
            let agora = crate::util::agora_unix();
            let (conn, rt) = tx.conexao();
            rt.block_on(
                sqlx::query(
                    "INSERT INTO idempotencia_http \
                     (pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT(pessoa, metodo, rota, idempotency_key) DO UPDATE SET \
                         corpo_sha256 = excluded.corpo_sha256, \
                         status_http = excluded.status_http, \
                         resposta_json = excluded.resposta_json",
                )
                .bind(&p)
                .bind(&m)
                .bind(&r)
                .bind(&k)
                .bind(&h)
                .bind(i64::from(status_http))
                .bind(&resp)
                .bind(agora)
                .execute(&mut *conn),
            )
            .map_err(erro)?;
            Ok(())
        })
    }

    /// Histórico paginado de uma sessão por `evento_id > desde` (`C-20`), devolvendo
    /// `(eventos, max_seq_global_no_mesmo_snapshot)` sob uma única transação de leitura WAL.
    /// Garante que uma conversa recém-aberta vazia jamais receba um `seq_atual` posterior ao
    /// instante da consulta (evitando perder eventos que cheguem na abertura, revisão `2208` B1).
    pub fn eventos_da_sessao_com_cursor(
        &self,
        sessao: &str,
        desde: u64,
        limite: usize,
    ) -> Res<(Vec<EventoSessao>, u64)> {
        let pool_e = self.conjunto.eventos.pool.clone();
        let s = sessao.to_owned();
        let lim = limite as i64;
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let mut tx = pool_e.begin().await.map_err(erro)?;
                let seq_snap: i64 =
                    sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(erro)?;
                let rows = sqlx::query(
                    "SELECT seq_global, evento_id, envelope_json \
                     FROM eventos_consumo \
                     WHERE sessao_id = ?1 AND evento_id IS NOT NULL AND evento_id > ?2 \
                     ORDER BY evento_id ASC \
                     LIMIT ?3",
                )
                .bind(&s)
                .bind(desde as i64)
                .bind(lim)
                .fetch_all(&mut *tx)
                .await
                .map_err(erro)?;
                let _ = tx.commit().await;
                let mut saida = Vec::with_capacity(rows.len());
                for r in rows {
                    let sg: i64 = r.try_get("seq_global").map_err(erro)?;
                    let eid: i64 = r.try_get("evento_id").map_err(erro)?;
                    let env_s: String = r.try_get("envelope_json").map_err(erro)?;
                    if let Ok(j) = serde_json::from_str::<Value>(&env_s) {
                        saida.push((sg as u64, eid as u64, j));
                    }
                }
                Ok((saida, seq_snap.max(0) as u64))
            })
        })
    }

    /// Histórico paginado de uma sessão por `evento_id > desde` (`C-20`), devolvendo
    /// `(seq_global, evento_id, envelope)`.
    pub fn eventos_da_sessao(
        &self,
        sessao: &str,
        desde: u64,
        limite: usize,
    ) -> Res<Vec<EventoSessao>> {
        self.eventos_da_sessao_com_cursor(sessao, desde, limite)
            .map(|(v, _)| v)
    }

    /// Histórico paginado unificado de múltiplas sessões da mesma thread por `evento_id > desde`,
    /// ordenado por `evento_id` crescente, capturando `seq_snap` na mesma transação WAL.
    pub fn eventos_das_sessoes_com_cursor(
        &self,
        sessoes: &[String],
        desde: u64,
        limite: usize,
    ) -> Res<(Vec<EventoSessao>, u64)> {
        if sessoes.is_empty() || limite == 0 {
            let seq = self.ultimo_seq_global()?;
            return Ok((Vec::new(), seq));
        }
        if sessoes.len() == 1 {
            return self.eventos_da_sessao_com_cursor(&sessoes[0], desde, limite);
        }
        let pool_e = self.conjunto.eventos.pool.clone();
        let lista = sessoes.to_vec();
        let lim = limite as i64;
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let mut tx = pool_e.begin().await.map_err(erro)?;
                let seq_snap: i64 =
                    sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(erro)?;
                let mut todos = Vec::new();
                for s in &lista {
                    let rows = sqlx::query(
                        "SELECT seq_global, evento_id, envelope_json \
                         FROM eventos_consumo \
                         WHERE sessao_id = ?1 AND evento_id IS NOT NULL AND evento_id > ?2 \
                         ORDER BY evento_id ASC \
                         LIMIT ?3",
                    )
                    .bind(s)
                    .bind(desde as i64)
                    .bind(lim)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(erro)?;
                    for r in rows {
                        let sg: i64 = r.try_get("seq_global").map_err(erro)?;
                        let eid: i64 = r.try_get("evento_id").map_err(erro)?;
                        let env_s: String = r.try_get("envelope_json").map_err(erro)?;
                        if let Ok(j) = serde_json::from_str::<Value>(&env_s) {
                            todos.push((sg as u64, eid as u64, j));
                        }
                    }
                }
                let _ = tx.commit().await;
                todos.sort_by_key(|(sg, eid, _)| (*eid, *sg));
                todos.truncate(limite);
                Ok((todos, seq_snap.max(0) as u64))
            })
        })
    }

    /// Retomada SSE por cursor público `seq_global > desde_seq` (`CM-29`) para uma sessão
    /// específica ou conjunto de sessões autorizadas. Devolve `(seq_global, evento_id, envelope)`.
    pub fn eventos_consumo_sessoes_desde(
        &self,
        sessoes: &[String],
        desde_seq: u64,
        limite: usize,
    ) -> Res<Vec<(u64, u64, Value)>> {
        if sessoes.is_empty() || limite == 0 {
            return Ok(Vec::new());
        }
        let pool_e = self.conjunto.eventos.pool.clone();
        let lista = sessoes.to_vec();
        let lim = limite as i64;
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let mut todos = Vec::new();
                for s in &lista {
                    let rows = sqlx::query(
                        "SELECT seq_global, evento_id, envelope_json \
                         FROM eventos_consumo \
                         WHERE sessao_id = ?1 AND seq_global > ?2 AND evento_id IS NOT NULL \
                         ORDER BY seq_global ASC \
                         LIMIT ?3",
                    )
                    .bind(s)
                    .bind(desde_seq as i64)
                    .bind(lim)
                    .fetch_all(&pool_e)
                    .await
                    .map_err(erro)?;
                    for r in rows {
                        let sg: i64 = r.try_get("seq_global").map_err(erro)?;
                        let eid: i64 = r.try_get("evento_id").map_err(erro)?;
                        let env_s: String = r.try_get("envelope_json").map_err(erro)?;
                        if let Ok(j) = serde_json::from_str::<Value>(&env_s) {
                            todos.push((sg as u64, eid as u64, j));
                        }
                    }
                }
                todos.sort_by_key(|(sg, _, _)| *sg);
                todos.truncate(limite);
                Ok(todos)
            })
        })
    }

    /// Maior `seq_global` gravado em `eventos_consumo` (O(1) via PRIMARY KEY).
    pub fn ultimo_seq_global(&self) -> Res<u64> {
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let v: i64 =
                    sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
                        .fetch_one(&pool_e)
                        .await
                        .map_err(erro)?;
                Ok(v.max(0) as u64)
            })
        })
    }

    /// Hora (Unix segundos, relógio do servidor) em que `seq_global` foi gravado (`CM-31 F-3`).
    pub fn hora_do_evento_global(&self, seq_global: u64) -> Res<Option<i64>> {
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                sqlx::query_scalar("SELECT criado_em FROM eventos_consumo WHERE seq_global = ?1")
                    .bind(seq_global as i64)
                    .fetch_optional(&pool_e)
                    .await
                    .map_err(erro)
            })
        })
    }

    /// S-38: apaga, das sessões dadas, os eventos com `nome` na lista e gravados antes de
    /// `antes_de` (`None`: todos). Devolve `(apagados, bytes)`.
    ///
    /// A escrita de `eventos.db` é uma só para o servidor inteiro, então a poda não a segura
    /// enquanto procura o que apagar:
    /// - os candidatos são lidos fora de transação de escrita (em WAL a leitura não trava quem
    ///   grava), pelo índice `(sessao_id, nome, evento_id)`, que só visita as linhas apagáveis;
    /// - com `antes_de`, se o evento mais antigo do banco já é mais novo que o corte, nem as
    ///   sessões são lidas;
    /// - a remoção vai em lotes de [`LOTE_PODA_EVENTOS`], cada um na sua transação
    ///   `BEGIN IMMEDIATE`, com [`FOLGA_ENTRE_LOTES_PODA`] de folga depois de cada um. Sem a
    ///   folga a poda retoma a trava antes de quem espera tentar de novo (o SQLite não tem fila
    ///   justa) e as outras gravações estouram o `busy_timeout`.
    ///
    /// Sessão sem candidato não abre transação de escrita. Um erro no meio deixa gravados os
    /// lotes anteriores; a próxima passada continua de onde parou.
    pub fn descartar_eventos(
        &self,
        sessoes: &[String],
        nomes: &[&str],
        antes_de: Option<i64>,
    ) -> Res<(u64, u64)> {
        if sessoes.is_empty() || nomes.is_empty() {
            return Ok((0, 0));
        }
        let pool_e = self.conjunto.eventos.pool.clone();
        let pool_n = self.conjunto.nucleo.pool.clone();
        let lista = sessoes.to_vec();
        let nomes: Vec<String> = nomes.iter().map(|n| (*n).to_owned()).collect();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                if let Some(lim) = antes_de {
                    // O(log n) pelo índice `(criado_em, seq_global)`: nada antigo, nada a ler.
                    let mais_antigo: Option<i64> =
                        sqlx::query_scalar("SELECT MIN(criado_em) FROM eventos_consumo")
                            .fetch_one(&pool_e)
                            .await
                            .map_err(erro)?;
                    if mais_antigo.is_none_or(|m| m >= lim) {
                        return Ok((0, 0));
                    }
                }
                let marcas = vec!["?"; nomes.len()].join(", ");
                let mut sql = format!(
                    "SELECT seq_global, evento_id, tamanho_bytes FROM eventos_consumo \
                     WHERE sessao_id = ? AND nome IN ({marcas})"
                );
                if antes_de.is_some() {
                    sql.push_str(" AND criado_em < ?");
                }
                sql.push_str(" ORDER BY seq_global");
                let (mut n, mut bytes) = (0u64, 0u64);
                for s in &lista {
                    let mut consulta = sqlx::query_as::<_, (i64, Option<i64>, i64)>(&sql).bind(s);
                    for nome in &nomes {
                        consulta = consulta.bind(nome);
                    }
                    if let Some(lim) = antes_de {
                        consulta = consulta.bind(lim);
                    }
                    let candidatos = consulta.fetch_all(&pool_e).await.map_err(erro)?;
                    for lote in candidatos.chunks(LOTE_PODA_EVENTOS) {
                        let (apagados, tamanho) =
                            apagar_lote_de_eventos(&pool_e, &pool_n, lote).await?;
                        n = n.saturating_add(apagados);
                        bytes = bytes.saturating_add(tamanho);
                        tokio::time::sleep(FOLGA_ENTRE_LOTES_PODA).await;
                    }
                }
                Ok((n, bytes))
            })
        })
    }

    /// S-38: tamanho lógico dos eventos gravados (leitura O(1) do contador mantido por gatilho).
    pub fn bytes_de_eventos(&self) -> Res<u64> {
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let v: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(total_bytes, 0) FROM eventos_consumo_meta WHERE id = 1",
                )
                .fetch_optional(&pool_e)
                .await
                .map_err(erro)?
                .unwrap_or(0);
                Ok(v.max(0) as u64)
            })
        })
    }

    /// O maior `evento_id` de uma sessão (0 sem eventos), via índice `(sessao_id, evento_id)`.
    pub fn ultimo_evento_da_sessao(&self, s: &str) -> Res<u64> {
        let pool_e = self.conjunto.eventos.pool.clone();
        let sessao = s.to_owned();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let v: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(evento_id), 0) FROM eventos_consumo \
                     WHERE sessao_id = ?1 AND evento_id IS NOT NULL",
                )
                .bind(&sessao)
                .fetch_one(&pool_e)
                .await
                .map_err(erro)?;
                Ok(v.max(0) as u64)
            })
        })
    }

    pub fn contar_eventos(&self) -> Res<u64> {
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let v: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(total_linhas, 0) FROM eventos_consumo_meta WHERE id = 1",
                )
                .fetch_optional(&pool_e)
                .await
                .map_err(erro)?
                .unwrap_or(0);
                Ok(v.max(0) as u64)
            })
        })
    }

    pub fn tem_filhas(&self, mae: &str) -> Res<bool> {
        let pool = self.conjunto.nucleo.pool.clone();
        let m = mae.to_owned();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let achou: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM servico_sessoes_filhas WHERE mae_sessao = ?1 LIMIT 1",
                )
                .bind(&m)
                .fetch_optional(&pool)
                .await
                .map_err(erro)?;
                Ok(achou.is_some())
            })
        })
    }

    pub fn filhas_de(&self, mae: &str) -> Res<Vec<String>> {
        let pool = self.conjunto.nucleo.pool.clone();
        let m = mae.to_owned();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                sqlx::query_scalar(
                    "SELECT filha_sessao FROM servico_sessoes_filhas WHERE mae_sessao = ?1 ORDER BY filha_sessao",
                )
                .bind(&m)
                .fetch_all(&pool)
                .await
                .map_err(erro)
            })
        })
    }

    pub fn pendentes_da_sessao(&self, sessao: &str) -> Res<usize> {
        let pool = self.conjunto.nucleo.pool.clone();
        let s = sessao.to_owned();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let rows =
                    sqlx::query("SELECT dados_json FROM servico_permissoes WHERE sessao_id = ?1")
                        .bind(&s)
                        .fetch_all(&pool)
                        .await
                        .map_err(erro)?;
                let mut n = 0usize;
                for r in rows {
                    let d: String = r.try_get("dados_json").map_err(erro)?;
                    if let Ok(p) = serde_json::from_str::<Value>(&d)
                        && p["pendente"] == true
                    {
                        n += 1;
                    }
                }
                Ok(n)
            })
        })
    }

    ///  P4: as esperas abertas (trocas `entregue`) de cada sessão, pela sessão de quem
    /// espera; a árvore (`sessao.equipe`) as mostra.
    pub fn esperas_das_sessoes(
        &self,
        sessoes: &[String],
    ) -> Res<std::collections::HashMap<String, Vec<nucleo_equipe::empresa::esperas::EsperaResposta>>>
    {
        let pool = self.conjunto.nucleo.pool.clone();
        let s = sessoes.to_vec();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                nucleo_equipe::empresa::esperas::esperas_por_sessao(&pool, &s)
                    .await
                    .map_err(|e| erro(e.mensagem))
            })
        })
    }

    /// Leitura da época global de segurança (`auth_instalacao_estado`, padrão 1).
    pub fn epoca_seguranca_global(&self) -> Res<i64> {
        let pool = self.conjunto.nucleo.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let v: Option<i64> = sqlx::query_scalar(
                    "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1",
                )
                .fetch_optional(&pool)
                .await
                .map_err(erro)?;
                Ok(v.unwrap_or(1).max(1))
            })
        })
    }

    /// S-39: escrita + leitura O(1) nos bancos unificados (sem varredura em rota quente).
    /// Usa pulso monotônico (nanossegundos + contador) para garantir escrita real no WAL
    /// mesmo em chamadas sucessivas no mesmo segundo (ex.: detecção imediata de `ENOSPC`).
    pub fn saude(&self) -> Res<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static PULSO: AtomicU64 = AtomicU64::new(0);
        let seq = PULSO.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let marca = format!("{ns}:{seq}");
        self.gravar(META, "saude", &marca)?;
        let _: Option<String> = self.ler(META, "saude")?;
        let pool_n = self.conjunto.nucleo.pool.clone();
        let pool_e = self.conjunto.eventos.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let _: i64 = sqlx::query_scalar("SELECT 1")
                    .fetch_one(&pool_n)
                    .await
                    .map_err(erro)?;
                let _: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(total_linhas, 0) FROM eventos_consumo_meta WHERE id = 1",
                )
                .fetch_optional(&pool_e)
                .await
                .map_err(erro)?
                .unwrap_or(0);
                Ok(())
            })
        })
    }
}

/// Gancho de teste (nunca ativo sem variável explícita): impede drenar o outbox logo após o COMMIT
/// para provar recuperação pós-queda (`CTM-25`).
fn pausar_outbox_para_teste() -> bool {
    std::env::var_os("ORQ_TESTE_PAUSAR_OUTBOX").is_some_and(|v| v == "1")
}

pub fn ler<T: DeserializeOwned>(tx: &mut Tx<'_>, t: Tab, k: &str) -> Res<Option<T>> {
    let raw = {
        let (conn, rt) = tx.conexao();
        rt.block_on(ler_valor_raw_conn(conn, t, k))?
    };
    match raw {
        Some(s) => Ok(Some(de_json(&s)?)),
        None => Ok(None),
    }
}

pub fn gravar<T: Serialize>(tx: &mut Tx<'_>, t: Tab, k: &str, v: &T) -> Res<()> {
    let val = serde_json::to_value(v).map_err(erro)?;
    let raw = para_json(&val)?;
    let (conn, rt) = tx.conexao();
    rt.block_on(gravar_valor_conn(conn, t, k, &raw, &val))
}

pub fn remover(tx: &mut Tx<'_>, t: Tab, k: &str) -> Res<()> {
    let (conn, rt) = tx.conexao();
    rt.block_on(remover_conn(conn, t, k))
}

pub fn registrar_vinculo_tx(tx: &mut Tx<'_>, mae: &str, filha: &str) -> Res<()> {
    if mae.is_empty() || filha.is_empty() || mae == filha {
        return Ok(());
    }
    let (conn, rt) = tx.conexao();
    rt.block_on(
        sqlx::query(
            "INSERT INTO servico_sessoes_filhas (mae_sessao, filha_sessao) VALUES (?1, ?2) \
             ON CONFLICT(mae_sessao, filha_sessao) DO NOTHING",
        )
        .bind(mae)
        .bind(filha)
        .execute(&mut *conn),
    )
    .map_err(erro)?;
    Ok(())
}

pub fn remover_vinculo_tx(tx: &mut Tx<'_>, mae: &str, filha: &str) -> Res<()> {
    if mae.is_empty() || filha.is_empty() {
        return Ok(());
    }
    let (conn, rt) = tx.conexao();
    rt.block_on(
        sqlx::query(
            "DELETE FROM servico_sessoes_filhas WHERE mae_sessao = ?1 AND filha_sessao = ?2",
        )
        .bind(mae)
        .bind(filha)
        .execute(&mut *conn),
    )
    .map_err(erro)?;
    Ok(())
}

/// Migra o índice `servico_sessoes_filhas` e o campo `sessao_mae` das filhas diretas de `antiga`
/// para `nova` (ex.: troca cross-motor por limite). Devolve os IDs migrados.
pub fn migrar_filhas_tx(tx: &mut Tx<'_>, antiga: &str, nova: &str) -> Res<Vec<String>> {
    if antiga.is_empty() || nova.is_empty() || antiga == nova {
        return Ok(Vec::new());
    }
    let filhas: Vec<String> = {
        let (conn, rt) = tx.conexao();
        rt.block_on(
            sqlx::query_scalar(
                "SELECT filha_sessao FROM servico_sessoes_filhas \
                  WHERE mae_sessao = ?1 ORDER BY filha_sessao",
            )
            .bind(antiga)
            .fetch_all(&mut *conn),
        )
        .map_err(erro)?
    };
    let mut migradas = Vec::new();
    for fid in filhas {
        if fid == nova || fid == antiga {
            continue;
        }
        registrar_vinculo_tx(tx, nova, &fid)?;
        remover_vinculo_tx(tx, antiga, &fid)?;
        if let Some(mut f) = ler::<Value>(tx, SESSOES, &fid)?
            && f.get("sessao_mae").and_then(Value::as_str) == Some(antiga)
        {
            f["sessao_mae"] = Value::String(nova.to_owned());
            gravar(tx, SESSOES, &fid, &f)?;
        }
        migradas.push(fid);
    }
    Ok(migradas)
}

pub fn auditar(tx: &mut Tx<'_>, registro: &Value) -> Res<()> {
    let mut r = registro.clone();
    if r.get("hora").is_none() {
        r["hora"] = Value::String(crate::util::agora());
    }
    let email = r
        .get("pessoa")
        .or_else(|| r.get("por"))
        .or_else(|| r.get("criador"))
        .and_then(Value::as_str)
        .unwrap_or("sistema")
        .to_owned();
    let acao = r
        .get("tipo")
        .and_then(Value::as_str)
        .unwrap_or("servico.evento")
        .to_owned();
    let alvo = r
        .get("no")
        .or_else(|| r.get("sessao"))
        .or_else(|| r.get("tentativa"))
        .or_else(|| r.get("area"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let detalhe = para_json(&r)?;
    let em = crate::util::agora_unix().saturating_mul(1000);
    {
        let (conn, rt) = tx.conexao();
        rt.block_on(
            sqlx::query(
                "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
                 VALUES (?1, 'servico', ?2, ?3, ?4, ?5)",
            )
            .bind(&email)
            .bind(&acao)
            .bind(&alvo)
            .bind(&detalhe)
            .bind(em)
            .execute(&mut *conn),
        )
        .map_err(erro)?;
    }
    tx.tem_outbox_auditoria = true;
    Ok(())
}

pub fn listar_tx<T: DeserializeOwned>(tx: &mut Tx<'_>, t: Tab) -> Res<Vec<(String, T)>> {
    let linhas = {
        let (conn, rt) = tx.conexao();
        rt.block_on(listar_raw_conn(conn, t))?
    };
    let mut saida = Vec::with_capacity(linhas.len());
    for (k, s) in linhas {
        if let Ok(x) = de_json(&s) {
            saida.push((k, x));
        }
    }
    Ok(saida)
}

/// Lista credenciais de ferramentas de uma sessão específica usando `idx_servico_cred_sessao`.
pub fn listar_credenciais_da_sessao_tx<T: DeserializeOwned>(
    tx: &mut Tx<'_>,
    sessao_id: &str,
) -> Res<Vec<(String, T)>> {
    let linhas: Vec<(String, String)> = {
        let (conn, rt) = tx.conexao();
        let rows = rt
            .block_on(
                sqlx::query(
                    "SELECT resumo, dados_json FROM servico_ferramentas_credenciais \
                     WHERE sessao_id = ?1 ORDER BY resumo",
                )
                .bind(sessao_id)
                .fetch_all(&mut *conn),
            )
            .map_err(erro)?;
        let mut v = Vec::with_capacity(rows.len());
        for r in rows {
            v.push((
                r.try_get("resumo").map_err(erro)?,
                r.try_get("dados_json").map_err(erro)?,
            ));
        }
        v
    };
    let mut saida = Vec::with_capacity(linhas.len());
    for (k, s) in linhas {
        if let Ok(x) = de_json(&s) {
            saida.push((k, x));
        }
    }
    Ok(saida)
}

/// Lista credenciais de ferramentas ainda não expiradas usando `idx_servico_cred_expira`.
pub fn listar_credenciais_ativas_tx<T: DeserializeOwned>(
    tx: &mut Tx<'_>,
    agora_unix: i64,
) -> Res<Vec<(String, T)>> {
    let linhas: Vec<(String, String)> = {
        let (conn, rt) = tx.conexao();
        let rows = rt
            .block_on(
                sqlx::query(
                    "SELECT resumo, dados_json FROM servico_ferramentas_credenciais \
                     WHERE expira_unix > ?1 ORDER BY resumo",
                )
                .bind(agora_unix)
                .fetch_all(&mut *conn),
            )
            .map_err(erro)?;
        let mut v = Vec::with_capacity(rows.len());
        for r in rows {
            v.push((
                r.try_get("resumo").map_err(erro)?,
                r.try_get("dados_json").map_err(erro)?,
            ));
        }
        v
    };
    let mut saida = Vec::with_capacity(linhas.len());
    for (k, s) in linhas {
        if let Ok(x) = de_json(&s) {
            saida.push((k, x));
        }
    }
    Ok(saida)
}

/// Remove credenciais vencidas ou revogadas antes de `limite_corte` (`agora - segredos_s`).
pub fn limpar_credenciais_tx(tx: &mut Tx<'_>, limite_corte: i64) -> Res<u64> {
    let (conn, rt) = tx.conexao();
    let r1 = rt
        .block_on(
            sqlx::query("DELETE FROM servico_ferramentas_credenciais WHERE expira_unix < ?1")
                .bind(limite_corte)
                .execute(&mut *conn),
        )
        .map_err(erro)?;
    let r2 = rt
        .block_on(
            sqlx::query(
                "DELETE FROM servico_ferramentas_credenciais \
                 WHERE json_extract(dados_json, '$.revogada_unix') IS NOT NULL \
                   AND CAST(json_extract(dados_json, '$.revogada_unix') AS INTEGER) < ?1",
            )
            .bind(limite_corte)
            .execute(&mut *conn),
        )
        .map_err(erro)?;
    Ok(r1.rows_affected().saturating_add(r2.rows_affected()))
}

/// Remove chaves antigas da tabela `idempotencia_http` (`criado_em + validade_s < agora`).
pub fn limpar_idempotencia_tx(tx: &mut Tx<'_>, limite_criado_em: i64) -> Res<u64> {
    let (conn, rt) = tx.conexao();
    let res = rt
        .block_on(
            sqlx::query("DELETE FROM idempotencia_http WHERE criado_em < ?1")
                .bind(limite_criado_em)
                .execute(&mut *conn),
        )
        .map_err(erro)?;
    Ok(res.rows_affected())
}

impl Banco {
    /// Remove entradas antigas (`criado_em < limite_criado_em`) de `servico_eventos_dedup`,
    /// preservando sempre o maior `seq` de cada `(no_id, epoca)` para manter a monotonicidade
    /// e a proteção contra replay após a poda.
    ///
    /// A poda percorre o índice da chave primária `(no_id, epoca, seq)` sem índice adicional:
    /// - descobre cada grupo `(no_id, epoca)` e seu `MAX(seq)` fora de transação de escrita;
    /// - lê janelas de até [`LOTE_PODA_DEDUP`] linhas em ordem crescente de `seq` a partir do
    ///   índice (pulando eventuais buracos de `seq`) sempre com `seq < max_seq`;
    /// - para o grupo na primeira janela sem nenhuma linha vencida (sem abrir escrita);
    /// - quando há linhas vencidas na janela, apaga apenas aquele trecho numa transação curta
    ///   `BEGIN IMMEDIATE` e solta a trava com [`FOLGA_ENTRE_LOTES_PODA`] antes da próxima janela.
    pub fn limpar_eventos_dedup(&self, limite_criado_em: i64) -> Res<u64> {
        let pool_n = self.conjunto.nucleo.pool.clone();
        self.ponte.executar(move |rt| {
            rt.block_on(async move {
                let lote_i64 = i64::try_from(LOTE_PODA_DEDUP).unwrap_or(500);
                // Descoberta de grupos `(no_id, epoca)` por busca no índice primário (sem varrer
                // a tabela inteira): duas buscas O(log n) por grupo, fora de transação de escrita.
                let mut grupos: Vec<(String, String, i64)> = Vec::new();
                let mut ultimo_grupo: Option<(String, String)> = None;
                loop {
                    let proximo: Option<(String, String)> = match ultimo_grupo.as_ref() {
                        None => sqlx::query_as(
                            "SELECT no_id, epoca FROM servico_eventos_dedup \
                             ORDER BY no_id, epoca LIMIT 1",
                        )
                        .fetch_optional(&pool_n)
                        .await
                        .map_err(erro)?,
                        Some((no_id, epoca)) => sqlx::query_as(
                            "SELECT no_id, epoca FROM servico_eventos_dedup \
                             WHERE (no_id, epoca) > (?1, ?2) \
                             ORDER BY no_id, epoca LIMIT 1",
                        )
                        .bind(no_id)
                        .bind(epoca)
                        .fetch_optional(&pool_n)
                        .await
                        .map_err(erro)?,
                    };
                    let Some((no_id, epoca)) = proximo else {
                        break;
                    };
                    let max_seq: Option<i64> = sqlx::query_scalar(
                        "SELECT MAX(seq) FROM servico_eventos_dedup \
                         WHERE no_id = ?1 AND epoca = ?2",
                    )
                    .bind(&no_id)
                    .bind(&epoca)
                    .fetch_one(&pool_n)
                    .await
                    .map_err(erro)?;
                    if let Some(max_seq) = max_seq {
                        grupos.push((no_id.clone(), epoca.clone(), max_seq));
                    }
                    ultimo_grupo = Some((no_id, epoca));
                }

                let mut total = 0u64;
                for (no_id, epoca, max_seq) in grupos {
                    let mut cursor: Option<i64> = None;
                    loop {
                        let janela: Vec<(i64, i64)> = match cursor {
                            None => sqlx::query_as(
                                "SELECT seq, criado_em FROM servico_eventos_dedup \
                                 WHERE no_id = ?1 AND epoca = ?2 AND seq < ?3 \
                                 ORDER BY seq LIMIT ?4",
                            )
                            .bind(&no_id)
                            .bind(&epoca)
                            .bind(max_seq)
                            .bind(lote_i64)
                            .fetch_all(&pool_n)
                            .await
                            .map_err(erro)?,
                            Some(apos_seq) => sqlx::query_as(
                                "SELECT seq, criado_em FROM servico_eventos_dedup \
                                 WHERE no_id = ?1 AND epoca = ?2 AND seq > ?3 AND seq < ?4 \
                                 ORDER BY seq LIMIT ?5",
                            )
                            .bind(&no_id)
                            .bind(&epoca)
                            .bind(apos_seq)
                            .bind(max_seq)
                            .bind(lote_i64)
                            .fetch_all(&pool_n)
                            .await
                            .map_err(erro)?,
                        };
                        let Some(&(ultimo_lido, _)) = janela.last() else {
                            break;
                        };
                        let mut primeiro_vencido: Option<i64> = None;
                        let mut ultimo_vencido: Option<i64> = None;
                        for &(seq, criado_em) in &janela {
                            if criado_em < limite_criado_em {
                                if primeiro_vencido.is_none() {
                                    primeiro_vencido = Some(seq);
                                }
                                ultimo_vencido = Some(seq);
                            }
                        }
                        let (Some(seq_ini), Some(seq_fim)) = (primeiro_vencido, ultimo_vencido)
                        else {
                            // Primeira janela sem nenhuma linha vencida: encerra o grupo sem pedir
                            // a trava de escrita.
                            break;
                        };
                        let mut tx = pool_n.begin_with("BEGIN IMMEDIATE").await.map_err(erro)?;
                        let res = sqlx::query(
                            "DELETE FROM servico_eventos_dedup \
                             WHERE no_id = ?1 AND epoca = ?2 \
                               AND seq >= ?3 AND seq <= ?4 AND criado_em < ?5",
                        )
                        .bind(&no_id)
                        .bind(&epoca)
                        .bind(seq_ini)
                        .bind(seq_fim)
                        .bind(limite_criado_em)
                        .execute(&mut *tx)
                        .await
                        .map_err(erro)?;
                        tx.commit().await.map_err(erro)?;
                        total = total.saturating_add(res.rows_affected());
                        tokio::time::sleep(FOLGA_ENTRE_LOTES_PODA).await;
                        if janela.len() < LOTE_PODA_DEDUP {
                            break;
                        }
                        cursor = Some(ultimo_lido);
                    }
                }
                Ok(total)
            })
        })
    }
}

#[cfg(test)]
mod testes_limpar_dedup {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limpa_dedup_antigo_preservando_ultimo_seq_e_recentes() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Banco::abrir(dir.path()).expect("abrir banco");
        let pool = banco.pool_nucleo().clone();
        let agora = 1_000_000i64;
        let corte = agora - 7 * 86_400;

        // Época A: 3 antigas (seq 1, 2, 3) -> deve manter só seq 3 (MAX).
        for seq in 1..=3i64 {
            sqlx::query(
                "INSERT INTO servico_eventos_dedup (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
                 VALUES ('no-a', 'ep-1', ?1, ?1, ?1, 's1', ?2)",
            )
            .bind(seq)
            .bind(corte - 100)
            .execute(&pool)
            .await
            .expect("ins A");
        }
        // Época B: 1 antiga (seq 10) e 1 recente (seq 11) -> remove seq 10, mantém seq 11.
        sqlx::query(
            "INSERT INTO servico_eventos_dedup (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             VALUES ('no-b', 'ep-2', 10, 10, 10, 's2', ?1), ('no-b', 'ep-2', 11, 11, 11, 's2', ?2)",
        )
        .bind(corte - 50)
        .bind(corte + 50)
        .execute(&pool)
        .await
        .expect("ins B");

        let removidas = banco.limpar_eventos_dedup(corte).expect("limpar");
        assert_eq!(removidas, 3);

        let restantes: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT no_id, epoca, seq FROM servico_eventos_dedup ORDER BY no_id, epoca, seq",
        )
        .fetch_all(&pool)
        .await
        .expect("listar");
        assert_eq!(
            restantes,
            vec![
                ("no-a".to_owned(), "ep-1".to_owned(), 3),
                ("no-b".to_owned(), "ep-2".to_owned(), 11),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limpa_dedup_pula_buracos_de_seq_e_preserva_max_quando_tudo_venceu() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Banco::abrir(dir.path()).expect("abrir banco");
        let pool = banco.pool_nucleo().clone();
        let corte = 1_000_000i64;

        let mut tx = pool.begin().await.expect("tx");
        // Grupo 1: todas as 1.250 linhas vencidas (> 2 lotes de 500) -> remove 1.249, guarda só 1.250.
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1250) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-tudo', 'ep-1', x, x, x, '', ?1 FROM cnt",
        )
        .bind(corte - 100)
        .execute(&mut *tx)
        .await
        .expect("ins grupo 1");

        // Grupo 2: 500 vencidas (1..=500), buraco enorme, 41 vencidas (50_000..=50_040),
        // outro buraco, 601 recentes (200_000..=200_600).
        // Se a janela avançasse por `ini + 500`, pararia no primeiro buraco e deixaria 50_000..=50_040.
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 500) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-buraco', 'ep-1', x, 10000 + x, 10000 + x, '', ?1 FROM cnt",
        )
        .bind(corte - 200)
        .execute(&mut *tx)
        .await
        .expect("ins grupo 2a");
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 50000 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50040) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-buraco', 'ep-1', x, x, x, '', ?1 FROM cnt",
        )
        .bind(corte - 50)
        .execute(&mut *tx)
        .await
        .expect("ins grupo 2b");
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 200000 UNION ALL SELECT x + 1 FROM cnt WHERE x < 200600) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-buraco', 'ep-1', x, x, x, '', ?1 FROM cnt",
        )
        .bind(corte + 50)
        .execute(&mut *tx)
        .await
        .expect("ins grupo 2c");

        // Grupo 3: uma única linha vencida (seq = 0) -> não pode ser apagada.
        sqlx::query(
            "INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             VALUES ('no-um', 'ep-1', 0, 999999, 999999, '', ?1)",
        )
        .bind(corte - 10)
        .execute(&mut *tx)
        .await
        .expect("ins grupo 3");
        tx.commit().await.expect("commit");

        let removidas = banco.limpar_eventos_dedup(corte).expect("limpar");
        assert_eq!(removidas, 1249 + 541);

        let resumo: Vec<(String, i64, i64, i64)> = sqlx::query_as(
            "SELECT no_id, COUNT(*), MIN(seq), MAX(seq) \
             FROM servico_eventos_dedup GROUP BY no_id ORDER BY no_id",
        )
        .fetch_all(&pool)
        .await
        .expect("resumo");
        assert_eq!(
            resumo,
            vec![
                ("no-buraco".to_owned(), 601, 200_000, 200_600),
                ("no-tudo".to_owned(), 1, 1_250, 1_250),
                ("no-um".to_owned(), 1, 0, 0),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limpa_dedup_sem_vencidas_nao_pede_trava_de_escrita() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Arc::new(Banco::abrir(dir.path()).expect("abrir banco"));
        let pool = banco.pool_nucleo().clone();
        let corte = 1_000_000i64;

        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1000) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-a', 'ep-1', x, x, x, '', ?1 FROM cnt",
        )
        .bind(corte + 100)
        .execute(&mut *tx)
        .await
        .expect("ins");
        tx.commit().await.expect("commit");

        // Outra conexão segura a trava exclusiva de escrita em `nucleo.db`.
        let trava = pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .expect("begin immediate");

        let b = banco.clone();
        let removidas = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::task::spawn_blocking(move || b.limpar_eventos_dedup(corte)),
        )
        .await
        .expect("a poda sem vencidas não pode esperar pela trava de escrita")
        .expect("join")
        .expect("limpar");
        assert_eq!(removidas, 0);

        trava.rollback().await.expect("rollback");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn limpa_dedup_em_lotes_solta_escrita_entre_lotes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Arc::new(Banco::abrir(dir.path()).expect("abrir banco"));
        let pool = banco.pool_nucleo().clone();
        let corte = 1_000_000i64;

        // 4.000 vencidas (8 lotes de 500) + 500 recentes.
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 4500) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-a', 'ep-1', x, x, x, '', CASE WHEN x <= 4000 THEN ?1 ELSE ?2 END FROM cnt",
        )
        .bind(corte - 100)
        .bind(corte + 100)
        .execute(&mut *tx)
        .await
        .expect("ins");
        tx.commit().await.expect("commit");

        let parar = Arc::new(AtomicBool::new(false));
        let parar_g = parar.clone();
        let mut conn_g = pool.acquire().await.expect("conn");
        sqlx::query("PRAGMA busy_timeout = 0")
            .execute(&mut *conn_g)
            .await
            .expect("busy_timeout 0");
        let gravador = tokio::spawn(async move {
            let mut vistos: Vec<i64> = Vec::new();
            let mut i = 0i64;
            while !parar_g.load(Ordering::Relaxed) {
                i += 1;
                let gravou = sqlx::query(
                    "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                     VALUES ('teste-dedup-lote', ?1, ?2) \
                     ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, \
                                                      atualizado_em = excluded.atualizado_em",
                )
                .bind(i.to_string())
                .bind(i)
                .execute(&mut *conn_g)
                .await
                .is_ok();
                if gravou {
                    let rest: i64 =
                        sqlx::query_scalar("SELECT COUNT(*) FROM servico_eventos_dedup")
                            .fetch_one(&mut *conn_g)
                            .await
                            .expect("count");
                    vistos.push(rest);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = sqlx::query("PRAGMA busy_timeout = 15000")
                .execute(&mut *conn_g)
                .await;
            vistos
        });

        let b = banco.clone();
        let removidas = tokio::task::spawn_blocking(move || b.limpar_eventos_dedup(corte))
            .await
            .expect("join")
            .expect("limpar");
        parar.store(true, Ordering::Relaxed);
        let vistos = gravador.await.expect("gravador");

        assert_eq!(removidas, 4_000);
        assert!(
            vistos.iter().any(|&n| n > 500 && n < 4_500),
            "outra escrita precisa entrar nos vãos entre lotes (contagens vistas: {vistos:?})"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn limpa_dedup_um_milhao_de_linhas_nao_trava_laco_nem_escrita() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Arc::new(Banco::abrir(dir.path()).expect("abrir banco"));
        let pool = banco.pool_nucleo().clone();
        let corte = 1_000_000i64;
        let total_linhas = 1_000_000i64;
        let vencidas = 3_000i64;

        // 1.000.000 de linhas numa única época (tamanho de produção): 3.000 vencidas + 997.000 recentes.
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < ?1) \
             INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             SELECT 'no-vps', 'ep-prod', x, x, x, '', CASE WHEN x <= ?2 THEN ?3 ELSE ?4 END FROM cnt",
        )
        .bind(total_linhas)
        .bind(vencidas)
        .bind(corte - 100)
        .bind(corte + 100)
        .execute(&mut *tx)
        .await
        .expect("semear 1M linhas");
        tx.commit().await.expect("commit 1M");

        let parar = Arc::new(AtomicBool::new(false));
        let parar_laco = parar.clone();
        let vigia_laco = tokio::spawn(async move {
            let passo = Duration::from_millis(20);
            let mut pior = Duration::ZERO;
            while !parar_laco.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                tokio::time::sleep(passo).await;
                let atraso = t0.elapsed().saturating_sub(passo);
                if atraso > pior {
                    pior = atraso;
                }
            }
            pior
        });

        let parar_esc = parar.clone();
        let mut conn_esc = pool.acquire().await.expect("conn esc");
        let escritor = tokio::spawn(async move {
            let mut pior = Duration::ZERO;
            let mut escritas = 0u64;
            while !parar_esc.load(Ordering::Relaxed) {
                escritas += 1;
                let t0 = Instant::now();
                sqlx::query(
                    "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                     VALUES ('teste-dedup-1m', ?1, ?2) \
                     ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, \
                                                      atualizado_em = excluded.atualizado_em",
                )
                .bind(escritas.to_string())
                .bind(escritas as i64)
                .execute(&mut *conn_esc)
                .await
                .expect("escrita concorrente");
                let dt = t0.elapsed();
                if dt > pior {
                    pior = dt;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            (escritas, pior)
        });

        let inicio = Instant::now();
        let b = banco.clone();
        let removidas = tokio::task::spawn_blocking(move || b.limpar_eventos_dedup(corte))
            .await
            .expect("join")
            .expect("limpar 1M");
        let duracao = inicio.elapsed();
        parar.store(true, Ordering::Relaxed);

        let pior_laco = vigia_laco.await.expect("vigia_laco");
        let (escritas, pior_escrita) = escritor.await.expect("escritor");

        assert_eq!(removidas, vencidas as u64);
        assert!(
            pior_laco < Duration::from_secs(1),
            "laço do serviço atrasou {pior_laco:?} (>= 1 s) na poda de 1M linhas"
        );
        assert!(
            pior_escrita < Duration::from_secs(1),
            "escrita concorrente em nucleo.db esperou {pior_escrita:?} (>= 1 s) na poda de 1M linhas"
        );
        assert!(
            escritas >= 1,
            "nenhuma escrita concorrente rodou durante a poda ({duracao:?})"
        );

        let (min_seq, max_seq): (i64, i64) = sqlx::query_as(
            "SELECT MIN(seq), MAX(seq) FROM servico_eventos_dedup \
             WHERE no_id = 'no-vps' AND epoca = 'ep-prod'",
        )
        .fetch_one(&pool)
        .await
        .expect("min/max");
        assert_eq!((min_seq, max_seq), (vencidas + 1, total_linhas));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn credenciais_indexadas_por_sessao_e_limpeza_em_sql() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        let banco = Banco::abrir(dir.path()).expect("abrir banco");
        let agora = 2_000_000i64;
        let corte = agora - 86_400;

        banco
            .transacao(move |tx| {
                // 25 credenciais já expiradas além do corte em outras sessões.
                for i in 0..25i64 {
                    let v = json!({
                        "id": format!("cred-exp-{i}"),
                        "no": "no-1",
                        "sessao": format!("s-outra-{i}"),
                        "pessoa": "leo",
                        "servidor_ferramentas": "orquestrador",
                        "url": "https://exemplo.com/mcp",
                        "ferramentas": ["orq_ler"],
                        "expira_unix": corte - 10 - i,
                        "expira_em": "2026-12-20T00:00:00.000Z",
                        "provisoria": false,
                        "revogada_unix": null,
                        "agente": "claude",
                    });
                    gravar(tx, CREDENCIAIS, &format!("h-exp-{i:04}"), &v)?;
                }
                // 1 credencial expirada recentemente (dentro da retenção de 24h) -> deve ficar na limpeza.
                let recente = json!({
                    "id": "cred-exp-recente",
                    "no": "no-1",
                    "sessao": "s-outra-rec",
                    "pessoa": "leo",
                    "servidor_ferramentas": "orquestrador",
                    "url": "https://exemplo.com/mcp",
                    "ferramentas": ["orq_ler"],
                    "expira_unix": agora - 60,
                    "expira_em": "2026-12-21T00:00:00.000Z",
                    "provisoria": false,
                    "revogada_unix": null,
                    "agente": "claude",
                });
                gravar(tx, CREDENCIAIS, "h-exp-rec", &recente)?;

                // 1 credencial revogada antes do corte (mesmo com expira_unix > corte) -> deve ser limpa.
                let rev_antiga = json!({
                    "id": "cred-rev-antiga",
                    "no": "no-1",
                    "sessao": "s-rev",
                    "pessoa": "leo",
                    "servidor_ferramentas": "orquestrador",
                    "url": "https://exemplo.com/mcp",
                    "ferramentas": ["orq_ler"],
                    "expira_unix": corte + 300,
                    "expira_em": "2026-12-21T00:00:00.000Z",
                    "provisoria": false,
                    "revogada_unix": corte - 5,
                    "agente": "claude",
                });
                gravar(tx, CREDENCIAIS, "h-rev-antiga", &rev_antiga)?;

                // 2 credenciais vivas na sessão alvo.
                for j in 0..2i64 {
                    let viva = json!({
                        "id": format!("cred-viva-{j}"),
                        "no": "no-1",
                        "sessao": "s-alvo",
                        "pessoa": "leo",
                        "servidor_ferramentas": "orquestrador",
                        "url": "https://exemplo.com/mcp",
                        "ferramentas": ["orq_ler"],
                        "expira_unix": agora + 600,
                        "expira_em": "2026-12-22T00:00:00.000Z",
                        "provisoria": false,
                        "revogada_unix": null,
                        "agente": "claude",
                    });
                    gravar(tx, CREDENCIAIS, &format!("h-viva-{j}"), &viva)?;
                }
                Ok(())
            })
            .expect("semear credenciais");

        let (da_sessao, ativas, limpas, sobraram) = banco
            .transacao(move |tx| {
                let da_sessao: Vec<(String, Value)> =
                    listar_credenciais_da_sessao_tx(tx, "s-alvo")?;
                let ativas: Vec<(String, Value)> = listar_credenciais_ativas_tx(tx, agora)?;
                let limpas = limpar_credenciais_tx(tx, corte)?;
                let sobraram: Vec<(String, Value)> = listar_tx(tx, CREDENCIAIS)?;
                Ok((da_sessao.len(), ativas.len(), limpas, sobraram.len()))
            })
            .expect("consultar e limpar");

        assert_eq!(da_sessao, 2, "consulta indexada deve trazer só s-alvo");
        assert_eq!(ativas, 2, "consulta de ativas ignora expiradas");
        assert_eq!(limpas, 26, "25 expiradas + 1 revogada antiga removidas");
        assert_eq!(sobraram, 3, "2 vivas + 1 expirada dentro da retenção");
    }
}
