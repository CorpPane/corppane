//! Ponte local dos servidores de ferramentas (M-49, M-50, M-51, M-52, M-80;
//! contrato, seção 7).
//!
//! O agente sobe `motor ponte-mcp --sessao S --servidor N` como servidor MCP
//! stdio. Esse processo passa as mensagens entre a entrada e saída padrão e um
//! soquete Unix `0600` numa pasta `0700`, e religa quando o motor reinicia
//! (`ponte_cliente`; no Linux, o ponto local e a conferência ficam em
//! `sistema::ponte`). O motor, do outro lado do soquete,
//! confere o usuário de quem conecta (`SO_PEERCRED`), barra ferramenta fora
//! do escopo e repassa ao servidor de ferramentas por Streamable HTTP sobre
//! TLS estrito, acrescentando `Authorization: Bearer <credencial>`. A
//! credencial nunca sai do motor: nem endereço, nem ambiente, nem linha de
//! comando do agente.
//!
//! Fontes: MCP-http, MCP-aut (PROVENANCE.md).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::sistema::ponte::{Atual as Local, PonteLocal};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::armazenamento::agora_ms;
use crate::caminhos::{self, Pastas};
use crate::http;
use crate::nucleo::Motor;
use crate::ponte_cliente;

/// Vai no erro da `tools/call` que caiu depois de sair.
const PODE_TER_SIDO_FEITA: &str = ". A chamada pode ter sido feita: confira antes de repetir.";

struct EntradaPronta {
    tx: watch::Sender<Option<Instant>>,
    // Mantém ao menos um receptor vivo para que `tx.send(None | Some(_))` sempre atualize
    // o estado compartilhado mesmo antes de `aguardar_ferramentas_prontas` assinar o canal.
    _rx: watch::Receiver<Option<Instant>>,
}

type MapaProntas = HashMap<(String, String), EntradaPronta>;

fn tarefas() -> &'static Mutex<HashMap<String, Vec<AbortHandle>>> {
    static T: OnceLock<Mutex<HashMap<String, Vec<AbortHandle>>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

fn travar_tarefas() -> std::sync::MutexGuard<'static, HashMap<String, Vec<AbortHandle>>> {
    match tarefas().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn prontas() -> &'static Mutex<MapaProntas> {
    static P: OnceLock<Mutex<MapaProntas>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

fn travar_prontas() -> std::sync::MutexGuard<'static, MapaProntas> {
    match prontas().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Zera o sinal de `tools/list` ao reiniciar ou trocar o perfil do agente.
pub fn reiniciar_prontidao(sessao: &str) {
    let g = travar_prontas();
    for ((s, _), entrada) in g.iter() {
        if s == sessao {
            let _ = entrada.tx.send(None);
        }
    }
}

fn limpar_prontidao(sessao: &str) {
    travar_prontas().retain(|(s, _), _| s != sessao);
}

/// Aguarda `tools/list` nas pontes MCP ativas da sessão, mais curta folga local para
/// o cliente ACP registrar as ferramentas antes do primeiro `session/prompt`.
pub async fn aguardar_ferramentas_prontas(
    sessao: &str,
    servidores: &[String],
    limite: Duration,
) -> bool {
    aguardar_ferramentas_prontas_com_folga(sessao, servidores, limite, Duration::from_millis(150))
        .await
}

async fn aguardar_ferramentas_prontas_com_folga(
    sessao: &str,
    servidores: &[String],
    limite: Duration,
    folga: Duration,
) -> bool {
    let mut rx_lista: Vec<watch::Receiver<Option<Instant>>> = {
        let g = travar_prontas();
        servidores
            .iter()
            .filter_map(|srv| {
                g.get(&(sessao.to_owned(), srv.clone()))
                    .map(|entrada| entrada.tx.subscribe())
            })
            .collect()
    };
    if rx_lista.is_empty() {
        return true;
    }
    let esperar_todos = async {
        let mut ultimo_t: Option<Instant> = None;
        for rx in &mut rx_lista {
            match rx.wait_for(Option::is_some).await {
                Ok(guard) => {
                    if let Some(t) = *guard {
                        ultimo_t = Some(match ultimo_t {
                            Some(prev) => prev.max(t),
                            None => t,
                        });
                    }
                }
                Err(_) => return None,
            }
        }
        Some(ultimo_t)
    };
    match tokio::time::timeout(limite, esperar_todos).await {
        Ok(Some(ultimo_t)) => {
            if let Some(t) = ultimo_t {
                let restante = folga.saturating_sub(t.elapsed());
                if !restante.is_zero() {
                    tokio::time::sleep(restante).await;
                }
            }
            true
        }
        Ok(None) | Err(_) => false,
    }
}

/// Teto conservador abaixo do `SUN_LEN` POSIX (~104-108 bytes).
const TETO_CAMINHO_SOQUETE: usize = 92;

/// Variável opcional passada ao agente para preservar o diretório temporário base da ponte
/// mesmo quando o perfil redefine `TMPDIR`.
pub const ENV_PONTE_TMP: &str = "MOTOR_PONTE_TMP";

fn len_caminho_bytes(p: &Path) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        p.as_os_str().len()
    }
}

fn hex_curto_12(partes: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in partes {
        h.update(p);
        h.update([0]);
    }
    let dig = h.finalize();
    let mut s = String::with_capacity(12);
    for b in &dig[..6] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn base_curta_soquetes() -> PathBuf {
    let uid = {
        #[cfg(target_os = "linux")]
        {
            crate::caminhos::uid()
        }
        #[cfg(not(target_os = "linux"))]
        {
            0u32
        }
    };
    let tmp = std::env::var_os(ENV_PONTE_TMP)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let base = tmp.join(format!("cp-p-{uid}"));
    #[cfg(unix)]
    {
        // Garante caber em `SUN_LEN` mesmo se `TMPDIR` apontar para um caminho longo.
        if len_caminho_bytes(&base) + 32 > TETO_CAMINHO_SOQUETE {
            return PathBuf::from("/tmp").join(format!("cp-p-{uid}"));
        }
    }
    base
}

fn pasta_sessao_curta(pastas: &Pastas, sessao: &str) -> PathBuf {
    #[cfg(unix)]
    let exec_bytes = {
        use std::os::unix::ffi::OsStrExt;
        pastas.execucao.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let exec_bytes = pastas.execucao.to_string_lossy().into_owned().into_bytes();

    #[cfg(unix)]
    let id_sessao = hex_curto_12(&[exec_bytes, sessao.as_bytes()]);
    #[cfg(not(unix))]
    let id_sessao = hex_curto_12(&[&exec_bytes, sessao.as_bytes()]);

    base_curta_soquetes().join(id_sessao)
}

#[cfg(unix)]
fn garantir_dir_privado_sem_symlink(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "caminho da ponte inseguro (symlink ou não é diretório): {}",
                        dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        Err(e) => return Err(e),
    }

    // Abre com O_NOFOLLOW para confirmar dono e ajustar 0o700 sem seguir symlink.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = f.metadata()?;
    #[cfg(target_os = "linux")]
    if meta.uid() != crate::caminhos::uid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "diretório da ponte pertence a outro usuário: {}",
                dir.display()
            ),
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn validar_pai_e_soquete_cliente(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    let Some(pai) = p.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "caminho do soquete sem diretório pai",
        ));
    };
    let fd_pai = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(pai)?;
    let meta_pai = fd_pai.metadata()?;
    #[cfg(target_os = "linux")]
    if meta_pai.uid() != crate::caminhos::uid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "diretório do soquete pertence a outro usuário",
        ));
    }
    if meta_pai.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "diretório do soquete com permissões abertas",
        ));
    }
    let meta_sock = std::fs::symlink_metadata(p)?;
    if meta_sock.file_type().is_symlink() || !meta_sock.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "soquete da ponte é symlink ou tipo inválido",
        ));
    }
    #[cfg(target_os = "linux")]
    if meta_sock.uid() != crate::caminhos::uid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "soquete da ponte pertence a outro usuário",
        ));
    }
    Ok(())
}

pub fn caminho_soquete(pastas: &Pastas, sessao: &str, servidor: &str) -> PathBuf {
    let padrao = pastas.soquetes(sessao).join(format!("{servidor}.sock"));
    if len_caminho_bytes(&padrao) <= TETO_CAMINHO_SOQUETE {
        return padrao;
    }
    let id_srv = hex_curto_12(&[servidor.as_bytes()]);
    pasta_sessao_curta(pastas, sessao).join(format!("{id_srv}.sock"))
}

/// Liga a ponte de um servidor de ferramentas de uma sessão.
pub fn iniciar(m: Arc<Motor>, sessao: &str, servidor: &str) -> std::io::Result<()> {
    let padrao = m.pastas.soquetes(sessao).join(format!("{servidor}.sock"));
    let p = caminho_soquete(&m.pastas, sessao, servidor);
    if p == padrao {
        caminhos::criar_pasta_privada(&m.pastas.execucao)?;
        caminhos::criar_pasta_privada(&m.pastas.execucao.join("s"))?;
        caminhos::criar_pasta_privada(&m.pastas.soquetes(sessao))?;
    } else {
        let sessao_dir = pasta_sessao_curta(&m.pastas, sessao);
        #[cfg(unix)]
        {
            if let Some(base) = sessao_dir.parent() {
                garantir_dir_privado_sem_symlink(base)?;
            }
            garantir_dir_privado_sem_symlink(&sessao_dir)?;
        }
        #[cfg(not(unix))]
        {
            caminhos::criar_pasta_privada(&sessao_dir)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && (meta.file_type().is_symlink() || !meta.file_type().is_socket())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "destino do soquete da ponte é symlink ou tipo inválido",
            ));
        }
    }
    let ouvinte = Local::ouvir(&p)?;
    let chave = (sessao.to_owned(), servidor.to_owned());
    let (tx_pronta, rx_pronta) = watch::channel(None);
    travar_prontas().insert(
        chave.clone(),
        EntradaPronta {
            tx: tx_pronta,
            _rx: rx_pronta,
        },
    );
    let m2 = m.clone();
    let c2 = chave.clone();
    let aceitar = tokio::spawn(async move {
        loop {
            let Ok(s) = Local::aceitar(&ouvinte).await else {
                break;
            };
            // Só o dono do nó alcança a ponte (M-50).
            if Local::conferir_par(&s).is_err() {
                continue;
            }
            tokio::spawn(atender(m2.clone(), c2.clone(), s));
        }
    });
    let m3 = m.clone();
    let renovar = tokio::spawn(renovar(m3, chave));
    travar_tarefas()
        .entry(sessao.to_owned())
        .or_default()
        .extend([aceitar.abort_handle(), renovar.abort_handle()]);
    Ok(())
}

/// Guarda uma tarefa da sessão para cair junto com as pontes (`parar`).
pub fn guardar_tarefa(sessao: &str, t: AbortHandle) {
    travar_tarefas()
        .entry(sessao.to_owned())
        .or_default()
        .push(t);
}

/// Desliga as pontes da sessão e apaga os soquetes.
pub fn parar(m: &Motor, sessao: &str) {
    limpar_prontidao(sessao);
    if let Some(v) = travar_tarefas().remove(sessao) {
        for t in v {
            t.abort();
        }
    }
    let _ = std::fs::remove_dir_all(m.pastas.soquetes(sessao));
    let _ = std::fs::remove_dir_all(pasta_sessao_curta(&m.pastas, sessao));
}

/// M-80: renova na metade da validade e revoga a anterior.
async fn renovar(m: Arc<Motor>, chave: (String, String)) {
    loop {
        let cred = m
            .credenciais
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&chave)
            .cloned();
        let Some(c) = cred else {
            return;
        };
        let agora = agora_ms();
        let espera = c.expira_ms.saturating_sub(agora) / 2;
        tokio::time::sleep(Duration::from_millis(espera.max(1000))).await;
        let r = m
            .pedir_ao_servidor(
                "credencial.emitir",
                json!({"sessao": chave.0, "servidor_ferramentas": chave.1, "url": c.url, "ferramentas": c.ferramentas}),
                Duration::from_secs(15),
            )
            .await;
        match r {
            Ok(v) => {
                let (Some(valor), Some(id)) = (v["credencial"].as_str(), v["id"].as_str()) else {
                    continue;
                };
                let expira_ms = v["expira_em"]
                    .as_str()
                    .and_then(|t| {
                        time::OffsetDateTime::parse(
                            t,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as u64)
                    .unwrap_or(agora_ms() + 600_000);
                m.mascara.registrar_ate(valor, expira_ms);
                {
                    let mut g = m.credenciais.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(atual) = g.get_mut(&chave) else {
                        return;
                    };
                    atual.valor = valor.to_owned();
                    atual.id = id.to_owned();
                    atual.expira_ms = expira_ms;
                }
                let _ = m
                    .pedir_ao_servidor(
                        "credencial.revogar",
                        json!({"sessao": chave.0, "ids": [c.id]}),
                        Duration::from_secs(10),
                    )
                    .await;
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
        }
    }
}

fn erro_mcp(id: &Value, codigo: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": codigo, "message": msg}})
}

async fn atender(m: Arc<Motor>, chave: (String, String), s: <Local as PonteLocal>::Fluxo) {
    let (r, mut w) = tokio::io::split(s);
    let mut linhas = BufReader::new(r).lines();
    let mut sessao_mcp: Option<String> = None;
    while let Ok(Some(linha)) = linhas.next_line().await {
        let Ok(msg) = serde_json::from_str::<Value>(&linha) else {
            continue;
        };
        let eh_tools_list = msg.get("method").and_then(Value::as_str) == Some("tools/list");
        let id = msg.get("id").cloned();
        let cred = m
            .credenciais
            .lock()
            .ok()
            .and_then(|g| g.get(&chave).cloned());
        let respostas: Vec<Value> = match cred {
            None => id
                .iter()
                .map(|i| {
                    erro_mcp(
                        i,
                        -32001,
                        "credencial do servidor de ferramentas indisponível",
                    )
                })
                .collect(),
            Some(c) if c.expira_ms <= agora_ms() => id
                .iter()
                .map(|i| erro_mcp(i, -32001, "credencial vencida e não renovada"))
                .collect(),
            Some(c) => {
                let fora = msg["method"] == "tools/call"
                    && !msg["params"]["name"]
                        .as_str()
                        .is_some_and(|n| c.ferramentas.iter().any(|f| f == n));
                if fora {
                    id.iter()
                        .map(|i| erro_mcp(i, -32602, "ferramenta fora do escopo desta sessão"))
                        .collect()
                } else {
                    let mut cab = vec![
                        ("Authorization".to_owned(), format!("Bearer {}", c.valor)),
                        (
                            "Accept".to_owned(),
                            "application/json, text/event-stream".to_owned(),
                        ),
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                    ];
                    if let Some(sid) = &sessao_mcp {
                        cab.push(("Mcp-Session-Id".to_owned(), sid.clone()));
                    }
                    let consulta = msg["method"].as_str().is_some_and(|m| m != "tools/call");
                    match post_com_retentativa(&c.url, &cab, linha.as_bytes(), consulta).await {
                        Ok(resp) => {
                            if let Some(sid) = resp.cabecalho("mcp-session-id") {
                                sessao_mcp = Some(sid.to_owned());
                            }
                            if resp.status >= 400 {
                                id.iter()
                                    .map(|i| {
                                        erro_mcp(
                                            i,
                                            -32001,
                                            &format!(
                                                "servidor de ferramentas respondeu {}",
                                                resp.status
                                            ),
                                        )
                                    })
                                    .collect()
                            } else {
                                mensagens_da_resposta(&resp)
                            }
                        }
                        Err(f) => {
                            let motivo = m.mascara.texto(&f.motivo).unwrap_or(f.motivo);
                            let mut e = format!(
                                "falha ao falar com o servidor de ferramentas: {motivo}"
                            );
                            if f.saiu && !consulta {
                                e.push_str(PODE_TER_SIDO_FEITA);
                            }
                            eprintln!("motor: ponte-mcp [{}:{}] {e}", chave.0, chave.1);
                            id.iter().map(|i| erro_mcp(i, -32002, &e)).collect()
                        }
                    }
                }
            }
        };
        let tools_list_ok = eh_tools_list
            && !respostas.is_empty()
            && respostas.iter().all(|r| r.get("error").is_none());
        for v in respostas {
            if w.write_all(format!("{v}\n").as_bytes()).await.is_err() {
                return;
            }
        }
        let _ = w.flush().await;
        if tools_list_ok {
            let tx = travar_prontas().get(&chave).map(|e| e.tx.clone());
            if let Some(tx) = tx {
                let _ = tx.send(Some(Instant::now()));
            }
        }
    }
}

fn erro_transporte_repetivel(e: &str) -> bool {
    let l = e.to_ascii_lowercase();
    l.contains("resposta sem cabeçalho")
        || l.contains("tls:")
        || l.contains("tls handshake")
        || l.contains("connection refused")
        || l.contains("connection reset")
        || l.contains("broken pipe")
        || l.contains("os error 111")
        || l.contains("os error 104")
        || l.contains("os error 32")
        || l.contains("tempo esgotado ao conectar")
}

/// A queda passageira se repete, menos a da `tools/call` que já saiu: ela pode ter sido
/// feita, e repetida faria duas vezes.
fn pode_repetir(f: &http::Falha, consulta: bool) -> bool {
    (consulta || !f.saiu) && erro_transporte_repetivel(&f.motivo)
}

async fn post_com_retentativa(
    url: &str,
    cab: &[(String, String)],
    corpo: &[u8],
    consulta: bool,
) -> Result<http::Resposta, http::Falha> {
    for atraso_ms in [350, 1_100] {
        match http::post(url, cab, corpo).await {
            Err(f) if pode_repetir(&f, consulta) => {
                tokio::time::sleep(Duration::from_millis(atraso_ms)).await;
            }
            r => return r,
        }
    }
    http::post(url, cab, corpo).await
}

fn mensagens_da_resposta(r: &http::Resposta) -> Vec<Value> {
    let tipo = r
        .cabecalho("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let corpo = String::from_utf8_lossy(&r.corpo);
    if tipo.starts_with("text/event-stream") {
        corpo
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
            .collect()
    } else if corpo.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str::<Value>(&corpo) {
            Ok(Value::Array(a)) => a,
            Ok(v) => vec![v],
            Err(_) => Vec::new(),
        }
    }
}

/// `motor ponte-mcp --sessao S --servidor N`: o lado do agente da ponte.
pub fn rodar_cliente(pastas: &Pastas, sessao: &str, servidor: &str) -> std::io::Result<()> {
    let p = caminho_soquete(pastas, sessao, servidor);
    let ligar = || {
        // Em toda ligação, e não só na primeira: o motor pode ter recriado a
        // pasta e o soquete enquanto esteve fora.
        #[cfg(unix)]
        validar_pai_e_soquete_cliente(&p)?;
        Local::ligar_cliente(&p)
    };
    ponte_cliente::rodar(
        std::io::stdin(),
        std::io::stdout(),
        ligar,
        ponte_cliente::Prazos::default(),
    )
}

#[cfg(test)]
mod testes {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn erro_transporte_repetivel_reconhece_quedas_de_conexao() {
        assert!(erro_transporte_repetivel("resposta sem cabeçalho"));
        assert!(erro_transporte_repetivel("TLS: tls handshake eof"));
        assert!(erro_transporte_repetivel("Connection refused (os error 111)"));
        assert!(erro_transporte_repetivel("tempo esgotado ao conectar"));
        assert!(!erro_transporte_repetivel("endereço inválido"));
        assert!(!erro_transporte_repetivel("resposta grande demais"));
    }

    #[test]
    fn chamada_que_ja_saiu_nao_se_repete() {
        let falha = |motivo: &str, saiu| http::Falha {
            motivo: motivo.to_owned(),
            saiu,
        };
        // O mesmo texto, antes e depois de sair.
        let queda = "Connection reset by peer (os error 104)";
        assert!(pode_repetir(&falha(queda, false), false));
        assert!(!pode_repetir(&falha(queda, true), false));
        assert!(!pode_repetir(&falha("resposta sem cabeçalho", true), false));
        // O que só consulta se repete nos dois casos.
        assert!(pode_repetir(&falha(queda, true), true));
        assert!(pode_repetir(&falha("resposta sem cabeçalho", true), true));
        // Erro que não passa sozinho não se repete nem em consulta.
        assert!(!pode_repetir(&falha("endereço inválido", false), true));
    }

    /// Conexão que cai no aperto de mão: nada saiu, e até a `tools/call` se repete.
    #[tokio::test]
    async fn chamada_que_nao_saiu_se_repete() {
        let ouvinte = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/mcp",
            ouvinte.local_addr().unwrap().port()
        );
        let conexoes = Arc::new(AtomicUsize::new(0));
        let vistas = conexoes.clone();
        let servidor = tokio::spawn(async move {
            while ouvinte.accept().await.is_ok() {
                vistas.fetch_add(1, Ordering::SeqCst);
            }
        });
        let r = post_com_retentativa(&url, &[], b"{}", false).await;
        servidor.abort();
        let f = r.err().expect("não havia quem respondesse");
        assert!(!f.saiu && f.motivo.starts_with("TLS:"), "{f:?}");
        assert_eq!(conexoes.load(Ordering::SeqCst), 3);
    }

    fn registrar_teste(sessao: &str, servidor: &str) -> watch::Sender<Option<Instant>> {
        let (tx, rx) = watch::channel(None);
        travar_prontas().insert(
            (sessao.to_owned(), servidor.to_owned()),
            EntradaPronta {
                tx: tx.clone(),
                _rx: rx,
            },
        );
        tx
    }

    #[tokio::test]
    async fn aguardar_prontas_sinaliza_rapido_e_respeita_reinicio() {
        let sessao = "teste-pronta-ok";
        let tx = registrar_teste(sessao, "orquestrador");
        let srvs = vec!["orquestrador".to_owned()];

        let tx_bg = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx_bg.send(Some(Instant::now()));
        });

        let ok = aguardar_ferramentas_prontas_com_folga(
            sessao,
            &srvs,
            Duration::from_secs(2),
            Duration::from_millis(25),
        )
        .await;
        assert!(ok, "deveria retornar true após tools/list sinalizado");

        // Ao reiniciar a prontidão, precisa voltar a aguardar nova emissão.
        reiniciar_prontidao(sessao);
        let timeout_pos_reinicio = aguardar_ferramentas_prontas_com_folga(
            sessao,
            &srvs,
            Duration::from_millis(40),
            Duration::from_millis(10),
        )
        .await;
        assert!(
            !timeout_pos_reinicio,
            "após reiniciar_prontidao deve aguardar novo sinal"
        );

        limpar_prontidao(sessao);
    }

    #[tokio::test]
    async fn aguardar_prontas_respeita_timeout_sem_sinal() {
        let sessao = "teste-pronta-timeout";
        let _tx = registrar_teste(sessao, "orquestrador");
        let srvs = vec!["orquestrador".to_owned()];
        let t0 = Instant::now();

        let ok = aguardar_ferramentas_prontas_com_folga(
            sessao,
            &srvs,
            Duration::from_millis(60),
            Duration::from_millis(10),
        )
        .await;
        let decorrido = t0.elapsed();

        assert!(!ok, "sem sinal deve retornar false por timeout");
        assert!(
            decorrido >= Duration::from_millis(50) && decorrido < Duration::from_secs(1),
            "decorrido={decorrido:?}"
        );

        limpar_prontidao(sessao);
    }

    #[tokio::test]
    async fn limpar_prontidao_remove_sem_vazamento() {
        let sessao = "teste-pronta-limpar";
        let outro = "teste-pronta-outro";
        let _tx1 = registrar_teste(sessao, "orquestrador");
        let _tx2 = registrar_teste(outro, "orquestrador");

        limpar_prontidao(sessao);
        {
            let g = travar_prontas();
            assert!(!g.contains_key(&(sessao.to_owned(), "orquestrador".to_owned())));
            assert!(g.contains_key(&(outro.to_owned(), "orquestrador".to_owned())));
        }

        // Sem entradas na tabela de prontidão, não bloqueia abertura (fail-open).
        let ok = aguardar_ferramentas_prontas_com_folga(
            sessao,
            &["orquestrador".to_owned()],
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .await;
        assert!(ok);

        limpar_prontidao(outro);
    }

    #[test]
    fn caminho_soquete_respeita_teto_sun_len() {
        let curto = Pastas {
            config: PathBuf::from("/tmp/c"),
            dados: PathBuf::from("/tmp/d"),
            execucao: PathBuf::from("/tmp/r"),
        };
        let p_curto = caminho_soquete(&curto, "s1", "ferr");
        assert_eq!(p_curto, PathBuf::from("/tmp/r/s/s1/ferr.sock"));

        let longo = Pastas {
            config: PathBuf::from("/home/runner/work/corppane/corppane/target/tmp/aceite-t16/cfg"),
            dados: PathBuf::from("/home/runner/work/corppane/corppane/target/tmp/aceite-t16/dados"),
            execucao: PathBuf::from(
                "/home/runner/work/corppane/corppane/target/tmp/aceite-t16/run",
            ),
        };
        let p_longo = caminho_soquete(&longo, "0196f8e2-9c31-7b4d-8e52-abcdef012345", "ferr");
        assert!(
            len_caminho_bytes(&p_longo) <= TETO_CAMINHO_SOQUETE,
            "caminho longo excedeu teto: {}",
            p_longo.display()
        );
        assert!(p_longo.to_string_lossy().ends_with(".sock"));
    }
}
