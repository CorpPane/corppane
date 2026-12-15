//! Gerenciador de sessões em segundo plano (`session`: `start | read | write | kill | list`)
//! com isolamento por titular (anti-IDOR), buffer circular limitado (256 KiB),
//! `wait_for` (regex sobre a saída) e encerramento limpo.
//!
//! Cada sessão tem teto de CPU (`RLIMIT_CPU`, [`CPU_SESSAO_S`]) e de tempo de vida
//! ([`VIDA_SESSAO`]); passado qualquer um dos dois, a árvore inteira é encerrada. `wait_for`
//! não aceita `port:<N>`: esperar porta seria o `servico` conectando TCP em `127.0.0.1` por
//! conta do agente, e comando externo não tem rede.
//!
//! O processo da sessão roda no executor confinado (`crate::confinado`), como o `run`: fora do
//! processo que chama, com o ambiente zerado, só a raiz da área e a árvore encerrada pelo grupo.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::ChildStdin;
use tokio::sync::Mutex as AsyncMutex;

use crate::cerca::{ModoAcesso, PoliticaShell, resolver_caminho};
use crate::confinado::{PedidoConfinado, matar_arvore, montar_comando};
use crate::executor::{MSG_EXTERNO_FECHADO, criar_tmp_execucao};
use crate::saida::{cortar_utf8_cerca_segura, limpar_ansi, mascarar_segredos_basico};

const MAX_BUFFER_SESSAO_BYTES: usize = 256 * 1024;
const MAX_WAIT_FOR_MS: u64 = 30_000;

/// Teto de CPU de uma sessão (segundos de processador, `RLIMIT_CPU` do executor).
pub const CPU_SESSAO_S: u64 = 600;
/// Teto de tempo de vida de uma sessão (relógio).
pub const VIDA_SESSAO: Duration = Duration::from_secs(2 * 60 * 60);

static PROX_ID_SESSAO: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoSessao {
    Start,
    Read,
    Write,
    Kill,
    List,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoSessao {
    pub acao: AcaoSessao,
    pub id: Option<String>,
    pub cmd: Option<String>,
    pub cwd: Option<String>,
    pub input: Option<String>,
    pub wait_for: Option<String>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoSessao {
    pub id: String,
    pub ativa: bool,
    pub codigo_saida: Option<i32>,
    pub bytes_pendentes: usize,
}

struct EstadoSaida {
    buffer: Vec<u8>,
    cursor_leitura: usize,
    base_descartada: usize,
}

impl EstadoSaida {
    fn novo() -> Self {
        Self {
            buffer: Vec::new(),
            cursor_leitura: 0,
            base_descartada: 0,
        }
    }

    fn empurrar(&mut self, dados: &[u8]) {
        self.buffer.extend_from_slice(dados);
        if self.buffer.len() > MAX_BUFFER_SESSAO_BYTES {
            let excesso = self.buffer.len() - MAX_BUFFER_SESSAO_BYTES;
            self.buffer.drain(..excesso);
            self.base_descartada = self.base_descartada.saturating_add(excesso);
            if self.cursor_leitura < self.base_descartada {
                self.cursor_leitura = self.base_descartada;
            }
        }
    }

    fn ler_delta(&mut self) -> String {
        let offset = self.cursor_leitura.saturating_sub(self.base_descartada);
        let fatia = if offset < self.buffer.len() {
            &self.buffer[offset..]
        } else {
            &[]
        };
        let texto = String::from_utf8_lossy(fatia).into_owned();
        self.cursor_leitura = self.base_descartada + self.buffer.len();
        texto
    }

    fn espiar_tudo(&self) -> String {
        String::from_utf8_lossy(&self.buffer).into_owned()
    }

    fn bytes_pendentes(&self) -> usize {
        let total = self.base_descartada + self.buffer.len();
        total.saturating_sub(self.cursor_leitura)
    }
}

struct SessaoAtiva {
    titular: String,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    saida: Arc<Mutex<EstadoSaida>>,
    ativa: Arc<AtomicBool>,
    codigo_saida: Arc<AtomicI32>,
    cancelar: Arc<tokio::sync::Notify>,
}

/// Gerenciador de sessões em segundo plano com isolamento por titular (`email` / `conversa`).
pub struct GerenciadorSessoes {
    sessoes: Mutex<HashMap<String, Arc<SessaoAtiva>>>,
    cpu_s: u64,
    vida: Duration,
}

impl Default for GerenciadorSessoes {
    fn default() -> Self {
        Self {
            sessoes: Mutex::new(HashMap::new()),
            cpu_s: CPU_SESSAO_S,
            vida: VIDA_SESSAO,
        }
    }
}

impl GerenciadorSessoes {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Com tetos próprios de CPU e de vida (para teste; produção usa [`Self::novo`]).
    pub fn com_tetos(cpu_s: u64, vida: Duration) -> Self {
        Self {
            cpu_s: cpu_s.max(1),
            vida,
            ..Self::default()
        }
    }

    pub async fn executar(
        &self,
        titular: &str,
        politica: &PoliticaShell,
        pedido: &PedidoSessao,
    ) -> Result<String, String> {
        match pedido.acao {
            AcaoSessao::List => self.listar(titular),
            AcaoSessao::Start => self.iniciar(titular, politica, pedido).await,
            AcaoSessao::Read => self.ler(titular, politica, pedido),
            AcaoSessao::Write => self.escrever(titular, pedido).await,
            AcaoSessao::Kill => self.encerrar(titular, pedido).await,
        }
    }

    fn listar(&self, titular: &str) -> Result<String, String> {
        let g = self
            .sessoes
            .lock()
            .map_err(|_| "Falha ao ler tabela de sessões.".to_owned())?;
        let mut lista: Vec<InfoSessao> = Vec::new();
        for (id, s) in g.iter() {
            if s.titular != titular {
                continue;
            }
            let ativa = s.ativa.load(Ordering::Acquire);
            let cod = s.codigo_saida.load(Ordering::Acquire);
            let pendentes = s.saida.lock().map(|b| b.bytes_pendentes()).unwrap_or(0);
            lista.push(InfoSessao {
                id: id.clone(),
                ativa,
                codigo_saida: (!ativa && cod != i32::MIN).then_some(cod),
                bytes_pendentes: pendentes,
            });
        }
        lista.sort_by(|a, b| a.id.cmp(&b.id));
        serde_json::to_string_pretty(&lista)
            .map_err(|e| format!("Falha ao serializar sessões: {e}"))
    }

    async fn iniciar(
        &self,
        titular: &str,
        politica: &PoliticaShell,
        pedido: &PedidoSessao,
    ) -> Result<String, String> {
        // Recusa antes de subir o processo (senão a sessão ficaria rodando sem resposta).
        if let Some(alvo) = &pedido.wait_for {
            recusar_wait_for_porta(alvo)?;
        }
        if !politica.externos_liberados() {
            return Err(MSG_EXTERNO_FECHADO.to_owned());
        }
        let Some(lancador) = politica.lancador.as_ref() else {
            return Err(MSG_EXTERNO_FECHADO.to_owned());
        };
        let cmd_str = pedido
            .cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "session start exige campo 'cmd'.".to_owned())?;

        // Verifica cota de sessões ativas por titular.
        {
            let g = self
                .sessoes
                .lock()
                .map_err(|_| "Falha ao verificar cota de sessões.".to_owned())?;
            let ativas_titular = g
                .values()
                .filter(|s| s.titular == titular && s.ativa.load(Ordering::Acquire))
                .count();
            if ativas_titular >= politica.max_sessoes_por_titular {
                return Err(format!(
                    "Limite de {} sessões ativas atingido; encerre uma sessão com action='kill'.",
                    politica.max_sessoes_por_titular
                ));
            }
        }

        let raiz_base = politica
            .raiz_padrao()
            .ok_or_else(|| "Nenhuma pasta permitida configurada.".to_owned())?;
        let cwd: PathBuf = match pedido.cwd.as_deref() {
            Some(c) if !c.trim().is_empty() => {
                resolver_caminho(politica, raiz_base, c, ModoAcesso::Leitura)?
            }
            _ => raiz_base.to_path_buf(),
        };

        let tmp = criar_tmp_execucao(politica)?;
        let pedido_conf = PedidoConfinado {
            raiz: raiz_base.to_path_buf(),
            cwd: cwd.clone(),
            escrita: politica.permitir_escrita,
            leituras_extra: Vec::new(),
            tmp: tmp.clone(),
            cpu_s: Some(self.cpu_s),
            cmd: cmd_str.to_owned(),
        };
        let mut comando = montar_comando(lancador, &pedido_conf, &HashMap::new());
        comando
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut filho = match comando.spawn() {
            Ok(f) => f,
            Err(e) => {
                if let Some(t) = &tmp {
                    let _ = std::fs::remove_dir_all(t);
                }
                return Err(format!("Falha ao iniciar sessão: {e}"));
            }
        };
        let pid = filho.id();

        let stdin = filho.stdin.take();
        let stdout = filho.stdout.take();
        let stderr = filho.stderr.take();

        let id = pedido
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 48
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let n = PROX_ID_SESSAO.fetch_add(1, Ordering::Relaxed);
                format!("s{n}")
            });

        let saida = Arc::new(Mutex::new(EstadoSaida::novo()));
        let ativa = Arc::new(AtomicBool::new(true));
        let codigo_saida = Arc::new(AtomicI32::new(i32::MIN));
        let cancelar = Arc::new(tokio::sync::Notify::new());

        if let Some(mut out_stream) = stdout {
            let saida_ref = Arc::clone(&saida);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = out_stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = saida_ref.lock() {
                        g.empurrar(&buf[..n]);
                    }
                }
            });
        }
        if let Some(mut err_stream) = stderr {
            let saida_ref = Arc::clone(&saida);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = err_stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = saida_ref.lock() {
                        g.empurrar(&buf[..n]);
                    }
                }
            });
        }

        let ativa_ref = Arc::clone(&ativa);
        let cod_ref = Arc::clone(&codigo_saida);
        let canc_ref = Arc::clone(&cancelar);
        let vida = self.vida;
        tokio::spawn(async move {
            tokio::select! {
                status = filho.wait() => {
                    if let Ok(st) = status {
                        cod_ref.store(st.code().unwrap_or(-1), Ordering::Release);
                    }
                    matar_arvore(pid);
                    ativa_ref.store(false, Ordering::Release);
                }
                _ = tokio::time::sleep(vida) => {
                    // Teto de vida: a árvore inteira sai, como no `kill`.
                    matar_arvore(pid);
                    let _ = filho.kill().await;
                    let _ = filho.wait().await;
                    cod_ref.store(-9, Ordering::Release);
                    ativa_ref.store(false, Ordering::Release);
                }
                _ = canc_ref.notified() => {
                    matar_arvore(pid);
                    let _ = filho.kill().await;
                    let _ = filho.wait().await;
                    cod_ref.store(-9, Ordering::Release);
                    ativa_ref.store(false, Ordering::Release);
                }
            }
            if let Some(t) = tmp {
                let _ = std::fs::remove_dir_all(t);
            }
        });

        let sessao = Arc::new(SessaoAtiva {
            titular: titular.to_owned(),
            stdin: Arc::new(AsyncMutex::new(stdin)),
            saida: Arc::clone(&saida),
            ativa: Arc::clone(&ativa),
            codigo_saida: Arc::clone(&codigo_saida),
            cancelar,
        });

        {
            // O processo já subiu: recusar o registro sem avisar a tarefa que o vigia o deixaria
            // rodando, sem dono, até o teto de vida. `notify_one` guarda a permissão mesmo se a
            // tarefa ainda não chegou ao `notified()`.
            let Ok(mut g) = self.sessoes.lock() else {
                sessao.cancelar.notify_one();
                return Err("Falha ao registrar sessão.".to_owned());
            };
            if let Some(antiga) = g.get(&id)
                && antiga.titular != titular
            {
                sessao.cancelar.notify_one();
                return Err(format!("ID de sessão '{id}' já está em uso."));
            }
            if let Some(antiga) = g.insert(id.clone(), Arc::clone(&sessao)) {
                antiga.cancelar.notify_waiters();
            }
        }

        // Opcional: aguarda `wait_for` (regex na saída).
        let mut status_espera = String::new();
        if let Some(ref alvo) = pedido.wait_for {
            let prazo = Duration::from_millis(
                pedido
                    .timeout_ms
                    .unwrap_or(10_000)
                    .clamp(200, MAX_WAIT_FOR_MS),
            );
            let ok = aguardar_condicao(&sessao, alvo, prazo).await?;
            status_espera = if ok {
                format!(" | wait_for='{alvo}' satisfeito")
            } else {
                format!(" | wait_for='{alvo}' expirou após {} ms", prazo.as_millis())
            };
        }

        let max_b = pedido
            .max_output_bytes
            .unwrap_or(politica.max_saida_run)
            .clamp(512, 32_768);
        let delta = sessao
            .saida
            .lock()
            .map(|mut b| b.ler_delta())
            .unwrap_or_default();
        let limpo = mascarar_segredos_basico(&limpar_ansi(&delta));
        let cortado = cortar_utf8_cerca_segura(&limpo, max_b);
        let estado = if sessao.ativa.load(Ordering::Acquire) {
            "rodando"
        } else {
            "encerrada"
        };

        Ok(format!(
            "[sessao {id} | {estado}{status_espera}]\n{cortado}"
        ))
    }

    fn obter_sessao(
        &self,
        titular: &str,
        id: Option<&str>,
    ) -> Result<(String, Arc<SessaoAtiva>), String> {
        let id = id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Campo 'id' da sessão é obrigatório.".to_owned())?;
        let g = self
            .sessoes
            .lock()
            .map_err(|_| "Falha ao acessar sessões.".to_owned())?;
        let Some(s) = g.get(id) else {
            return Err(format!("Sessão '{id}' não encontrada."));
        };
        if s.titular != titular {
            return Err(format!("Sessão '{id}' não encontrada."));
        }
        Ok((id.to_owned(), Arc::clone(s)))
    }

    fn ler(
        &self,
        titular: &str,
        politica: &PoliticaShell,
        pedido: &PedidoSessao,
    ) -> Result<String, String> {
        let (id, sessao) = self.obter_sessao(titular, pedido.id.as_deref())?;
        let delta = sessao
            .saida
            .lock()
            .map(|mut b| b.ler_delta())
            .unwrap_or_default();
        let max_b = pedido
            .max_output_bytes
            .unwrap_or(politica.max_saida_run)
            .clamp(512, 32_768);
        let limpo = mascarar_segredos_basico(&limpar_ansi(&delta));
        let cortado = cortar_utf8_cerca_segura(&limpo, max_b);
        let ativa = sessao.ativa.load(Ordering::Acquire);
        let cod = sessao.codigo_saida.load(Ordering::Acquire);
        let estado = if ativa {
            "rodando".to_owned()
        } else if cod != i32::MIN {
            format!("encerrada (exit {cod})")
        } else {
            "encerrada".to_owned()
        };
        Ok(format!("[sessao {id} | {estado}]\n{cortado}"))
    }

    async fn escrever(&self, titular: &str, pedido: &PedidoSessao) -> Result<String, String> {
        let (id, sessao) = self.obter_sessao(titular, pedido.id.as_deref())?;
        let entrada = pedido
            .input
            .as_deref()
            .ok_or_else(|| "session write exige campo 'input'.".to_owned())?;
        let mut g = sessao.stdin.lock().await;
        let Some(ref mut stdin) = *g else {
            return Err(format!("stdin da sessão '{id}' não está disponível."));
        };
        stdin
            .write_all(entrada.as_bytes())
            .await
            .map_err(|e| format!("Falha ao escrever na sessão '{id}': {e}"))?;
        stdin
            .flush()
            .await
            .map_err(|e| format!("Falha ao dar flush na sessão '{id}': {e}"))?;
        Ok(format!(
            "[sessao {id} | {} bytes enviados ao stdin]",
            entrada.len()
        ))
    }

    async fn encerrar(&self, titular: &str, pedido: &PedidoSessao) -> Result<String, String> {
        let (id, sessao) = self.obter_sessao(titular, pedido.id.as_deref())?;
        sessao.cancelar.notify_waiters();
        {
            let mut stdin_g = sessao.stdin.lock().await;
            *stdin_g = None;
        }
        if let Ok(mut g) = self.sessoes.lock() {
            g.remove(&id);
        }
        Ok(format!("[sessao {id} encerrada]"))
    }
}

/// `wait_for: "port:<N>"` não é aceito: esperar porta seria o `servico` conectando TCP em
/// `127.0.0.1` por conta do agente.
fn recusar_wait_for_porta(alvo: &str) -> Result<(), String> {
    if alvo.trim_start().starts_with("port:") {
        return Err(
            "wait_for 'port:' não é aceito: o shell rápido não testa portas (comando externo \
             não tem rede). Use um padrão de texto da saída."
                .to_owned(),
        );
    }
    Ok(())
}

async fn aguardar_condicao(
    sessao: &SessaoAtiva,
    alvo: &str,
    prazo: Duration,
) -> Result<bool, String> {
    let inicio = Instant::now();
    recusar_wait_for_porta(alvo)?;

    let re = Regex::new(alvo).map_err(|e| format!("wait_for regex inválido '{alvo}': {e}"))?;
    while inicio.elapsed() < prazo {
        let snapshot = sessao
            .saida
            .lock()
            .map(|b| b.espiar_tudo())
            .unwrap_or_default();
        if re.is_match(&snapshot) {
            return Ok(true);
        }
        if !sessao.ativa.load(Ordering::Acquire) {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    Ok(false)
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn pedido_start(cmd: &str) -> PedidoSessao {
        PedidoSessao {
            acao: AcaoSessao::Start,
            id: Some("s1".to_owned()),
            cmd: Some(cmd.to_owned()),
            cwd: None,
            input: None,
            wait_for: None,
            timeout_ms: Some(1_000),
            max_output_bytes: None,
        }
    }

    /// Sessão em segundo plano é processo externo: fechada por padrão e, sem executor
    /// confinado, fechada mesmo com a permissão ligada. A lista do titular fica vazia.
    #[tokio::test]
    async fn sessao_fechada_por_padrao_e_sem_executor_confinado() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir")
        };
        let mut pol = PoliticaShell::para_raiz(dir.path().to_path_buf(), dir.path().join("estado"));
        let ger = GerenciadorSessoes::novo();
        let r = ger
            .executar("alice@corp.test:1", &pol, &pedido_start("sleep 5"))
            .await;
        assert!(r.as_ref().is_err_and(|e| e.contains("bloqueado")), "{r:?}");

        pol.permitir_comandos_externos = true;
        let r = ger
            .executar("alice@corp.test:1", &pol, &pedido_start("sleep 5"))
            .await;
        assert!(r.as_ref().is_err_and(|e| e.contains("bloqueado")), "{r:?}");

        let lista = ger
            .executar(
                "alice@corp.test:1",
                &pol,
                &PedidoSessao {
                    acao: AcaoSessao::List,
                    ..pedido_start("")
                },
            )
            .await;
        assert_eq!(lista.ok().as_deref().map(str::trim), Some("[]"));
    }
}
