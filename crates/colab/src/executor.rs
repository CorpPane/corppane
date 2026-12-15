//! Supervisor e guarda de execução efêmera do Google Colab (`GuardaExecucaoColab`, `ExecutorColab`).
//!
//! Garantias implementadas conforme `CONTRATO.md` (§2, §5, §5.4):
//! - Materialização efêmera `0700`/`0600` (`create_new`) em `$XDG_RUNTIME_DIR/motor/colab-<id>/`.
//! - `HOME` isolado com `.config/colab-cli/settings.json` (`{"enable_update_check": false}`) e
//!   remoção completa de `history/*.jsonl` ao encerrar (`A5`).
//! - `env_clear()` com whitelist mínima (zero vazamento de variáveis do servidor ao `colab`).
//! - Duplo limite de tempo: `timeout_ocioso_s` (`--timeout`) + wall-clock `teto_total_s` (`A3`).
//! - Encerramento gracioso `SIGINT` (via `rustix`, sem `unsafe`) -> `SIGTERM` -> `SIGKILL`,
//!   seguido de fallback explícito `colab stop -s <endpoint|sessao>` no `encerrar_limpo` e no `Drop` (`A4`).
//! - Upload fatiado automático acima de `12 MiB` em partes de `8 MiB` com verificação `SHA-256` na VM (`A9`).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use nucleo_segredo::Segredo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use crate::dominio::{
    AceleradorColab, TETO_OCIOSO_PADRAO_S, TETO_TOTAL_PADRAO_S, validar_sessao_colab, validar_tetos,
};
use crate::erro::{CodigoErroColab, ErroColab};
use crate::oauth::AuthorizedUserColab;
use crate::parsers::{
    AcaoReconciliacao, ClasseErroCli, InfoUsoColab, InfoWhoamiColab, PlanoReconciliacao,
    RegistroSessaoGerenciada, SessaoRemotaColab, classificar_erro_cli, parsear_sessions,
    parsear_usage, parsear_whoami, planejar_reconciliacao_orfas,
};
use crate::segredos::{PoliticaSegredosColab, RedatorColab, SaidaCercadaColab, cercar_saida_colab};

/// Limite acima do qual `ContentsClient.upload` (1 PUT JSON base64) é substituído por upload fatiado.
pub const CHUNK_LIMITE_BYTES: u64 = 12 * 1024 * 1024;
/// Tamanho de cada parte enviada no upload fatiado (`8 MiB` ≈ `10,7 MiB` em base64).
pub const CHUNK_TAMANHO_BYTES: usize = 8 * 1024 * 1024;

const GRACE_SIGINT_PADRAO: Duration = Duration::from_secs(15);
const GRACE_SIGTERM_PADRAO: Duration = Duration::from_secs(5);
const TIMEOUT_STOP_PADRAO: Duration = Duration::from_secs(20);
const TIMEOUT_CMD_SIMPLES: Duration = Duration::from_secs(45);
/// Teto interno de captura de stdout/stderr bruto (256 KiB) antes de truncar em 24 KiB.
const MAX_CAPTURA_PIPE_BYTES: usize = 256 * 1024;
const MAX_CAPTURA_PIPE_CABECA: usize = 64 * 1024;
const MAX_CAPTURA_PIPE_CAUDA: usize = MAX_CAPTURA_PIPE_BYTES - MAX_CAPTURA_PIPE_CABECA;
const MARCADOR_PIPE_MEIO: &[u8] = b"\n[... saida intermediaria descartada no pipe ...]\n";

#[derive(Debug, Clone)]
pub struct ConfigExecutorColab {
    pub colab_bin: PathBuf,
    /// Diretório raiz de runtime efêmero (em produção: `$XDG_RUNTIME_DIR/motor`).
    pub dir_runtime_base: PathBuf,
    pub grace_sigint: Duration,
    pub grace_sigterm: Duration,
    pub timeout_stop: Duration,
    pub chunk_limite_bytes: u64,
    pub chunk_tamanho_bytes: usize,
}

impl ConfigExecutorColab {
    pub fn novo(colab_bin: PathBuf, dir_runtime_base: PathBuf) -> Self {
        Self {
            colab_bin,
            dir_runtime_base,
            grace_sigint: GRACE_SIGINT_PADRAO,
            grace_sigterm: GRACE_SIGTERM_PADRAO,
            timeout_stop: TIMEOUT_STOP_PADRAO,
            chunk_limite_bytes: CHUNK_LIMITE_BYTES,
            chunk_tamanho_bytes: CHUNK_TAMANHO_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoUploadColab {
    pub local: PathBuf,
    pub remoto: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoDownloadColab {
    pub remoto: String,
    pub local: PathBuf,
}

#[derive(Debug, Clone)]
pub enum FonteScriptColab {
    Arquivo(PathBuf),
    CodigoInline(String),
}

#[derive(Debug, Clone)]
pub struct PedidoExecucaoColab {
    pub perfil_slug: String,
    pub acelerador: AceleradorColab,
    pub high_mem: bool,
    pub usar_public_api: bool,
    pub fonte: FonteScriptColab,
    pub args: Vec<String>,
    pub entradas: Vec<ArquivoUploadColab>,
    pub saidas: Vec<ArquivoDownloadColab>,
    pub envs: Vec<String>,
    pub teto_total_s: u32,
    pub timeout_ocioso_s: u32,
    pub sessao_override: Option<String>,
    /// Override interno de duração wall-clock para testes determinísticos rápidos.
    pub prazo_wall_clock_override: Option<Duration>,
    /// Marca de contaminação do Modo Código (`_contaminado_a4`, §6.3 do contrato).
    pub conversa_contaminada_a4: bool,
}

impl PedidoExecucaoColab {
    pub fn simples(
        perfil_slug: impl Into<String>,
        acelerador: AceleradorColab,
        fonte: FonteScriptColab,
    ) -> Self {
        Self {
            perfil_slug: perfil_slug.into(),
            acelerador,
            high_mem: false,
            usar_public_api: false,
            fonte,
            args: Vec::new(),
            entradas: Vec::new(),
            saidas: Vec::new(),
            envs: Vec::new(),
            teto_total_s: TETO_TOTAL_PADRAO_S,
            timeout_ocioso_s: TETO_OCIOSO_PADRAO_S,
            sessao_override: None,
            prazo_wall_clock_override: None,
            conversa_contaminada_a4: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoExecucaoColab {
    pub sessao_colab: String,
    pub endpoint_remoto: Option<String>,
    pub acelerador: AceleradorColab,
    pub high_mem_efetivo: bool,
    pub script_sha256: String,
    pub codigo_saida: i32,
    pub duracao_ms: u64,
    pub auto_stop_confirmado: bool,
    pub avisos: Vec<String>,
    pub saida_cercada: String,
    pub saida_truncada: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoReconciliacaoColab {
    pub plano: PlanoReconciliacao,
    pub encerradas_ok: Vec<AcaoReconciliacao>,
    pub encerradas_erro: Vec<(String, String)>,
}

/// Guarda RAII que materializa o ambiente efêmero `0700`/`0600` (`HOME` isolado + `adc.json` +
/// `settings.json` com `enable_update_check: false`) e assegura `SIGINT -> colab stop -> zeroize -> rm`
/// tanto no encerramento normal quanto no `Drop` por cancelamento de `Future`.
pub struct GuardaExecucaoColab {
    dir_efemero: PathBuf,
    adc_path: PathBuf,
    sessions_json: PathBuf,
    colab_bin: PathBuf,
    sessao_colab: String,
    endpoint_conhecido: Option<String>,
    usar_public_api: bool,
    env_limpo: HashMap<String, String>,
    pid_ativo: Arc<AtomicU32>,
    sessao_alocada: bool,
    teardown_confirmado: bool,
    limpo: bool,
    timeout_stop: Duration,
    grace_sigint: Duration,
    grace_sigterm: Duration,
}

impl GuardaExecucaoColab {
    pub fn preparar(
        cfg: &ConfigExecutorColab,
        credencial: &AuthorizedUserColab,
        sessao_colab: String,
        usar_public_api: bool,
    ) -> Result<Self, ErroColab> {
        let exec_id = gerar_id_hex("colab", 8)?;
        criar_dir_0700(&cfg.dir_runtime_base)?;
        let dir_efemero = cfg.dir_runtime_base.join(&exec_id);
        criar_dir_0700(&dir_efemero)?;

        let cfg_colab_dir = dir_efemero.join(".config").join("colab-cli");
        criar_dir_0700(&dir_efemero.join(".config"))?;
        criar_dir_0700(&cfg_colab_dir)?;

        let settings_path = cfg_colab_dir.join("settings.json");
        gravar_arquivo_0600_novo(&settings_path, b"{\n  \"enable_update_check\": false\n}\n")?;

        let adc_json = credencial.em_json_segredo()?;
        let adc_path = dir_efemero.join("adc.json");
        if let Err(e) = gravar_arquivo_0600_novo(&adc_path, adc_json.expor().as_bytes()) {
            let _ = fs::remove_dir_all(&dir_efemero);
            return Err(e);
        }

        let sessions_json = dir_efemero.join("sessions.json");
        let env_limpo = montar_env_limpo(&dir_efemero, &adc_path, usar_public_api);

        Ok(Self {
            dir_efemero,
            adc_path,
            sessions_json,
            colab_bin: cfg.colab_bin.clone(),
            sessao_colab,
            endpoint_conhecido: None,
            usar_public_api,
            env_limpo,
            pid_ativo: Arc::new(AtomicU32::new(0)),
            sessao_alocada: false,
            teardown_confirmado: false,
            limpo: false,
            timeout_stop: cfg.timeout_stop,
            grace_sigint: cfg.grace_sigint,
            grace_sigterm: cfg.grace_sigterm,
        })
    }

    pub fn dir_efemero(&self) -> &Path {
        &self.dir_efemero
    }

    pub fn sessions_json(&self) -> &Path {
        &self.sessions_json
    }

    pub fn sessao_colab(&self) -> &str {
        &self.sessao_colab
    }

    pub fn endpoint_conhecido(&self) -> Option<&str> {
        self.endpoint_conhecido.as_deref()
    }

    pub fn marcar_alocada(&mut self) {
        self.sessao_alocada = true;
        self.atualizar_endpoint_do_disco();
    }

    pub fn marcar_teardown_confirmado(&mut self) {
        self.teardown_confirmado = true;
    }

    pub fn atualizar_endpoint_do_disco(&mut self) {
        if let Some(ep) = ler_endpoint_sessions_json(&self.sessions_json, &self.sessao_colab) {
            self.endpoint_conhecido = Some(ep);
        }
    }

    pub fn args_globais(&self) -> Vec<String> {
        let mut args = vec![
            "--auth=adc".to_owned(),
            "--config".to_owned(),
            self.sessions_json.to_string_lossy().into_owned(),
        ];
        if self.usar_public_api {
            args.push("--public-api".to_owned());
        }
        args
    }

    /// Encerramento assíncrono completo: fallback `colab stop -s <endpoint|sessao>`, zeroize de
    /// `adc.json`/`sessions.json` e remoção da pasta efêmera `0700`.
    pub async fn encerrar_limpo(&mut self, redator: &RedatorColab) -> bool {
        if self.limpo {
            return self.teardown_confirmado;
        }
        self.atualizar_endpoint_do_disco();
        if self.sessao_alocada && !self.teardown_confirmado {
            let alvo = self
                .endpoint_conhecido
                .clone()
                .unwrap_or_else(|| self.sessao_colab.clone());
            let mut args = self.args_globais();
            args.push("stop".to_owned());
            args.push("-s".to_owned());
            args.push(alvo);

            for tentativa in 0..2 {
                if let Ok(res) = rodar_subprocesso(
                    &self.colab_bin,
                    &args,
                    &self.env_limpo,
                    self.timeout_stop,
                    self.grace_sigint,
                    self.grace_sigterm,
                    None,
                    redator,
                    None,
                )
                .await
                {
                    let comb = format!("{}\n{}", res.stdout, res.stderr);
                    if res.codigo == 0
                        || comb.contains("Session terminated")
                        || comb.to_ascii_lowercase().contains("not found")
                    {
                        self.teardown_confirmado = true;
                        break;
                    }
                }
                if tentativa == 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        } else if !self.sessao_alocada {
            self.teardown_confirmado = true;
        }

        zerar_e_remover_pasta(&self.dir_efemero, &self.adc_path, &self.sessions_json);
        self.pid_ativo.store(0, Ordering::Release);
        self.limpo = true;
        self.teardown_confirmado
    }
}

impl Drop for GuardaExecucaoColab {
    fn drop(&mut self) {
        if self.limpo {
            return;
        }
        self.atualizar_endpoint_do_disco();
        let raw_pid = self.pid_ativo.swap(0, Ordering::AcqRel);
        let pid = (raw_pid > 0).then_some(raw_pid);
        let precisa_stop = self.sessao_alocada && !self.teardown_confirmado;
        let dir = self.dir_efemero.clone();
        let adc = self.adc_path.clone();
        let sessions = self.sessions_json.clone();

        if let Some(p) = pid {
            enviar_sinal_seguro(p, SinalProcesso::Int);
        }

        if !precisa_stop {
            if let Some(p) = pid {
                enviar_sinal_seguro(p, SinalProcesso::Kill);
            }
            zerar_e_remover_pasta(&dir, &adc, &sessions);
            self.limpo = true;
            return;
        }

        // Teardown de emergência em thread dedicada (evita bloquear executor Tokio durante drop de Future).
        let bin = self.colab_bin.clone();
        let mut args = self.args_globais();
        let alvo = self
            .endpoint_conhecido
            .clone()
            .unwrap_or_else(|| self.sessao_colab.clone());
        args.push("stop".to_owned());
        args.push("-s".to_owned());
        args.push(alvo);
        let env = self.env_limpo.clone();
        self.limpo = true;

        let _ = std::thread::Builder::new()
            .name("colab-drop-teardown".to_owned())
            .spawn(move || {
                if let Some(p) = pid {
                    std::thread::sleep(Duration::from_millis(250));
                    enviar_sinal_seguro(p, SinalProcesso::Term);
                    std::thread::sleep(Duration::from_millis(150));
                    enviar_sinal_seguro(p, SinalProcesso::Kill);
                }
                let mut cmd = std::process::Command::new(&bin);
                cmd.args(&args)
                    .env_clear()
                    .envs(&env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Ok(mut child) = cmd.spawn() {
                    let inicio = Instant::now();
                    while inicio.elapsed() < Duration::from_secs(10) {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                }
                zerar_e_remover_pasta(&dir, &adc, &sessions);
            });
    }
}

/// Executor principal do provedor Colab.
#[derive(Debug, Clone)]
pub struct ExecutorColab {
    cfg: ConfigExecutorColab,
}

impl ExecutorColab {
    pub fn novo(cfg: ConfigExecutorColab) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &ConfigExecutorColab {
        &self.cfg
    }

    /// Executa um job GPU/TPU/CPU efêmero com política fail-closed, duplo timeout e auto-stop.
    pub async fn executar(
        &self,
        credencial: &AuthorizedUserColab,
        pedido: &PedidoExecucaoColab,
        politica_segredos: &PoliticaSegredosColab,
        segredos_extras_conversa: &[&Segredo],
        cancelar: Option<watch::Receiver<bool>>,
    ) -> Result<ResultadoExecucaoColab, ErroColab> {
        self.executar_observando(
            credencial,
            pedido,
            politica_segredos,
            segredos_extras_conversa,
            cancelar,
            None,
        )
        .await
    }

    /// Variante de [`Self::executar`] que publica `endpoint_remoto` em tempo real assim que
    /// `sessions.json` recebe o endpoint durante `colab run`/`new`, permitindo ao reconciliador
    /// anti-órfão rastrear a sessão mesmo antes de o processo encerrar (C2).
    pub async fn executar_observando(
        &self,
        credencial: &AuthorizedUserColab,
        pedido: &PedidoExecucaoColab,
        politica_segredos: &PoliticaSegredosColab,
        segredos_extras_conversa: &[&Segredo],
        cancelar: Option<watch::Receiver<bool>>,
        endpoint_tx: Option<watch::Sender<Option<String>>>,
    ) -> Result<ResultadoExecucaoColab, ErroColab> {
        validar_tetos(pedido.teto_total_s, pedido.timeout_ocioso_s)?;

        // Regra §6.3 (taint A4): conversa contaminada não pode subir arquivos locais nem gravar na área.
        if pedido.conversa_contaminada_a4
            && (!pedido.entradas.is_empty()
                || !pedido.saidas.is_empty()
                || matches!(pedido.fonte, FonteScriptColab::Arquivo(_)))
        {
            return Err(ErroColab::novo(
                CodigoErroColab::ConversaContaminada,
                "Conversa contaminada por dado externo recente: envio ou gravação de arquivos da área no Colab bloqueado fail-closed.",
            ));
        }

        let mut segredos_validacao: Vec<&Segredo> =
            Vec::with_capacity(segredos_extras_conversa.len() + 2);
        segredos_validacao.push(&credencial.refresh_token);
        segredos_validacao.push(&credencial.client_secret);
        segredos_validacao.extend_from_slice(segredos_extras_conversa);

        let mut redator = RedatorColab::novo();
        redator.adicionar(credencial.refresh_token.clone());
        redator.adicionar(credencial.client_secret.clone());
        for s in segredos_extras_conversa {
            redator.adicionar((*s).clone());
        }

        let politica = politica_segredos
            .clone()
            .com_pasta_bloqueada(self.cfg.dir_runtime_base.clone());

        // 1. Validações fail-closed ANTES de alocar qualquer VM (zero custo em bloqueio).
        let (script_origem, script_sha256) = match &pedido.fonte {
            FonteScriptColab::Arquivo(p) => {
                let real = politica.validar_arquivo_entrada(p)?;
                politica.validar_conteudo_arquivo(&real, &segredos_validacao)?;
                let sha = calcular_sha256_arquivo(&real)?;
                (ScriptValidado::Arquivo(real), sha)
            }
            FonteScriptColab::CodigoInline(codigo) => {
                politica.validar_codigo_inline(codigo, &segredos_validacao)?;
                let sha = sha256_hex(codigo.as_bytes());
                (ScriptValidado::Inline(codigo.clone()), sha)
            }
        };

        let mut uploads_validados = Vec::with_capacity(pedido.entradas.len());
        for u in &pedido.entradas {
            let local_real = politica.validar_arquivo_entrada(&u.local)?;
            politica.validar_conteudo_arquivo(&local_real, &segredos_validacao)?;
            let remoto = normalizar_caminho_remoto(&u.remoto)?;
            uploads_validados.push(ArquivoUploadColab {
                local: local_real,
                remoto,
            });
        }

        let mut downloads_validados = Vec::with_capacity(pedido.saidas.len());
        for d in &pedido.saidas {
            let local_real = politica.validar_arquivo_saida(&d.local)?;
            let remoto = normalizar_caminho_remoto(&d.remoto)?;
            downloads_validados.push(ArquivoDownloadColab {
                remoto,
                local: local_real,
            });
        }

        let envs_validadas = politica.validar_env_vars(&pedido.envs, &segredos_validacao)?;
        politica.validar_args_script(&pedido.args, &segredos_validacao)?;

        let sessao_nome = match &pedido.sessao_override {
            Some(s) => validar_sessao_colab(s)?,
            None => gerar_id_hex("cp", 6)?,
        };

        let mut avisos = Vec::new();
        let mut flags_hw: Vec<String> = Vec::new();
        if let Some((flag, val)) = pedido.acelerador.flags_cli() {
            flags_hw.push(flag.to_owned());
            flags_hw.push(val.to_owned());
        }
        let high_mem_efetivo = if pedido.high_mem {
            if pedido.acelerador.ignora_high_mem() {
                avisos.push(format!(
                    "--high-mem ignorado pelo Colab para {} (shape único).",
                    pedido.acelerador.as_str()
                ));
                false
            } else {
                flags_hw.push("--high-mem".to_owned());
                true
            }
        } else {
            false
        };

        let mut guarda = GuardaExecucaoColab::preparar(
            &self.cfg,
            credencial,
            sessao_nome.clone(),
            pedido.usar_public_api,
        )?;
        let inicio = Instant::now();
        let duracao_teto = pedido
            .prazo_wall_clock_override
            .unwrap_or_else(|| Duration::from_secs(u64::from(pedido.teto_total_s)));
        let prazo_final = inicio + duracao_teto;
        let tempo_restante = || {
            prazo_final
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| Duration::from_millis(50))
        };

        let script_path_exec = match &script_origem {
            ScriptValidado::Arquivo(p) => p.clone(),
            ScriptValidado::Inline(codigo) => {
                let p = guarda.dir_efemero().join("script_inline.py");
                gravar_arquivo_0600_novo(&p, codigo.as_bytes())?;
                p
            }
        };

        let modo_arquivos = !uploads_validados.is_empty() || !downloads_validados.is_empty();
        // A1-R2: monta o wrapper `entry_wrapper_run.py` ANTES de spawnar `obs_handle`, evitando
        // retorno antecipado via `?` com `obs_handle` ativo; além disso `GuardaObservador` aborta
        // a tarefa no `Drop` e o watcher encerra em `Err` caso `parar_obs_tx` seja dropado.
        let script_run_oneshot = if !modo_arquivos {
            if pedido.args.is_empty() {
                Some(script_path_exec.clone())
            } else {
                let wrapper_path = guarda.dir_efemero().join("entry_wrapper_run.py");
                let wrapper_cod =
                    construir_wrapper_python_com_args(&script_path_exec, &pedido.args)?;
                gravar_arquivo_0600_novo(&wrapper_path, wrapper_cod.as_bytes())?;
                Some(wrapper_path)
            }
        } else {
            None
        };

        struct GuardaObservador(Option<tokio::task::JoinHandle<()>>);
        impl Drop for GuardaObservador {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }

        // Observador leve de `sessions.json` em tempo real (C2): propaga `endpoint_remoto`
        // assim que `colab run`/`new` grava o endpoint em disco, antes mesmo do fim do job.
        let (parar_obs_tx, mut parar_obs_rx) = watch::channel(false);
        let mut guarda_obs = GuardaObservador(endpoint_tx.as_ref().map(|tx| {
            let sessions_path = guarda.sessions_json().to_path_buf();
            let sessao_obs = sessao_nome.clone();
            let tx_obs = tx.clone();
            tokio::spawn(async move {
                let mut ultimo: Option<String> = None;
                loop {
                    if let Some(ep) = ler_endpoint_sessions_json(&sessions_path, &sessao_obs)
                        && ultimo.as_deref() != Some(ep.as_str())
                    {
                        ultimo = Some(ep.clone());
                        let _ = tx_obs.send(Some(ep));
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                        res = parar_obs_rx.changed() => {
                            if res.is_err() || *parar_obs_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            })
        }));

        let resultado_bruto: Result<SaidaSubprocesso, ErroColab> =
            if let Some(script_run) = script_run_oneshot {
                // Caminho one-shot: `colab run` aloca, executa e faz teardown nativo.
                let mut args = guarda.args_globais();
                args.push("run".to_owned());
                args.push("-s".to_owned());
                args.push(sessao_nome.clone());
                args.extend(flags_hw.iter().cloned());
                args.push("--timeout".to_owned());
                args.push(pedido.timeout_ocioso_s.to_string());
                for kv in &envs_validadas {
                    args.push("--env".to_owned());
                    args.push(kv.clone());
                }
                args.push("--".to_owned());
                args.push(script_run.to_string_lossy().into_owned());

                guarda.marcar_alocada();
                let res = rodar_subprocesso(
                    &self.cfg.colab_bin,
                    &args,
                    &guarda.env_limpo,
                    tempo_restante(),
                    self.cfg.grace_sigint,
                    self.cfg.grace_sigterm,
                    cancelar.clone(),
                    &redator,
                    Some(&guarda.pid_ativo),
                )
                .await;
                guarda.atualizar_endpoint_do_disco();
                if let (Some(tx), Some(ep)) = (&endpoint_tx, guarda.endpoint_conhecido()) {
                    let _ = tx.send(Some(ep.to_owned()));
                }
                if let Ok(ref s) = res
                    && s.stderr.contains("Session terminated.")
                    && ler_endpoint_sessions_json(guarda.sessions_json(), &sessao_nome).is_none()
                {
                    guarda.marcar_teardown_confirmado();
                }
                res
            } else {
                // Caminho completo: new -> upload (fatiado >12 MiB + SHA-256) -> exec -> download (fatiado >12 MiB) -> stop garantido.
                self.executar_com_arquivos(
                    &mut guarda,
                    &flags_hw,
                    &script_path_exec,
                    pedido,
                    &uploads_validados,
                    &downloads_validados,
                    &envs_validadas,
                    prazo_final,
                    cancelar.clone(),
                    &redator,
                    endpoint_tx.as_ref(),
                )
                .await
            };

        let _ = parar_obs_tx.send(true);
        if let Some(h) = guarda_obs.0.take() {
            let _ = h.await;
        }
        guarda.atualizar_endpoint_do_disco();
        let endpoint_final = guarda.endpoint_conhecido().map(str::to_owned);
        if let (Some(tx), Some(ep)) = (&endpoint_tx, &endpoint_final) {
            let _ = tx.send(Some(ep.clone()));
        }
        let auto_stop_ok = guarda.encerrar_limpo(&redator).await;
        let duracao_ms = inicio.elapsed().as_millis() as u64;

        let saida_proc = match resultado_bruto {
            Ok(s) => s,
            Err(mut e) => {
                if let Some(ref ep) = endpoint_final {
                    let mut det = e.detalhes.take().unwrap_or_else(|| serde_json::json!({}));
                    if let Some(obj) = det.as_object_mut() {
                        obj.entry("endpoint_remoto".to_owned())
                            .or_insert_with(|| serde_json::json!(ep));
                        obj.entry("auto_stop_confirmado".to_owned())
                            .or_insert_with(|| serde_json::json!(auto_stop_ok));
                    }
                    e.detalhes = Some(det);
                }
                return Err(e);
            }
        };

        if saida_proc.cancelado {
            return Err(ErroColab::novo(
                CodigoErroColab::Cancelada,
                format!(
                    "Execução Colab cancelada. Auto-stop: {}.",
                    if auto_stop_ok {
                        "confirmado"
                    } else {
                        "pendente_reconciliacao"
                    }
                ),
            )
            .com_detalhes(serde_json::json!({
                "endpoint_remoto": endpoint_final,
                "auto_stop_confirmado": auto_stop_ok,
            })));
        }
        if saida_proc.estourou_teto {
            return Err(ErroColab::novo(
                CodigoErroColab::TimeoutTotal,
                format!(
                    "Teto total de {}s atingido. Auto-stop: {}.",
                    pedido.teto_total_s,
                    if auto_stop_ok {
                        "confirmado"
                    } else {
                        "pendente_reconciliacao"
                    }
                ),
            )
            .com_detalhes(serde_json::json!({
                "endpoint_remoto": endpoint_final,
                "auto_stop_confirmado": auto_stop_ok,
            })));
        }

        let combinado = if saida_proc.stderr.is_empty() {
            saida_proc.stdout.clone()
        } else if saida_proc.stdout.is_empty() {
            saida_proc.stderr.clone()
        } else {
            format!(
                "{}\n--- stderr ---\n{}",
                saida_proc.stdout, saida_proc.stderr
            )
        };

        if saida_proc.codigo != 0 {
            let classe = classificar_erro_cli(&combinado);
            let SaidaCercadaColab { texto_cercado, .. } =
                cercar_saida_colab(&pedido.perfil_slug, pedido.acelerador, &combinado, &redator);
            let msg = match classe {
                ClasseErroCli::LoginVencido => format!(
                    "Sessão Google Colab vencida para '{}'. Reautentique em Conexões → Colab.",
                    pedido.perfil_slug
                ),
                ClasseErroCli::LimiteSessoes => format!(
                    "Limite de sessões/cota atingido na conta '{}'.",
                    pedido.perfil_slug
                ),
                ClasseErroCli::AceleradorIndisponivel => format!(
                    "Acelerador {} indisponível ou sem cota na conta '{}'.",
                    pedido.acelerador.as_str(),
                    pedido.perfil_slug
                ),
                ClasseErroCli::TimeoutOcioso => format!(
                    "Timeout ocioso de {}s sem saída do kernel Colab.",
                    pedido.timeout_ocioso_s
                ),
                ClasseErroCli::ExecucaoFalhou => {
                    format!("Execução remota Colab falhou (exit {}).", saida_proc.codigo)
                }
            };
            return Err(ErroColab::novo(classe.codigo_erro(), msg).com_detalhes(
                serde_json::json!({
                    "codigo_saida": saida_proc.codigo,
                    "endpoint_remoto": endpoint_final,
                    "auto_stop_confirmado": auto_stop_ok,
                    "saida_cercada": texto_cercado,
                }),
            ));
        }

        let cercada = cercar_saida_colab(
            &pedido.perfil_slug,
            pedido.acelerador,
            &saida_proc.stdout,
            &redator,
        );

        Ok(ResultadoExecucaoColab {
            sessao_colab: sessao_nome,
            endpoint_remoto: endpoint_final,
            acelerador: pedido.acelerador,
            high_mem_efetivo,
            script_sha256,
            codigo_saida: 0,
            duracao_ms,
            auto_stop_confirmado: auto_stop_ok,
            avisos,
            saida_cercada: cercada.texto_cercado,
            saida_truncada: cercada.truncada,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn executar_com_arquivos(
        &self,
        guarda: &mut GuardaExecucaoColab,
        flags_hw: &[String],
        script_path: &Path,
        pedido: &PedidoExecucaoColab,
        uploads: &[ArquivoUploadColab],
        downloads: &[ArquivoDownloadColab],
        envs: &[String],
        prazo_final: Instant,
        cancelar: Option<watch::Receiver<bool>>,
        redator: &RedatorColab,
        endpoint_tx: Option<&watch::Sender<Option<String>>>,
    ) -> Result<SaidaSubprocesso, ErroColab> {
        let restante = || {
            prazo_final
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| Duration::from_millis(50))
        };
        let sessao = guarda.sessao_colab().to_owned();

        // 1. `colab new` (B2: marca alocada ANTES de disparar o subprocesso para garantir `stop`
        // no `Drop` caso o Future seja cancelado após a alocação remota).
        let mut new_args = guarda.args_globais();
        new_args.push("new".to_owned());
        new_args.push("-s".to_owned());
        new_args.push(sessao.clone());
        new_args.extend(flags_hw.iter().cloned());

        guarda.marcar_alocada();
        let new_res = rodar_subprocesso(
            &self.cfg.colab_bin,
            &new_args,
            &guarda.env_limpo,
            restante().min(Duration::from_secs(180)),
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            cancelar.clone(),
            redator,
            Some(&guarda.pid_ativo),
        )
        .await?;
        guarda.atualizar_endpoint_do_disco();
        if let (Some(tx), Some(ep)) = (endpoint_tx, guarda.endpoint_conhecido()) {
            let _ = tx.send(Some(ep.to_owned()));
        }
        if new_res.cancelado || new_res.estourou_teto || new_res.codigo != 0 {
            return Ok(new_res);
        }

        // 2. Uploads (direto <= 12 MiB; fatiado + SHA-256 acima de 12 MiB)
        for u in uploads {
            let up_res = self
                .enviar_upload_com_chunking(guarda, u, restante, cancelar.clone(), redator)
                .await?;
            if up_res.cancelado || up_res.estourou_teto || up_res.codigo != 0 {
                return Ok(up_res);
            }
        }

        // 3. `colab exec` (com wrapper sys.argv quando houver `pedido.args`)
        let arquivo_exec = if pedido.args.is_empty() {
            script_path.to_path_buf()
        } else {
            let wrapper_path = guarda.dir_efemero().join("entry_wrapper.py");
            let wrapper_cod = construir_wrapper_python_com_args(script_path, &pedido.args)?;
            gravar_arquivo_0600_novo(&wrapper_path, wrapper_cod.as_bytes())?;
            wrapper_path
        };

        let mut exec_args = guarda.args_globais();
        exec_args.push("exec".to_owned());
        exec_args.push("-s".to_owned());
        exec_args.push(sessao.clone());
        exec_args.push("-f".to_owned());
        exec_args.push(arquivo_exec.to_string_lossy().into_owned());
        exec_args.push("--timeout".to_owned());
        exec_args.push(pedido.timeout_ocioso_s.to_string());
        for kv in envs {
            exec_args.push("--env".to_owned());
            exec_args.push(kv.clone());
        }

        let exec_res = rodar_subprocesso(
            &self.cfg.colab_bin,
            &exec_args,
            &guarda.env_limpo,
            restante(),
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            cancelar.clone(),
            redator,
            Some(&guarda.pid_ativo),
        )
        .await?;

        if exec_res.cancelado || exec_res.estourou_teto || exec_res.codigo != 0 {
            return Ok(exec_res);
        }

        // 4. Downloads (direto <= 12 MiB; fatiado + SHA-256 acima de 12 MiB, §5.4 / B5)
        for d in downloads {
            let dl_res = self
                .baixar_download_com_chunking(guarda, d, restante, cancelar.clone(), redator)
                .await?;
            if dl_res.cancelado || dl_res.estourou_teto || dl_res.codigo != 0 {
                return Ok(dl_res);
            }
        }

        Ok(exec_res)
    }

    async fn baixar_download_com_chunking(
        &self,
        guarda: &GuardaExecucaoColab,
        download: &ArquivoDownloadColab,
        restante: impl Fn() -> Duration,
        cancelar: Option<watch::Receiver<bool>>,
        redator: &RedatorColab,
    ) -> Result<SaidaSubprocesso, ErroColab> {
        if let Some(pai) = download.local.parent() {
            fs::create_dir_all(pai).map_err(|e| {
                ErroColab::novo(
                    CodigoErroColab::Interno,
                    format!("Falha ao preparar pasta de destino do download: {e}"),
                )
            })?;
        }

        let lote_id = gerar_id_hex("dl", 4)?;
        let script_probe = guarda.dir_efemero().join(format!("probe_dl_{lote_id}.py"));
        let remoto_json =
            serde_json::to_string(&download.remoto).unwrap_or_else(|_| "\"\"".to_owned());
        let limite = self.cfg.chunk_limite_bytes;
        let tam_parte = self.cfg.chunk_tamanho_bytes.max(1024);
        let codigo_probe = format!(
            "import hashlib, json, os, sys\n\
p = {remoto_json}\n\
if not os.path.isfile(p):\n\
    print('arquivo remoto ausente', file=sys.stderr)\n\
    sys.exit(2)\n\
sz = os.path.getsize(p)\n\
h = hashlib.sha256()\n\
partes = []\n\
if sz <= {limite}:\n\
    with open(p, 'rb') as f:\n\
        while True:\n\
            b = f.read(1048576)\n\
            if not b: break\n\
            h.update(b)\n\
    print('CP_DL_META ' + json.dumps({{'modo': 'direto', 'sha256': h.hexdigest(), 'partes': []}}))\n\
else:\n\
    idx = 0\n\
    with open(p, 'rb') as f:\n\
        while True:\n\
            b = f.read({tam_parte})\n\
            if not b: break\n\
            h.update(b)\n\
            rp = f'/content/.cp_dl_{lote_id}_{{idx:04d}}.bin'\n\
            with open(rp, 'wb') as out:\n\
                out.write(b)\n\
            partes.append(rp)\n\
            idx += 1\n\
    print('CP_DL_META ' + json.dumps({{'modo': 'fatiado', 'sha256': h.hexdigest(), 'partes': partes}}))\n"
        );
        gravar_arquivo_0600_novo(&script_probe, codigo_probe.as_bytes())?;

        let mut probe_args = guarda.args_globais();
        probe_args.push("exec".to_owned());
        probe_args.push("-s".to_owned());
        probe_args.push(guarda.sessao_colab().to_owned());
        probe_args.push("-f".to_owned());
        probe_args.push(script_probe.to_string_lossy().into_owned());
        probe_args.push("--timeout".to_owned());
        probe_args.push("180".to_owned());

        let probe_res = rodar_subprocesso(
            &self.cfg.colab_bin,
            &probe_args,
            &guarda.env_limpo,
            restante(),
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            cancelar.clone(),
            redator,
            Some(&guarda.pid_ativo),
        )
        .await?;
        if probe_res.cancelado || probe_res.estourou_teto || probe_res.codigo != 0 {
            return Ok(probe_res);
        }

        let meta_opt = probe_res
            .stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix("CP_DL_META "))
            .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok());

        if let Ok(md) = fs::symlink_metadata(&download.local)
            && md.file_type().is_symlink()
        {
            return Err(ErroColab::novo(
                CodigoErroColab::SegredoBloqueado,
                "Destino de download local não pode ser symlink.",
            ));
        }
        let Some(meta) = meta_opt else {
            // Fallback compatível para fake CLI sem suporte ao script de sondagem de tamanho.
            let mut dl_args = guarda.args_globais();
            dl_args.push("download".to_owned());
            dl_args.push("-s".to_owned());
            dl_args.push(guarda.sessao_colab().to_owned());
            dl_args.push(download.remoto.clone());
            dl_args.push(download.local.to_string_lossy().into_owned());
            return rodar_subprocesso(
                &self.cfg.colab_bin,
                &dl_args,
                &guarda.env_limpo,
                restante(),
                self.cfg.grace_sigint,
                self.cfg.grace_sigterm,
                cancelar,
                redator,
                Some(&guarda.pid_ativo),
            )
            .await;
        };

        let modo = meta
            .get("modo")
            .and_then(|v| v.as_str())
            .unwrap_or("direto");
        let sha_esperado = meta.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        if modo != "fatiado" {
            let mut dl_args = guarda.args_globais();
            dl_args.push("download".to_owned());
            dl_args.push("-s".to_owned());
            dl_args.push(guarda.sessao_colab().to_owned());
            dl_args.push(download.remoto.clone());
            dl_args.push(download.local.to_string_lossy().into_owned());
            let dl_res = rodar_subprocesso(
                &self.cfg.colab_bin,
                &dl_args,
                &guarda.env_limpo,
                restante(),
                self.cfg.grace_sigint,
                self.cfg.grace_sigterm,
                cancelar,
                redator,
                Some(&guarda.pid_ativo),
            )
            .await?;
            if dl_res.codigo == 0 && !sha_esperado.is_empty() {
                let sha_local = calcular_sha256_arquivo(&download.local)?;
                if !sha_local.eq_ignore_ascii_case(sha_esperado) {
                    let _ = fs::remove_file(&download.local);
                    return Err(ErroColab::novo(
                        CodigoErroColab::ExecucaoFalhou,
                        "SHA-256 divergente após download direto do Colab.",
                    ));
                }
            }
            return Ok(dl_res);
        }

        let prefixo_parte = format!("/content/.cp_dl_{lote_id}_");
        let partes: Vec<String> = meta
            .get("partes")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if partes.is_empty()
            || partes.len() > 512
            || partes.iter().any(|p| {
                !p.starts_with(&prefixo_parte)
                    || !p.ends_with(".bin")
                    || p.contains("..")
                    || p.contains('\n')
                    || p.contains('\r')
            })
        {
            return Err(ErroColab::novo(
                CodigoErroColab::ExecucaoFalhou,
                "Metadados de download fatiado do Colab inválidos ou fora do prefixo esperado.",
            ));
        }
        let dir_partes = guarda.dir_efemero().join(format!("dl_chunks_{lote_id}"));
        criar_dir_0700(&dir_partes)?;

        let mut arq_final = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&download.local)
            .map_err(|e| {
                ErroColab::novo(
                    CodigoErroColab::Interno,
                    format!("Falha ao criar destino local de download fatiado: {e}"),
                )
            })?;
        let mut hasher = Sha256::new();
        let mut ultimo_ok = probe_res;

        for (idx, rem_parte) in partes.iter().enumerate() {
            let loc_parte = dir_partes.join(format!("p_{idx:04}.bin"));
            let mut dl_args = guarda.args_globais();
            dl_args.push("download".to_owned());
            dl_args.push("-s".to_owned());
            dl_args.push(guarda.sessao_colab().to_owned());
            dl_args.push(rem_parte.clone());
            dl_args.push(loc_parte.to_string_lossy().into_owned());
            let r = rodar_subprocesso(
                &self.cfg.colab_bin,
                &dl_args,
                &guarda.env_limpo,
                restante(),
                self.cfg.grace_sigint,
                self.cfg.grace_sigterm,
                cancelar.clone(),
                redator,
                Some(&guarda.pid_ativo),
            )
            .await;
            let r = match r {
                Ok(v) if !v.cancelado && !v.estourou_teto && v.codigo == 0 => v,
                other => {
                    let _ = fs::remove_dir_all(&dir_partes);
                    let _ = fs::remove_file(&download.local);
                    self.limpar_partes_remotas(guarda, &partes, &lote_id, restante, redator)
                        .await;
                    return other;
                }
            };
            // Erro de E/S na remontagem limpa como a falha do download acima: sem isso ficavam
            // o destino parcial, as partes locais e as partes em `/content` no Colab.
            let remontar = fs::read(&loc_parte)
                .map_err(|e| {
                    ErroColab::novo(
                        CodigoErroColab::Interno,
                        format!("Falha ao ler parte baixada do Colab: {e}"),
                    )
                })
                .and_then(|bytes| {
                    hasher.update(&bytes);
                    arq_final.write_all(&bytes).map_err(|e| {
                        ErroColab::novo(
                            CodigoErroColab::Interno,
                            format!("Falha ao gravar parte no destino local: {e}"),
                        )
                    })
                });
            if let Err(e) = remontar {
                drop(arq_final);
                let _ = fs::remove_dir_all(&dir_partes);
                let _ = fs::remove_file(&download.local);
                self.limpar_partes_remotas(guarda, &partes, &lote_id, restante, redator)
                    .await;
                return Err(e);
            }
            let _ = fs::remove_file(&loc_parte);
            ultimo_ok = r;
        }
        let _ = arq_final.flush();
        drop(arq_final);
        let _ = fs::remove_dir_all(&dir_partes);
        self.limpar_partes_remotas(guarda, &partes, &lote_id, restante, redator)
            .await;

        let dig = hasher.finalize();
        let mut sha_local = String::with_capacity(64);
        for b in dig {
            use std::fmt::Write as _;
            let _ = write!(&mut sha_local, "{b:02x}");
        }
        if !sha_esperado.is_empty() && !sha_local.eq_ignore_ascii_case(sha_esperado) {
            let _ = fs::remove_file(&download.local);
            return Err(ErroColab::novo(
                CodigoErroColab::ExecucaoFalhou,
                "SHA-256 divergente após remontagem do download fatiado do Colab.",
            ));
        }
        Ok(ultimo_ok)
    }

    async fn limpar_partes_remotas(
        &self,
        guarda: &GuardaExecucaoColab,
        partes: &[String],
        lote_id: &str,
        restante: impl Fn() -> Duration,
        redator: &RedatorColab,
    ) {
        if partes.is_empty() {
            return;
        }
        let script_limpar = guarda
            .dir_efemero()
            .join(format!("cleanup_dl_{lote_id}.py"));
        let partes_json = serde_json::to_string(partes).unwrap_or_else(|_| "[]".to_owned());
        let codigo = format!(
            "import os\nfor p in {partes_json}:\n    try:\n        os.remove(p)\n    except OSError:\n        pass\n"
        );
        if gravar_arquivo_0600_novo(&script_limpar, codigo.as_bytes()).is_err() {
            return;
        }
        let mut args = guarda.args_globais();
        args.push("exec".to_owned());
        args.push("-s".to_owned());
        args.push(guarda.sessao_colab().to_owned());
        args.push("-f".to_owned());
        args.push(script_limpar.to_string_lossy().into_owned());
        args.push("--timeout".to_owned());
        args.push("30".to_owned());
        let _ = rodar_subprocesso(
            &self.cfg.colab_bin,
            &args,
            &guarda.env_limpo,
            restante().min(Duration::from_secs(30)),
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            None,
            redator,
            None,
        )
        .await;
    }

    async fn enviar_upload_com_chunking(
        &self,
        guarda: &GuardaExecucaoColab,
        upload: &ArquivoUploadColab,
        restante: impl Fn() -> Duration,
        cancelar: Option<watch::Receiver<bool>>,
        redator: &RedatorColab,
    ) -> Result<SaidaSubprocesso, ErroColab> {
        let meta = fs::metadata(&upload.local).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::ArquivoNaoEncontrado,
                format!("Falha ao ler tamanho do upload: {e}"),
            )
        })?;

        if meta.len() <= self.cfg.chunk_limite_bytes {
            let mut args = guarda.args_globais();
            args.push("upload".to_owned());
            args.push("-s".to_owned());
            args.push(guarda.sessao_colab().to_owned());
            args.push(upload.local.to_string_lossy().into_owned());
            args.push(upload.remoto.clone());
            return rodar_subprocesso(
                &self.cfg.colab_bin,
                &args,
                &guarda.env_limpo,
                restante(),
                self.cfg.grace_sigint,
                self.cfg.grace_sigterm,
                cancelar,
                redator,
                None,
            )
            .await;
        }

        let sha_esperado = calcular_sha256_arquivo(&upload.local)?;
        let lote_id = gerar_id_hex("lote", 6)?;
        let dir_partes = guarda.dir_efemero().join(&lote_id);
        criar_dir_0700(&dir_partes)?;

        let mut partes_remotas = Vec::new();
        let mut arq = File::open(&upload.local).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::ArquivoNaoEncontrado,
                format!("Falha ao abrir arquivo para fatiamento: {e}"),
            )
        })?;
        let tam_parte = self.cfg.chunk_tamanho_bytes.max(1024);
        let mut buf = vec![0u8; tam_parte];
        let mut idx: usize = 0;

        loop {
            let lidos = ler_bloco_completo(&mut arq, &mut buf)?;
            if lidos == 0 {
                break;
            }
            let nome_parte = format!(".cp_chunk_{lote_id}_{idx:04}.bin");
            let local_parte = dir_partes.join(&nome_parte);
            let remoto_parte = format!("/content/{nome_parte}");
            gravar_arquivo_0600_novo(&local_parte, &buf[..lidos])?;
            partes_remotas.push(remoto_parte.clone());

            let mut up_args = guarda.args_globais();
            up_args.push("upload".to_owned());
            up_args.push("-s".to_owned());
            up_args.push(guarda.sessao_colab().to_owned());
            up_args.push(local_parte.to_string_lossy().into_owned());
            up_args.push(remoto_parte);

            let up_res = rodar_subprocesso(
                &self.cfg.colab_bin,
                &up_args,
                &guarda.env_limpo,
                restante(),
                self.cfg.grace_sigint,
                self.cfg.grace_sigterm,
                cancelar.clone(),
                redator,
                None,
            )
            .await;
            let _ = fs::remove_file(&local_parte);
            let up_res = up_res?;
            if up_res.cancelado || up_res.estourou_teto || up_res.codigo != 0 {
                let _ = fs::remove_dir_all(&dir_partes);
                return Ok(up_res);
            }
            idx += 1;
        }
        let _ = fs::remove_dir_all(&dir_partes);

        // Script remoto de remontagem + verificação SHA-256 + limpeza de partes em `finally`.
        let script_remontar = guarda
            .dir_efemero()
            .join(format!("reassemble_{lote_id}.py"));
        let partes_json =
            serde_json::to_string(&partes_remotas).unwrap_or_else(|_| "[]".to_owned());
        let destino_json =
            serde_json::to_string(&upload.remoto).unwrap_or_else(|_| "\"\"".to_owned());
        let sha_json = serde_json::to_string(&sha_esperado).unwrap_or_else(|_| "\"\"".to_owned());
        let codigo_remontar = format!(
            "import hashlib, os, sys\n\
partes = {partes_json}\n\
destino = {destino_json}\n\
esperado = {sha_json}\n\
os.makedirs(os.path.dirname(destino) or '/content', exist_ok=True)\n\
h = hashlib.sha256()\n\
try:\n\
    with open(destino, 'wb') as out:\n\
        for p in partes:\n\
            with open(p, 'rb') as inp:\n\
                while True:\n\
                    bloco = inp.read(1048576)\n\
                    if not bloco:\n\
                        break\n\
                    h.update(bloco)\n\
                    out.write(bloco)\n\
finally:\n\
    for p in partes:\n\
        try:\n\
            os.remove(p)\n\
        except OSError:\n\
            pass\n\
atual = h.hexdigest()\n\
if atual != esperado:\n\
    try:\n\
        os.remove(destino)\n\
    except OSError:\n\
        pass\n\
    print(f'SHA-256 divergente: {{atual}} != {{esperado}}', file=sys.stderr)\n\
    sys.exit(1)\n"
        );
        gravar_arquivo_0600_novo(&script_remontar, codigo_remontar.as_bytes())?;

        let mut exec_args = guarda.args_globais();
        exec_args.push("exec".to_owned());
        exec_args.push("-s".to_owned());
        exec_args.push(guarda.sessao_colab().to_owned());
        exec_args.push("-f".to_owned());
        exec_args.push(script_remontar.to_string_lossy().into_owned());
        exec_args.push("--timeout".to_owned());
        exec_args.push("180".to_owned());

        let rem_res = rodar_subprocesso(
            &self.cfg.colab_bin,
            &exec_args,
            &guarda.env_limpo,
            restante(),
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            cancelar,
            redator,
            None,
        )
        .await?;
        if rem_res.codigo != 0 && rem_res.stderr.contains("SHA-256 divergente") {
            return Err(ErroColab::novo(
                CodigoErroColab::IntegridadeUploadFalhou,
                "SHA-256 divergente ao remontar arquivo fatiado na VM Colab.",
            ));
        }
        Ok(rem_res)
    }

    pub async fn conferir_whoami(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
    ) -> Result<InfoWhoamiColab, ErroColab> {
        let out = self
            .rodar_comando_curto(credencial, usar_public_api, &["whoami"])
            .await?;
        Ok(parsear_whoami(&out))
    }

    pub async fn consultar_uso(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
    ) -> Result<InfoUsoColab, ErroColab> {
        let out = self
            .rodar_comando_curto(credencial, usar_public_api, &["usage"])
            .await?;
        Ok(parsear_usage(&out))
    }

    pub async fn listar_sessoes(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
    ) -> Result<Vec<SessaoRemotaColab>, ErroColab> {
        let out = self
            .rodar_comando_curto(credencial, usar_public_api, &["sessions"])
            .await?;
        Ok(parsear_sessions(&out))
    }

    pub async fn encerrar_sessao(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
        alvo_sessao_ou_endpoint: &str,
    ) -> Result<(), ErroColab> {
        let alvo = alvo_sessao_ou_endpoint.trim();
        if alvo.is_empty() || alvo.len() > 128 || alvo.chars().any(char::is_whitespace) {
            return Err(ErroColab::novo(
                CodigoErroColab::EntradaInvalida,
                "Identificador de sessão/endpoint inválido para encerramento.",
            ));
        }
        let _ = self
            .rodar_comando_curto(credencial, usar_public_api, &["stop", "-s", alvo])
            .await?;
        Ok(())
    }

    /// Reconciliador anti-órfão: lê `colab sessions`, distingue sessões do CorpPane vs. externas
    /// manuais e encerra via `colab stop -s <endpoint>` apenas órfãs/expiradas do CorpPane.
    pub async fn reconciliar_orfas(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
        registradas: &[RegistroSessaoGerenciada],
        agora_ms: i64,
    ) -> Result<ResultadoReconciliacaoColab, ErroColab> {
        let remotas = self.listar_sessoes(credencial, usar_public_api).await?;
        let plano = planejar_reconciliacao_orfas(&remotas, registradas, agora_ms);
        let mut encerradas_ok = Vec::new();
        let mut encerradas_erro = Vec::new();

        for acao in &plano.encerrar_orfas {
            match self
                .encerrar_sessao(credencial, usar_public_api, &acao.endpoint)
                .await
            {
                Ok(()) => encerradas_ok.push(acao.clone()),
                Err(e) => encerradas_erro.push((acao.endpoint.clone(), e.mensagem)),
            }
        }

        Ok(ResultadoReconciliacaoColab {
            plano,
            encerradas_ok,
            encerradas_erro,
        })
    }

    async fn rodar_comando_curto(
        &self,
        credencial: &AuthorizedUserColab,
        usar_public_api: bool,
        subcomando: &[&str],
    ) -> Result<String, ErroColab> {
        let mut redator = RedatorColab::novo();
        redator.adicionar(credencial.refresh_token.clone());
        redator.adicionar(credencial.client_secret.clone());

        let mut guarda = GuardaExecucaoColab::preparar(
            &self.cfg,
            credencial,
            gerar_id_hex("ctl", 4)?,
            usar_public_api,
        )?;
        let mut args = guarda.args_globais();
        args.extend(subcomando.iter().map(|s| (*s).to_owned()));

        let res = rodar_subprocesso(
            &self.cfg.colab_bin,
            &args,
            &guarda.env_limpo,
            TIMEOUT_CMD_SIMPLES,
            self.cfg.grace_sigint,
            self.cfg.grace_sigterm,
            None,
            &redator,
            None,
        )
        .await;
        let _ = guarda.encerrar_limpo(&redator).await;
        let res = res?;

        if res.estourou_teto {
            return Err(ErroColab::novo(
                CodigoErroColab::TimeoutTotal,
                "Tempo esgotado no comando auxiliar do Colab CLI.",
            ));
        }
        if res.codigo != 0 {
            let comb = format!("{}\n{}", res.stdout, res.stderr);
            let cls = classificar_erro_cli(&comb);
            return Err(ErroColab::novo(
                cls.codigo_erro(),
                format!(
                    "Comando Colab falhou (exit {}): {}",
                    res.codigo,
                    comb.trim()
                ),
            ));
        }
        Ok(res.stdout)
    }
}

enum ScriptValidado {
    Arquivo(PathBuf),
    Inline(String),
}

struct SaidaSubprocesso {
    codigo: i32,
    stdout: String,
    stderr: String,
    estourou_teto: bool,
    cancelado: bool,
}

#[allow(clippy::too_many_arguments)]
async fn rodar_subprocesso(
    colab_bin: &Path,
    args: &[String],
    env_limpo: &HashMap<String, String>,
    timeout_total: Duration,
    grace_sigint: Duration,
    grace_sigterm: Duration,
    mut cancelar: Option<watch::Receiver<bool>>,
    redator: &RedatorColab,
    pid_out: Option<&Arc<AtomicU32>>,
) -> Result<SaidaSubprocesso, ErroColab> {
    let mut cmd = Command::new(colab_bin);
    cmd.args(args)
        .env_clear()
        .envs(env_limpo)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ErroColab::novo(
                CodigoErroColab::CliIndisponivel,
                format!(
                    "Binário oficial google-colab-cli não encontrado em '{}'.",
                    colab_bin.display()
                ),
            )
        } else {
            ErroColab::novo(
                CodigoErroColab::CliIndisponivel,
                format!("Falha ao iniciar google-colab-cli: {e}"),
            )
        }
    })?;

    let pid = child.id();
    if let (Some(slot), Some(p)) = (pid_out, pid) {
        slot.store(p, Ordering::Release);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let h_out = tokio::spawn(async move { ler_pipe_limitado(stdout_pipe).await });
    let h_err = tokio::spawn(async move { ler_pipe_limitado(stderr_pipe).await });

    let mut estourou_teto = false;
    let mut cancelado = false;

    let status_opt = tokio::select! {
        res = child.wait() => Some(res),
        _ = tokio::time::sleep(timeout_total) => {
            estourou_teto = true;
            None
        }
        _ = esperar_cancelamento(&mut cancelar) => {
            cancelado = true;
            None
        }
    };

    let status = match status_opt {
        Some(Ok(st)) => st,
        Some(Err(e)) => {
            if let Some(slot) = pid_out {
                slot.store(0, Ordering::Release);
            }
            return Err(ErroColab::novo(
                CodigoErroColab::Interno,
                format!("Erro ao aguardar processo colab: {e}"),
            ));
        }
        None => {
            let st =
                encerrar_filho_graciosamente(&mut child, pid, grace_sigint, grace_sigterm).await;
            if let Some(slot) = pid_out {
                slot.store(0, Ordering::Release);
            }
            st?
        }
    };
    if let Some(slot) = pid_out {
        slot.store(0, Ordering::Release);
    }

    let raw_out = h_out.await.unwrap_or_default();
    let raw_err = h_err.await.unwrap_or_default();
    let stdout = redator.redigir(&String::from_utf8_lossy(&raw_out));
    let stderr = redator.redigir(&String::from_utf8_lossy(&raw_err));
    let codigo = status.code().unwrap_or(1);

    Ok(SaidaSubprocesso {
        codigo,
        stdout,
        stderr,
        estourou_teto,
        cancelado,
    })
}

async fn esperar_cancelamento(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(r) => {
            if *r.borrow() {
                return;
            }
            loop {
                if r.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                if *r.borrow() {
                    return;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Envia `SIGINT` -> aguarda `grace_sigint` -> `SIGTERM` -> `grace_sigterm` -> `SIGKILL`.
async fn encerrar_filho_graciosamente(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    grace_sigint: Duration,
    grace_sigterm: Duration,
) -> Result<std::process::ExitStatus, ErroColab> {
    if let Some(p) = pid {
        enviar_sinal_seguro(p, SinalProcesso::Int);
        if let Ok(Ok(st)) = tokio::time::timeout(grace_sigint, child.wait()).await {
            return Ok(st);
        }
        enviar_sinal_seguro(p, SinalProcesso::Term);
        if let Ok(Ok(st)) = tokio::time::timeout(grace_sigterm, child.wait()).await {
            return Ok(st);
        }
    }
    let _ = child.kill().await;
    child.wait().await.map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao colher processo colab após SIGKILL: {e}"),
        )
    })
}

#[derive(Clone, Copy)]
enum SinalProcesso {
    Int,
    Term,
    Kill,
}

#[cfg(unix)]
fn enviar_sinal_seguro(pid_raw: u32, sinal: SinalProcesso) {
    use rustix::process::{Pid, Signal, kill_process};
    let Ok(pid_i32) = i32::try_from(pid_raw) else {
        return;
    };
    let Some(pid) = Pid::from_raw(pid_i32) else {
        return;
    };
    let sig = match sinal {
        SinalProcesso::Int => Signal::INT,
        SinalProcesso::Term => Signal::TERM,
        SinalProcesso::Kill => Signal::KILL,
    };
    let _ = kill_process(pid, sig);
}

#[cfg(not(unix))]
fn enviar_sinal_seguro(_pid_raw: u32, _sinal: SinalProcesso) {}

async fn ler_pipe_limitado<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> Vec<u8> {
    let Some(mut p) = pipe else {
        return Vec::new();
    };
    let mut cabeca = Vec::new();
    let mut cauda: VecDeque<u8> = VecDeque::new();
    let mut truncado = false;
    let mut buf = [0u8; 8192];
    loop {
        match p.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut fatia = &buf[..n];
                if cabeca.len() < MAX_CAPTURA_PIPE_CABECA {
                    let cabe = (MAX_CAPTURA_PIPE_CABECA - cabeca.len()).min(fatia.len());
                    cabeca.extend_from_slice(&fatia[..cabe]);
                    fatia = &fatia[cabe..];
                }
                if !fatia.is_empty() {
                    if fatia.len() >= MAX_CAPTURA_PIPE_CAUDA {
                        truncado = true;
                        cauda.clear();
                        cauda.extend(&fatia[fatia.len() - MAX_CAPTURA_PIPE_CAUDA..]);
                    } else {
                        let excesso =
                            (cauda.len() + fatia.len()).saturating_sub(MAX_CAPTURA_PIPE_CAUDA);
                        if excesso > 0 {
                            truncado = true;
                            cauda.drain(..excesso);
                        }
                        cauda.extend(fatia);
                    }
                }
                // Continua drenando o pipe para evitar EPIPE no processo filho.
            }
        }
    }
    if truncado {
        cabeca.extend_from_slice(MARCADOR_PIPE_MEIO);
    }
    let (a, b) = cauda.as_slices();
    cabeca.extend_from_slice(a);
    cabeca.extend_from_slice(b);
    cabeca
}

fn montar_env_limpo(
    dir_efemero: &Path,
    adc_path: &Path,
    usar_public_api: bool,
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    let path_env =
        std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned());
    env.insert("PATH".to_owned(), path_env);
    env.insert(
        "HOME".to_owned(),
        dir_efemero.to_string_lossy().into_owned(),
    );
    env.insert(
        "LANG".to_owned(),
        std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_owned()),
    );
    env.insert(
        "LC_ALL".to_owned(),
        std::env::var("LC_ALL").unwrap_or_else(|_| "C.UTF-8".to_owned()),
    );
    env.insert(
        "TZ".to_owned(),
        std::env::var("TZ").unwrap_or_else(|_| "UTC".to_owned()),
    );
    env.insert(
        "GOOGLE_APPLICATION_CREDENTIALS".to_owned(),
        adc_path.to_string_lossy().into_owned(),
    );
    for opcional in ["SSL_CERT_FILE", "HTTPS_PROXY", "NO_PROXY"] {
        if let Ok(v) = std::env::var(opcional)
            && !v.is_empty()
        {
            env.insert(opcional.to_owned(), v);
        }
    }
    if usar_public_api {
        env.insert("COLAB_CLI_PUBLIC_API".to_owned(), "1".to_owned());
    }
    env
}

fn criar_dir_0700(caminho: &Path) -> Result<(), ErroColab> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    b.mode(0o700);
    b.create(caminho).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao criar diretório efêmero 0700: {e}"),
        )
    })?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(caminho, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn gravar_arquivo_0600_novo(caminho: &Path, dados: &[u8]) -> Result<(), ErroColab> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(caminho).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao gravar arquivo privado 0600: {e}"),
        )
    })?;
    f.write_all(dados).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao escrever arquivo privado 0600: {e}"),
        )
    })?;
    let _ = f.sync_all();
    Ok(())
}

fn zerar_arquivo_best_effort(caminho: &Path) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(caminho)
        && let Ok(meta) = f.metadata()
    {
        let len = usize::try_from(meta.len()).unwrap_or(0).min(1024 * 1024);
        if len > 0 {
            let _ = f.seek(SeekFrom::Start(0));
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(caminho);
}

fn zerar_e_remover_pasta(dir: &Path, adc: &Path, sessions: &Path) {
    zerar_arquivo_best_effort(adc);
    zerar_arquivo_best_effort(sessions);
    let _ = fs::remove_dir_all(dir);
}

fn ler_endpoint_sessions_json(sessions_json: &Path, sessao_nome: &str) -> Option<String> {
    let texto = fs::read_to_string(sessions_json).ok()?;
    let val: serde_json::Value = serde_json::from_str(&texto).ok()?;
    let mapa = val.as_object()?;
    if let Some(ep) = mapa
        .get(sessao_nome)
        .and_then(|v| v.get("endpoint"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(ep.to_owned());
    }
    if mapa.len() == 1 {
        return mapa
            .values()
            .next()
            .and_then(|v| v.get("endpoint"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    None
}

fn normalizar_caminho_remoto(remoto: &str) -> Result<String, ErroColab> {
    let r = remoto.trim();
    if r.is_empty() || r.len() > 400 || r.contains('\0') || r.contains("..") {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            format!("Caminho remoto Colab inválido: '{r}'."),
        ));
    }
    if r.starts_with('/') {
        Ok(r.to_owned())
    } else {
        Ok(format!("/content/{r}"))
    }
}

fn remover_shebang(raw: &str) -> &str {
    if let Some(resto) = raw.strip_prefix("#!") {
        match resto.find('\n') {
            Some(pos) => &resto[pos + 1..],
            None => "",
        }
    } else {
        raw
    }
}

fn construir_wrapper_python_com_args(
    script_path: &Path,
    script_args: &[String],
) -> Result<String, ErroColab> {
    let raw = fs::read_to_string(script_path).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::ArquivoNaoEncontrado,
            format!("Falha ao ler script Python: {e}"),
        )
    })?;
    let basename = script_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("script.py");
    let mut argv = Vec::with_capacity(script_args.len() + 1);
    argv.push(basename.to_owned());
    argv.extend(script_args.iter().cloned());
    let argv_json = serde_json::to_string(&argv).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao serializar argv Python: {e}"),
        )
    })?;
    let argv_json_lit = serde_json::to_string(&argv_json).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            format!("Falha ao escapar argv Python: {e}"),
        )
    })?;
    let corpo = remover_shebang(&raw);

    // Replica o prelúdio oficial do `google-colab-cli 0.8.1` (`_build_script_payload`):
    // `colab run` e `colab exec -f` enviam o arquivo como célula IPython (`runtime.execute_code`).
    // Manter o corpo literal (sem `exec(compile(...))`) preserva magics (`%`/`!`), `await` no topo,
    // `pickle`/`multiprocessing` em `__main__`, `inspect.getsource` e `from __future__ import`.
    Ok(format!(
        "import json, sys, warnings\n\
sys.argv = json.loads({argv_json_lit})\n\
__name__ = '__main__'\n\
warnings.filterwarnings('ignore', message='To exit: use')\n\
{corpo}"
    ))
}

fn ler_bloco_completo(arq: &mut File, buf: &mut [u8]) -> Result<usize, ErroColab> {
    let mut total = 0;
    while total < buf.len() {
        let n = arq.read(&mut buf[total..]).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::Interno,
                format!("Falha ao ler bloco de upload: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn calcular_sha256_arquivo(caminho: &Path) -> Result<String, ErroColab> {
    let mut arq = File::open(caminho).map_err(|e| {
        ErroColab::novo(
            CodigoErroColab::ArquivoNaoEncontrado,
            format!("Falha ao abrir arquivo para SHA-256: {e}"),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = arq.read(&mut buf).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::Interno,
                format!("Falha ao calcular SHA-256: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_para_hex(&hasher.finalize()))
}

fn sha256_hex(dados: &[u8]) -> String {
    bytes_para_hex(&Sha256::digest(dados))
}

fn gerar_id_hex(prefixo: &str, bytes_len: usize) -> Result<String, ErroColab> {
    let mut buf = vec![0u8; bytes_len];
    getrandom::fill(&mut buf).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            "Falha ao obter aleatório CSPRNG do sistema.",
        )
    })?;
    Ok(format!("{prefixo}-{}", bytes_para_hex(&buf)))
}

fn bytes_para_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}
