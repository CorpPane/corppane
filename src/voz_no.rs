//! Processamento local de voz (STT e TTS) no nó do CorpPane.
//!
//! Permite que qualquer máquina conectada como nó (ex.: notebook com GPU RTX,
//! PC local ou servidor próprio) execute transcrição (ouvir áudios) e síntese
//! de voz narrada (TTS) usando um motor OpenAI-compatível em loopback
//! (`127.0.0.1` / `localhost` / `[::1]`, como Speaches, Faster-Whisper,
//! Kokoro-FastAPI ou Piper), trafegando pelo túnel TLS já autenticado do nó
//! sem abrir portas externas.
//!
//! Invariantes de segurança:
//! - Somente endereços HTTP de loopback são aceitos (`validar_url_loopback`);
//!   nenhum pedido de rede sai para LAN, internet ou metadados de nuvem.
//! - Tetos rígidos de tamanho (`10 MiB` em bruto) para caber no teto de 16 MiB
//!   do quadro WebSocket do contrato.
//! - Nenhum token ou texto transcrito vai para `no.estado` ou logs.
//! - Detecção de GPU no Linux lê apenas `/proc/driver/nvidia/gpus/*/information`
//!   (leitura pura de arquivo, sem processo filho).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::contrato::{self, Erro};
use crate::http::{self, Resposta};
use crate::nucleo::Motor;
use crate::politica::Config;

/// Teto em bytes crus do áudio aceito para transcrição ou devolvido em TTS (10 MiB).
pub const MAX_AUDIO_NO_BYTES: usize = 10 * 1024 * 1024;
/// Teto de caracteres aceitos para síntese TTS.
const MAX_TEXTO_TTS: usize = 4_000;
/// Teto da resposta de sondagem de saúde/modelos.
const TETO_SONDA_BYTES: usize = 256 * 1024;
/// Intervalo da sonda periódica em segundo plano.
const INTERVALO_SONDA: Duration = Duration::from_secs(60);
/// Timeout curto de sondagem local em loopback.
const TIMEOUT_SONDA: Duration = Duration::from_millis(450);
/// Timeout para inferência de voz (STT/TTS) no motor local.
const TIMEOUT_INFERENCIA: Duration = Duration::from_secs(40);
/// Variável de ambiente para desligar a sonda periódica em testes (`0`, `nao`, `desligado`).
pub const VAR_DESLIGAR_SONDA: &str = "MOTOR_VOZ_SONDA";

/// Endereço loopback validado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinoLoopback {
    pub host_conectar: String,
    pub host_cabecalho: String,
    pub porta: u16,
    pub prefixo: String,
}

impl DestinoLoopback {
    fn caminho(&self, sufixo: &str) -> String {
        if self.prefixo.is_empty() {
            sufixo.to_owned()
        } else {
            format!("{}{}", self.prefixo.trim_end_matches('/'), sufixo)
        }
    }
}

/// Valida que a URL aponta estritamente para loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validar_url_loopback(url: &str) -> Result<DestinoLoopback, String> {
    let limpa = url.trim();
    if limpa.is_empty() || limpa.len() > 256 || limpa.chars().any(char::is_control) {
        return Err("URL local de voz inválida.".to_owned());
    }
    let resto = limpa
        .strip_prefix("http://")
        .ok_or_else(|| "URL local de voz deve usar http:// em loopback.".to_owned())?;
    if resto.contains('@')
        || resto.contains('?')
        || resto.contains('#')
        || resto.chars().any(char::is_whitespace)
    {
        return Err("URL local de voz contém caracteres não permitidos.".to_owned());
    }
    let (autoridade, prefixo_raw) = match resto.find('/') {
        Some(idx) => (&resto[..idx], &resto[idx..]),
        None => (resto, ""),
    };
    if prefixo_raw.contains("..") {
        return Err("Caminho da URL local de voz inválido.".to_owned());
    }
    let (host_conectar, host_cabecalho, porta_str) = if let Some(sem_abre) =
        autoridade.strip_prefix('[')
    {
        let (h, p) = sem_abre
            .split_once("]:")
            .ok_or_else(|| "Porta obrigatória em URL IPv6 loopback.".to_owned())?;
        if h != "::1" {
            return Err("Somente loopback ([::1]) é permitido para voz local.".to_owned());
        }
        ("::1".to_owned(), format!("[::1]:{p}"), p)
    } else {
        let (h, p) = autoridade
            .split_once(':')
            .ok_or_else(|| "Porta obrigatória na URL local de voz.".to_owned())?;
        let hl = h.to_ascii_lowercase();
        if hl != "127.0.0.1" && hl != "localhost" {
            return Err(
                "Somente loopback (127.0.0.1 ou localhost) é permitido para voz local.".to_owned(),
            );
        }
        ("127.0.0.1".to_owned(), format!("{hl}:{p}"), p)
    };
    let porta: u16 = porta_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "Porta inválida na URL local de voz.".to_owned())?;
    let prefixo = prefixo_raw.trim_end_matches('/').to_owned();
    Ok(DestinoLoopback {
        host_conectar,
        host_cabecalho,
        porta,
        prefixo,
    })
}

/// Extrai o nome do modelo da GPU a partir de `/proc/driver/nvidia/gpus/*/information`.
pub fn parsear_nvidia_proc_info(texto: &str) -> Option<String> {
    for linha in texto.lines() {
        let Some((chave, valor)) = linha.split_once(':') else {
            continue;
        };
        if chave.trim().eq_ignore_ascii_case("Model") {
            let limpo = valor.trim();
            if !limpo.is_empty() && limpo.chars().count() <= 120 {
                return Some(limpo.to_owned());
            }
        }
    }
    None
}

/// Detecta GPU local sem disparar processo filho.
pub fn detectar_gpu_local() -> Option<String> {
    if let Ok(env_gpu) = std::env::var("CORPPANE_VOZ_GPU") {
        let limpo = env_gpu.trim();
        if !limpo.is_empty() && limpo.chars().count() <= 120 && !limpo.chars().any(char::is_control)
        {
            return Some(limpo.to_owned());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(entradas) = std::fs::read_dir("/proc/driver/nvidia/gpus") {
            for ent in entradas.flatten() {
                let arq = ent.path().join("information");
                if let Ok(conteudo) = std::fs::read_to_string(arq)
                    && let Some(modelo) = parsear_nvidia_proc_info(&conteudo)
                {
                    return Some(modelo);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
struct ConfigVozResolvida {
    stt_url: Option<String>,
    tts_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct RetratoVoz {
    conferido_em: Option<i64>,
    stt_pronto: bool,
    tts_pronto: bool,
    motor_stt: String,
    motor_tts: String,
    stt_url_ativa: Option<String>,
    tts_url_ativa: Option<String>,
    gpu: Option<String>,
}

impl RetratoVoz {
    fn para_json(&self) -> Value {
        json!({
            "conferido_em": self.conferido_em,
            "stt_pronto": self.stt_pronto,
            "tts_pronto": self.tts_pronto,
            "motor_stt": self.motor_stt,
            "motor_tts": self.motor_tts,
            "gpu": self.gpu,
        })
    }
}

struct EstadoGlobalVoz {
    cfg: Mutex<ConfigVozResolvida>,
    retrato: Mutex<RetratoVoz>,
    sinal: (Mutex<bool>, Condvar),
}

static ESTADO_VOZ: OnceLock<Arc<EstadoGlobalVoz>> = OnceLock::new();

fn estado_global() -> &'static Arc<EstadoGlobalVoz> {
    ESTADO_VOZ.get_or_init(|| {
        let st = Arc::new(EstadoGlobalVoz {
            cfg: Mutex::new(ConfigVozResolvida::default()),
            retrato: Mutex::new(RetratoVoz {
                gpu: detectar_gpu_local(),
                ..RetratoVoz::default()
            }),
            sinal: (Mutex::new(false), Condvar::new()),
        });
        if sonda_habilitada() {
            let st_bg = Arc::clone(&st);
            let _ = std::thread::Builder::new()
                .name("motor-voz-sonda".to_owned())
                .spawn(move || loop_sonda(st_bg));
        }
        st
    })
}

fn sonda_habilitada() -> bool {
    match std::env::var(VAR_DESLIGAR_SONDA) {
        Ok(v) => {
            let l = v.trim().to_ascii_lowercase();
            !matches!(l.as_str(), "0" | "nao" | "não" | "false" | "desligado")
        }
        Err(_) => true,
    }
}

fn agora_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn resolver_config_efetiva(cfg_base: &ConfigVozResolvida) -> ConfigVozResolvida {
    let env_geral = std::env::var("CORPPANE_VOZ_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_stt = std::env::var("CORPPANE_VOZ_STT_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_tts = std::env::var("CORPPANE_VOZ_TTS_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    ConfigVozResolvida {
        stt_url: env_stt
            .or_else(|| env_geral.clone())
            .or_else(|| cfg_base.stt_url.clone()),
        tts_url: env_tts.or(env_geral).or_else(|| cfg_base.tts_url.clone()),
    }
}

fn token_local_voz() -> Option<String> {
    std::env::var("CORPPANE_VOZ_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
}

/// Configura URLs locais vindas de `config.toml` e dispara a primeira sondagem em segundo plano.
pub fn configurar(cfg: &Config) {
    let st = estado_global();
    if let Ok(mut g) = st.cfg.lock() {
        g.stt_url = cfg.voz_stt_url.clone();
        g.tts_url = cfg.voz_tts_url.clone();
    }
    let (m, cv) = &st.sinal;
    if let Ok(mut acordar) = m.lock() {
        *acordar = true;
        cv.notify_one();
    }
}

/// Leitura imediata (sem I/O) do último retrato de voz para `no.estado`.
pub fn retrato() -> Value {
    let st = estado_global();
    match st.retrato.lock() {
        Ok(r) => r.para_json(),
        Err(e) => e.into_inner().para_json(),
    }
}

fn loop_sonda(st: Arc<EstadoGlobalVoz>) {
    loop {
        atualizar_retrato_bloqueante(&st);
        let (m, cv) = &st.sinal;
        if let Ok(mut guard) = m.lock() {
            *guard = false;
            let _ = cv.wait_timeout(guard, INTERVALO_SONDA);
        } else {
            std::thread::sleep(INTERVALO_SONDA);
        }
    }
}

fn get_loopback_bloqueante(dest: &DestinoLoopback, sufixo: &str) -> Option<Resposta> {
    let ip: std::net::IpAddr = dest.host_conectar.parse().ok()?;
    let addr = SocketAddr::new(ip, dest.porta);
    let mut s = StdTcpStream::connect_timeout(&addr, TIMEOUT_SONDA).ok()?;
    let _ = s.set_read_timeout(Some(TIMEOUT_SONDA));
    let _ = s.set_write_timeout(Some(TIMEOUT_SONDA));
    let caminho = dest.caminho(sufixo);
    let mut req = format!(
        "GET {caminho} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: CorpPane-Motor-Voz/1.0\r\n",
        dest.host_cabecalho
    );
    if let Some(tok) = token_local_voz() {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut bruto = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                bruto.extend_from_slice(&buf[..n]);
                if bruto.len() > TETO_SONDA_BYTES {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    http::interpretar(&bruto).ok()
}

fn detectar_nome_motor(
    corpo: &[u8],
    porta: u16,
    eh_explicita: bool,
) -> Option<(String, bool, bool)> {
    let txt = String::from_utf8_lossy(corpo).to_ascii_lowercase();
    let tem_whisper =
        txt.contains("whisper") || txt.contains("faster-whisper") || txt.contains("speaches");
    let tem_kokoro = txt.contains("kokoro") || txt.contains("pf_dora") || txt.contains("pm_alex");
    let tem_piper = txt.contains("piper");
    if tem_whisper || tem_kokoro || tem_piper {
        let nome = if txt.contains("speaches") || (tem_whisper && (tem_kokoro || tem_piper)) {
            "speaches"
        } else if tem_kokoro {
            "kokoro"
        } else if tem_piper {
            "piper"
        } else {
            "whisper"
        };
        return Some((
            nome.to_owned(),
            tem_whisper || nome == "speaches",
            tem_kokoro || tem_piper || nome == "speaches",
        ));
    }
    if eh_explicita {
        let nome = if porta == 8880 {
            "kokoro"
        } else {
            "local-openai"
        };
        return Some((nome.to_owned(), true, true));
    }
    None
}

fn sondar_endpoint_bloqueante(url: &str, eh_explicita: bool) -> Option<(String, bool, bool)> {
    let dest = validar_url_loopback(url).ok()?;
    if let Some(resp_models) = get_loopback_bloqueante(&dest, "/v1/models")
        && (200..300).contains(&resp_models.status)
        && let Some(info) = detectar_nome_motor(&resp_models.corpo, dest.porta, eh_explicita)
    {
        return Some(info);
    }
    if let Some(resp_voices) = get_loopback_bloqueante(&dest, "/v1/audio/voices")
        && (200..300).contains(&resp_voices.status)
    {
        let nome = if dest.porta == 8880 {
            "kokoro"
        } else {
            "tts-local"
        };
        return Some((nome.to_owned(), false, true));
    }
    if eh_explicita
        && let Some(resp_health) = get_loopback_bloqueante(&dest, "/health")
        && (200..300).contains(&resp_health.status)
    {
        return Some(("local-openai".to_owned(), true, true));
    }
    None
}

fn atualizar_retrato_bloqueante(st: &EstadoGlobalVoz) -> RetratoVoz {
    let cfg_base = st.cfg.lock().map(|g| g.clone()).unwrap_or_default();
    let cfg = resolver_config_efetiva(&cfg_base);
    let gpu = detectar_gpu_local();

    let mut novo = RetratoVoz {
        conferido_em: Some(agora_unix()),
        gpu,
        ..RetratoVoz::default()
    };

    if let Some(url) = cfg.stt_url.as_deref()
        && let Some((nome, _, _)) = sondar_endpoint_bloqueante(url, true)
    {
        novo.stt_pronto = true;
        novo.motor_stt = nome;
        novo.stt_url_ativa = Some(url.to_owned());
    }
    if let Some(url) = cfg.tts_url.as_deref()
        && let Some((nome, _, _)) = sondar_endpoint_bloqueante(url, true)
    {
        novo.tts_pronto = true;
        novo.motor_tts = nome;
        novo.tts_url_ativa = Some(url.to_owned());
    }

    // Autodetecção estrita em loopback quando não há URL explícita:
    // 8000 = Speaches (Faster-Whisper + Kokoro/Piper), 8880 = Kokoro-FastAPI.
    if cfg.stt_url.is_none() || cfg.tts_url.is_none() {
        for cand in ["http://127.0.0.1:8000", "http://127.0.0.1:8880"] {
            if novo.stt_pronto && novo.tts_pronto {
                break;
            }
            if let Some((nome, faz_stt, faz_tts)) = sondar_endpoint_bloqueante(cand, false) {
                if cfg.stt_url.is_none() && !novo.stt_pronto && faz_stt {
                    novo.stt_pronto = true;
                    novo.motor_stt = nome.clone();
                    novo.stt_url_ativa = Some(cand.to_owned());
                }
                if cfg.tts_url.is_none() && !novo.tts_pronto && faz_tts {
                    novo.tts_pronto = true;
                    novo.motor_tts = nome;
                    novo.tts_url_ativa = Some(cand.to_owned());
                }
            }
        }
    }

    if let Ok(mut guard) = st.retrato.lock() {
        *guard = novo.clone();
    }
    novo
}

async fn post_loopback(
    dest: &DestinoLoopback,
    sufixo: &str,
    content_type: &str,
    corpo: &[u8],
) -> Result<Resposta, Erro> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((dest.host_conectar.as_str(), dest.porta)),
    )
    .await
    .map_err(|_| {
        Erro::novo(
            contrato::INTERNO,
            "Tempo esgotado ao conectar ao motor local de voz.",
        )
    })?
    .map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Motor local de voz indisponível: {e}"),
        )
    })?;

    let caminho = dest.caminho(sufixo);
    let mut cab = format!(
        "POST {caminho} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nUser-Agent: CorpPane-Motor-Voz/1.0\r\n",
        dest.host_cabecalho,
        corpo.len()
    );
    if let Some(tok) = token_local_voz() {
        cab.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    cab.push_str("\r\n");

    s.write_all(cab.as_bytes()).await.map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Erro enviando cabeçalho de voz local: {e}"),
        )
    })?;
    s.write_all(corpo).await.map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Erro enviando corpo de voz local: {e}"),
        )
    })?;
    s.flush().await.map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Erro finalizando envio de voz local: {e}"),
        )
    })?;

    let mut bruto = Vec::new();
    let mut buf = [0u8; 16_384];
    let prazo_fim = tokio::time::Instant::now() + TIMEOUT_INFERENCIA;
    loop {
        let restante = prazo_fim.saturating_duration_since(tokio::time::Instant::now());
        if restante.is_zero() {
            return Err(Erro::novo(
                contrato::INTERNO,
                "Tempo esgotado aguardando o motor local de voz.",
            ));
        }
        let n = match tokio::time::timeout(restante, s.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => 0,
            Err(_) => {
                return Err(Erro::novo(
                    contrato::INTERNO,
                    "Tempo esgotado aguardando o motor local de voz.",
                ));
            }
        };
        if n == 0 {
            break;
        }
        bruto.extend_from_slice(&buf[..n]);
        if bruto.len() > MAX_AUDIO_NO_BYTES + 65_536 {
            return Err(Erro::novo(
                contrato::MENSAGEM_GRANDE_DEMAIS,
                "Resposta do motor local de voz passou do limite de 10 MiB.",
            ));
        }
    }
    http::interpretar(&bruto).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Resposta inválida do motor local de voz: {e}"),
        )
    })
}

fn extensao_mime(mime: &str) -> &'static str {
    let m = mime.to_ascii_lowercase();
    if m.contains("mp4") || m.contains("m4a") || m.contains("aac") {
        "m4a"
    } else if m.contains("mpeg") || m.contains("mp3") {
        "mp3"
    } else if m.contains("ogg") {
        "ogg"
    } else if m.contains("wav") {
        "wav"
    } else if m.contains("flac") {
        "flac"
    } else {
        "webm"
    }
}

fn idioma_curto(idioma: &str) -> String {
    idioma
        .split(['-', '_'])
        .next()
        .unwrap_or("pt")
        .trim()
        .to_ascii_lowercase()
}

fn montar_multipart(campos: &[(&str, &str)], audio: &[u8], mime: &str) -> (String, Vec<u8>) {
    let boundary = format!("----CorpPaneMotorVoz{}", uuid::Uuid::new_v4().simple());
    let mut corpo = Vec::with_capacity(audio.len() + 512);
    for (k, v) in campos {
        if v.is_empty() {
            continue;
        }
        corpo.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    let ext = extensao_mime(mime);
    corpo.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"audio.{ext}\"\r\nContent-Type: {mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    corpo.extend_from_slice(audio);
    corpo.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), corpo)
}

async fn resolver_endpoint_stt(motor: &Motor) -> Result<(DestinoLoopback, String), Erro> {
    let cfg_base = ConfigVozResolvida {
        stt_url: motor.cfg.voz_stt_url.clone(),
        tts_url: motor.cfg.voz_tts_url.clone(),
    };
    let cfg = resolver_config_efetiva(&cfg_base);
    if let Some(url) = cfg.stt_url {
        let dest =
            validar_url_loopback(&url).map_err(|m| Erro::novo(contrato::CAMPO_INVALIDO, m))?;
        return Ok((dest, "local-openai".to_owned()));
    }
    let st = Arc::clone(estado_global());
    let cached = st.retrato.lock().ok().and_then(|r| {
        r.stt_url_ativa
            .as_ref()
            .map(|u| (u.clone(), r.motor_stt.clone()))
    });
    let encontrado = match cached {
        Some(par) => Some(par),
        None => {
            let st_clone = Arc::clone(&st);
            let r = tokio::task::spawn_blocking(move || atualizar_retrato_bloqueante(&st_clone))
                .await
                .map_err(|_| Erro::novo(contrato::INTERNO, "Sonda de voz interrompida."))?;
            r.stt_url_ativa.map(|u| (u, r.motor_stt))
        }
    };
    let Some((url, nome)) = encontrado else {
        return Err(Erro::novo(
            contrato::INTERNO,
            "Nenhum motor local de transcrição (STT) está rodando neste nó.",
        ));
    };
    let dest = validar_url_loopback(&url).map_err(|m| Erro::novo(contrato::CAMPO_INVALIDO, m))?;
    Ok((dest, nome))
}

async fn resolver_endpoint_tts(motor: &Motor) -> Result<(DestinoLoopback, String), Erro> {
    let cfg_base = ConfigVozResolvida {
        stt_url: motor.cfg.voz_stt_url.clone(),
        tts_url: motor.cfg.voz_tts_url.clone(),
    };
    let cfg = resolver_config_efetiva(&cfg_base);
    if let Some(url) = cfg.tts_url {
        let dest =
            validar_url_loopback(&url).map_err(|m| Erro::novo(contrato::CAMPO_INVALIDO, m))?;
        return Ok((dest, "local-openai".to_owned()));
    }
    let st = Arc::clone(estado_global());
    let cached = st.retrato.lock().ok().and_then(|r| {
        r.tts_url_ativa
            .as_ref()
            .map(|u| (u.clone(), r.motor_tts.clone()))
    });
    let encontrado = match cached {
        Some(par) => Some(par),
        None => {
            let st_clone = Arc::clone(&st);
            let r = tokio::task::spawn_blocking(move || atualizar_retrato_bloqueante(&st_clone))
                .await
                .map_err(|_| Erro::novo(contrato::INTERNO, "Sonda de voz interrompida."))?;
            r.tts_url_ativa.map(|u| (u, r.motor_tts))
        }
    };
    let Some((url, nome)) = encontrado else {
        return Err(Erro::novo(
            contrato::INTERNO,
            "Nenhum motor local de narração (TTS) está rodando neste nó.",
        ));
    };
    let dest = validar_url_loopback(&url).map_err(|m| Erro::novo(contrato::CAMPO_INVALIDO, m))?;
    Ok((dest, nome))
}

/// `voz.conferir`: reconfere na hora os motores locais de voz e a GPU do nó.
pub async fn comando_conferir(_motor: Arc<Motor>) -> Result<Value, Erro> {
    let st = Arc::clone(estado_global());
    let r = tokio::task::spawn_blocking(move || atualizar_retrato_bloqueante(&st))
        .await
        .map_err(|_| Erro::novo(contrato::INTERNO, "Falha ao conferir motor local de voz."))?;
    Ok(r.para_json())
}

/// `voz.transcrever`: transcreve áudio no motor STT local em loopback deste nó.
pub async fn comando_transcrever(motor: Arc<Motor>, dados: &Value) -> Result<Value, Erro> {
    let audio_b64 = dados
        .get("audio_b64")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Erro::novo(contrato::CAMPO_INVALIDO, "audio_b64 obrigatório."))?;
    if audio_b64.len() > (MAX_AUDIO_NO_BYTES * 4) / 3 + 64 {
        return Err(Erro::novo(
            contrato::MENSAGEM_GRANDE_DEMAIS,
            "Áudio acima do teto de 10 MiB para transcrição no nó.",
        ));
    }
    let audio = STANDARD
        .decode(audio_b64.as_bytes())
        .map_err(|_| Erro::novo(contrato::CAMPO_INVALIDO, "audio_b64 inválido."))?;
    if audio.is_empty() || audio.len() > MAX_AUDIO_NO_BYTES {
        return Err(Erro::novo(
            contrato::CAMPO_INVALIDO,
            "Tamanho de áudio inválido para transcrição no nó.",
        ));
    }
    let mime = dados
        .get("mime")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 120 && !s.chars().any(char::is_control))
        .unwrap_or("audio/webm");
    let idioma = dados
        .get("idioma")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 16)
        .unwrap_or("pt-BR");
    let modelo_req = dados
        .get("modelo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 120 && !s.chars().any(char::is_control))
        .unwrap_or("Systran/faster-whisper-large-v3");

    let (dest, nome_motor) = resolver_endpoint_stt(&motor).await?;
    let lang = idioma_curto(idioma);
    let (ct, corpo) = montar_multipart(&[("model", modelo_req), ("language", &lang)], &audio, mime);
    let resp = post_loopback(&dest, "/v1/audio/transcriptions", &ct, &corpo).await?;
    if !(200..300).contains(&resp.status) {
        return Err(Erro::novo(
            contrato::INTERNO,
            format!("Motor local de STT respondeu HTTP {}.", resp.status),
        ));
    }
    let parsed: Value = serde_json::from_slice(&resp.corpo).unwrap_or(Value::Null);
    let texto = parsed
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    Ok(json!({
        "texto": texto,
        "modelo": modelo_req,
        "motor": nome_motor,
    }))
}

/// `voz.falar`: gera áudio narrado no motor TTS local em loopback deste nó.
pub async fn comando_falar(motor: Arc<Motor>, dados: &Value) -> Result<Value, Erro> {
    let texto = dados
        .get("texto")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= MAX_TEXTO_TTS)
        .ok_or_else(|| {
            Erro::novo(
                contrato::CAMPO_INVALIDO,
                "Texto para narração deve ter entre 1 e 4000 caracteres.",
            )
        })?;
    let velocidade = dados
        .get("velocidade")
        .and_then(Value::as_f64)
        .unwrap_or(1.0)
        .clamp(0.5, 2.0);
    let (dest, nome_motor) = resolver_endpoint_tts(&motor).await?;
    let modelo_padrao = if nome_motor == "kokoro" {
        "kokoro"
    } else {
        "speaches-ai/Kokoro-82M-v1.0-ONNX"
    };
    let modelo = dados
        .get("modelo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 120 && !s.chars().any(char::is_control))
        .unwrap_or(modelo_padrao);
    let voz = dados
        .get("voz")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 120 && !s.chars().any(char::is_control))
        .unwrap_or("pf_dora");

    let carga = json!({
        "model": modelo,
        "input": texto,
        "voice": voz,
        "speed": velocidade,
        "response_format": "mp3",
    });
    let resp = post_loopback(
        &dest,
        "/v1/audio/speech",
        "application/json",
        carga.to_string().as_bytes(),
    )
    .await?;
    if !(200..300).contains(&resp.status) {
        return Err(Erro::novo(
            contrato::INTERNO,
            format!("Motor local de TTS respondeu HTTP {}.", resp.status),
        ));
    }
    if resp.corpo.is_empty() || resp.corpo.len() > MAX_AUDIO_NO_BYTES {
        return Err(Erro::novo(
            contrato::INTERNO,
            "Áudio gerado pelo motor local de TTS está vazio ou acima de 10 MiB.",
        ));
    }
    let ct = resp
        .cabecalho("content-type")
        .unwrap_or("audio/mpeg")
        .to_ascii_lowercase();
    let mime = if ct.contains("wav") {
        "audio/wav"
    } else if ct.contains("ogg") {
        "audio/ogg"
    } else {
        "audio/mpeg"
    };
    Ok(json!({
        "audio_b64": STANDARD.encode(&resp.corpo),
        "mime": mime,
        "modelo": modelo,
        "motor": nome_motor,
    }))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn loopback_aceita_local_e_recusa_externo() {
        let ok1 = validar_url_loopback("http://127.0.0.1:8000");
        assert!(ok1.is_ok());
        let ok2 = validar_url_loopback("http://localhost:8880/api");
        assert!(ok2.is_ok());
        let ok3 = validar_url_loopback("http://[::1]:8000");
        assert!(ok3.is_ok());

        for ruim in [
            "",
            "https://127.0.0.1:8000",
            "http://192.168.1.10:8000",
            "http://169.254.169.254:80",
            "http://example.com:8000",
            "http://127.0.0.1",
            "http://127.0.0.1:8000/../etc",
            "http://user@127.0.0.1:8000",
        ] {
            assert!(
                validar_url_loopback(ruim).is_err(),
                "deveria recusar URL: {ruim}"
            );
        }
    }

    #[test]
    fn parseia_modelo_gpu_nvidia_proc() {
        let info = "Model: \t\t NVIDIA GeForce RTX 4070 Laptop GPU\nIRQ:   \t\t 192\n";
        assert_eq!(
            parsear_nvidia_proc_info(info).as_deref(),
            Some("NVIDIA GeForce RTX 4070 Laptop GPU")
        );
        assert_eq!(parsear_nvidia_proc_info("IRQ: 192\n"), None);
    }

    #[tokio::test]
    async fn post_loopback_executa_stt_e_tts_em_servidor_local() {
        use tokio::net::TcpListener;

        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(_) => return,
        };
        let porta = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return,
        };
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /v1/audio/transcriptions ") {
                    let body = br#"{"text":"ola do no local"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else {
                    let body = b"ID3-KOKORO-TESTE";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                }
            }
        });

        let dest = match validar_url_loopback(&format!("http://127.0.0.1:{porta}")) {
            Ok(d) => d,
            Err(_) => return,
        };
        let (ct, body) = montar_multipart(
            &[("model", "whisper"), ("language", "pt")],
            b"RIFF1234WAVE",
            "audio/wav",
        );
        let r_stt = post_loopback(&dest, "/v1/audio/transcriptions", &ct, &body).await;
        assert!(r_stt.is_ok());
        if let Ok(r) = r_stt {
            assert_eq!(r.status, 200);
            assert!(String::from_utf8_lossy(&r.corpo).contains("ola do no local"));
        }

        let r_tts = post_loopback(
            &dest,
            "/v1/audio/speech",
            "application/json",
            br#"{"model":"kokoro","input":"oi","voice":"pf_dora"}"#,
        )
        .await;
        assert!(r_tts.is_ok());
        if let Ok(r) = r_tts {
            assert_eq!(r.status, 200);
            assert_eq!(r.corpo, b"ID3-KOKORO-TESTE");
        }
        let _ = srv.await;
    }
}
