//! Hash canônico e selo HMAC-SHA256 de aprovação de rotinas (R3 e R4).
//!
//! Portado de `rotina-hash.mjs` e `rotina-aprovacao.ts` com:
//! - Material de chave protegido por `Zeroizing<[u8; 32]>` e `Debug` `[REDACTED]`;
//! - Comparação de hashes e selos em tempo constante via `subtle::ConstantTimeEq`;
//! - Leitura/gravação segura do arquivo fallback de chave (`lstat` anti-symlink, `Read::take`,
//!   permissões `0o700`/`0o600` e publicação atômica via `hard_link`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use hmac::{Hmac, Mac};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const RAIZ_PADRAO_NEUTRA: &str = "/srv/nucleo/areas/trabalho";
const MAX_CHAVE_ARQ_BYTES: u64 = 256;

type HmacSha256 = Hmac<Sha256>;

/// Chave HMAC-SHA256 de 32 bytes para selagem de rotinas aprovadas.
#[derive(Clone)]
pub struct ChaveAprovacao(Zeroizing<[u8; 32]>);

impl fmt::Debug for ChaveAprovacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaveAprovacao([REDACTED])")
    }
}

impl ChaveAprovacao {
    pub fn de_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn de_hex(hex_str: &str) -> Result<Self, Recusa> {
        let bytes = decodificar_hex_32(hex_str.trim()).ok_or_else(|| {
            Recusa::entrada_invalida(
                "Chave de aprovação fora do formato: precisa de 64 caracteres hexadecimais (32 bytes).",
            )
        })?;
        Ok(Self::de_bytes(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Origem de onde a chave de aprovação foi aberta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemChaveAprovacao {
    Env,
    Segredo,
    Arquivo,
}

/// Opções para abertura da chave de aprovação (sem depender de env global quando informadas).
#[derive(Clone, Default)]
pub struct OpcoesChaveAprovacao {
    pub chave_env: Option<Zeroizing<String>>,
    pub segredo_app: Option<Zeroizing<String>>,
    pub sob_systemd: bool,
}

impl fmt::Debug for OpcoesChaveAprovacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpcoesChaveAprovacao")
            .field("chave_env", &self.chave_env.as_ref().map(|_| "[REDACTED]"))
            .field(
                "segredo_app",
                &self.segredo_app.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sob_systemd", &self.sob_systemd)
            .finish()
    }
}

/// Resultado da abertura da chave de aprovação.
#[derive(Debug, Clone)]
pub struct ChaveAberta {
    pub chave: ChaveAprovacao,
    pub nova: bool,
    pub origem: OrigemChaveAprovacao,
}

/// Valida se `s` é um hash SHA-256 / HMAC-SHA256 em hex minúsculo de 64 caracteres.
pub fn hash_hex_valido(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn codificar_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TAB[(b >> 4) as usize] as char);
        out.push(TAB[(b & 0x0f) as usize] as char);
    }
    out
}

fn decodificar_hex_32(s: &str) -> Option<[u8; 32]> {
    if !hash_hex_valido(s) {
        return None;
    }
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn igual_hash_ct(a: &str, b: &str) -> bool {
    let (Some(ba), Some(bb)) = (decodificar_hex_32(a), decodificar_hex_32(b)) else {
        return false;
    };
    bool::from(ba.ct_eq(&bb))
}

/// Dados mínimos de uma rotina necessários para calcular hashes canônicos e selos.
#[derive(Debug, Clone)]
pub struct DadosExecRotina<'a> {
    pub modo: &'a str,
    pub comando: &'a str,
    pub gate_cmd: &'a str,
    pub cwd: &'a str,
    pub area_raiz: &'a str,
    pub executar_em: &'a str,
    pub no_desktop_slug: &'a str,
}

/// Representação canônica do que o executor realmente roda.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCanonico {
    pub modo: String,
    pub comando: String,
    pub gate_cmd: String,
    pub cwd: String,
    pub area_raiz: String,
    pub executar_em: Option<String>,
    pub no_desktop_slug: String,
}

pub fn exec_canonico(r: &DadosExecRotina<'_>) -> ExecCanonico {
    let exec_em = match r.executar_em {
        "pc" => "pc",
        "pc_se_online" => "pc_se_online",
        _ => "vps",
    };
    let no_slug = if exec_em == "vps" {
        String::new()
    } else {
        r.no_desktop_slug
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches('@')
            .to_owned()
    };
    let modo = if r.modo == "agente" {
        "agente".to_owned()
    } else {
        "script".to_owned()
    };
    let cwd = if r.cwd.starts_with('/') {
        r.cwd.to_owned()
    } else if exec_em != "vps" {
        r.cwd.trim().to_owned()
    } else {
        String::new()
    };
    let area_raiz = if r.area_raiz.starts_with('/') {
        r.area_raiz.to_owned()
    } else {
        RAIZ_PADRAO_NEUTRA.to_owned()
    };

    ExecCanonico {
        modo,
        comando: r.comando.trim().to_owned(),
        gate_cmd: r.gate_cmd.trim().to_owned(),
        cwd,
        area_raiz,
        executar_em: (exec_em != "vps").then(|| exec_em.to_owned()),
        no_desktop_slug: no_slug,
    }
}

/// SHA-256 (hex) do que vai pro shell: modo, comando, gate, pasta, raiz da área (e alvo PC se ≠ vps).
pub fn hash_exec(r: &DadosExecRotina<'_>) -> String {
    let c = exec_canonico(r);
    let vetor = match &c.executar_em {
        None => json!([
            "orq-rotina-exec-v1",
            c.modo,
            c.comando,
            c.gate_cmd,
            c.cwd,
            c.area_raiz
        ]),
        Some(em) => json!([
            "orq-rotina-exec-v2",
            c.modo,
            c.comando,
            c.gate_cmd,
            c.cwd,
            c.area_raiz,
            em,
            c.no_desktop_slug
        ]),
    };
    let serial = serde_json::to_string(&vetor).unwrap_or_default();
    let digest = Sha256::digest(serial.as_bytes());
    codificar_hex(&digest)
}

/// SHA-256 (hex) do prompt que a rotina de agente manda pra conversa.
pub fn hash_prompt(prompt: &str) -> String {
    let vetor = json!(["orq-rotina-prompt-v1", prompt.trim()]);
    let serial = serde_json::to_string(&vetor).unwrap_or_default();
    let digest = Sha256::digest(serial.as_bytes());
    codificar_hex(&digest)
}

/// A rotina passa pelo shell do executor? (script sempre; agente só com gate).
pub fn usa_shell(modo: &str, gate_cmd: &str) -> bool {
    modo != "agente" || !gate_cmd.trim().is_empty()
}

/// Calcula o selo HMAC-SHA256 amarrando `(id, email, exec_hash, prompt_hash)`.
pub fn selo_de(chave: &ChaveAprovacao, id: i64, email: &str, exec: &str, prompt: &str) -> String {
    let vetor = json!(["orq-rotina-selo-v1", id, email, exec, prompt]);
    let serial = serde_json::to_string(&vetor).unwrap_or_default();
    // HMAC-SHA256 aceita qualquer tamanho de chave (32 bytes nunca falha)
    let Ok(mut mac) = HmacSha256::new_from_slice(chave.as_bytes()) else {
        return String::new();
    };
    mac.update(serial.as_bytes());
    let tag = mac.finalize().into_bytes();
    codificar_hex(&tag)
}

/// Campos mínimos para conferência de aprovação de uma rotina.
#[derive(Debug, Clone)]
pub struct RotinaAprovavel<'a> {
    pub id: i64,
    pub email: &'a str,
    pub modo: &'a str,
    pub comando: &'a str,
    pub gate_cmd: &'a str,
    pub cwd: &'a str,
    pub prompt: &'a str,
    pub executar_em: &'a str,
    pub no_desktop_slug: &'a str,
    pub aprov_exec: &'a str,
    pub aprov_prompt: &'a str,
    pub aprov_selo: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoAprovacao {
    pub exec: bool,
    pub prompt: bool,
    pub selo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeloAprovacao {
    pub aprov_exec: String,
    pub aprov_prompt: String,
    pub aprov_selo: String,
    pub aprov_em: i64,
    pub aprov_por: String,
    pub aprov_legado: bool,
}

pub fn conferir_aprovacao(
    chave: &ChaveAprovacao,
    r: &RotinaAprovavel<'_>,
    area_raiz: &str,
) -> EstadoAprovacao {
    if r.aprov_selo.is_empty() {
        return EstadoAprovacao {
            exec: false,
            prompt: false,
            selo: false,
        };
    }
    let esperado = selo_de(chave, r.id, r.email, r.aprov_exec, r.aprov_prompt);
    if !igual_hash_ct(r.aprov_selo, &esperado) {
        return EstadoAprovacao {
            exec: false,
            prompt: false,
            selo: false,
        };
    }
    let dados_exec = DadosExecRotina {
        modo: r.modo,
        comando: r.comando,
        gate_cmd: r.gate_cmd,
        cwd: r.cwd,
        area_raiz,
        executar_em: r.executar_em,
        no_desktop_slug: r.no_desktop_slug,
    };
    EstadoAprovacao {
        selo: true,
        exec: igual_hash_ct(r.aprov_exec, &hash_exec(&dados_exec)),
        prompt: igual_hash_ct(r.aprov_prompt, &hash_prompt(r.prompt)),
    }
}

pub fn aprovar_agora(
    chave: &ChaveAprovacao,
    r: &RotinaAprovavel<'_>,
    area_raiz: &str,
    por: &str,
    agora_ms: i64,
) -> SeloAprovacao {
    let dados_exec = DadosExecRotina {
        modo: r.modo,
        comando: r.comando,
        gate_cmd: r.gate_cmd,
        cwd: r.cwd,
        area_raiz,
        executar_em: r.executar_em,
        no_desktop_slug: r.no_desktop_slug,
    };
    let aprov_exec = hash_exec(&dados_exec);
    let aprov_prompt = hash_prompt(r.prompt);
    let aprov_selo = selo_de(chave, r.id, r.email, &aprov_exec, &aprov_prompt);
    let aprov_por: String = por.chars().take(120).collect();
    SeloAprovacao {
        aprov_exec,
        aprov_prompt,
        aprov_selo,
        aprov_em: agora_ms,
        aprov_por,
        aprov_legado: false,
    }
}

pub fn pendencias_de(
    chave: &ChaveAprovacao,
    r: &RotinaAprovavel<'_>,
    area_raiz: &str,
) -> Vec<&'static str> {
    let a = conferir_aprovacao(chave, r, area_raiz);
    let mut falta = Vec::new();
    if usa_shell(r.modo, r.gate_cmd) && !a.exec {
        falta.push("shell");
    }
    if r.modo == "agente" && !a.prompt {
        falta.push("prompt");
    }
    falta
}

fn ler_arquivo_chave_seguro(arq: &Path) -> Result<ChaveAprovacao, Recusa> {
    let meta = fs::symlink_metadata(arq).map_err(|e| {
        Recusa::erro_interno(format!(
            "não consegui inspecionar a chave de aprovação das rotinas ({}): {e}",
            arq.display()
        ))
    })?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(Recusa::erro_interno(format!(
            "chave de aprovação das rotinas recusada (não é arquivo comum: {})",
            arq.display()
        )));
    }
    let f = fs::File::open(arq).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao ler a chave de aprovação das rotinas ({}): {e}",
            arq.display()
        ))
    })?;
    let f_meta = f.metadata().map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao validar descritor da chave de aprovação das rotinas ({}): {e}",
            arq.display()
        ))
    })?;
    if !f_meta.is_file() {
        return Err(Recusa::erro_interno(format!(
            "chave de aprovação das rotinas recusada no descritor aberto (não é arquivo comum: {})",
            arq.display()
        )));
    }
    let mut buf = Zeroizing::new(String::new());
    f.take(MAX_CHAVE_ARQ_BYTES)
        .read_to_string(&mut buf)
        .map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao decodificar a chave de aprovação das rotinas ({}): {e}",
                arq.display()
            ))
        })?;
    ChaveAprovacao::de_hex(buf.trim()).map_err(|_| {
        Recusa::erro_interno(format!(
            "chave de aprovação das rotinas fora do formato ({})",
            arq.display()
        ))
    })
}

/// Abre (ou cria no fallback local fora de systemd) a chave de 32 bytes para selo HMAC.
pub fn abrir_chave_de_aprovacao(
    dados_dir: &Path,
    opcoes: &OpcoesChaveAprovacao,
) -> Result<ChaveAberta, Recusa> {
    if let Some(ref env_bruta) = opcoes.chave_env {
        let limpa = env_bruta.trim();
        if !limpa.is_empty() {
            let chave = ChaveAprovacao::de_hex(limpa)?;
            return Ok(ChaveAberta {
                chave,
                nova: false,
                origem: OrigemChaveAprovacao::Env,
            });
        }
    }

    if let Some(ref segredo_raw) = opcoes.segredo_app {
        let segredo = segredo_raw.trim();
        if segredo.len() >= 32 {
            let mut mac = HmacSha256::new_from_slice(segredo.as_bytes())
                .map_err(|e| Recusa::erro_interno(format!("falha HMAC derivação: {e}")))?;
            mac.update(b"orquestrador:aprovacao-rotinas:v1");
            let tag = mac.finalize().into_bytes();
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&tag);
            return Ok(ChaveAberta {
                chave: ChaveAprovacao(arr),
                nova: false,
                origem: OrigemChaveAprovacao::Segredo,
            });
        }
    }

    if opcoes.sob_systemd {
        return Err(Recusa::nova(
            503,
            "Nenhuma chave externa de aprovação de rotinas está disponível sob systemd.",
        ));
    }

    let dir = dados_dir.join("segredos");
    let arq = dir.join("aprovacao-rotinas.key");

    // Valida `segredos/` contra symlink também no caminho de leitura da chave existente
    match fs::symlink_metadata(&dir) {
        Ok(st_dir) => {
            if !st_dir.file_type().is_dir() || st_dir.file_type().is_symlink() {
                return Err(Recusa::erro_interno(format!(
                    "pasta de segredos das rotinas recusada (não é pasta comum: {})",
                    dir.display()
                )));
            }
            match fs::symlink_metadata(&arq) {
                Ok(_) => {
                    let chave = ler_arquivo_chave_seguro(&arq)?;
                    return Ok(ChaveAberta {
                        chave,
                        nova: false,
                        origem: OrigemChaveAprovacao::Arquivo,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Recusa::erro_interno(format!(
                        "não consegui inspecionar a chave de aprovação das rotinas ({}): {e}",
                        arq.display()
                    )));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "não consegui inspecionar a pasta de segredos das rotinas ({}): {e}",
                dir.display()
            )));
        }
    }

    // Cria pasta com 0o700 e valida que não é symlink
    fs::create_dir_all(&dir).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao criar pasta de segredos ({}): {e}",
            dir.display()
        ))
    })?;
    let st_dir = fs::symlink_metadata(&dir).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar pasta de segredos ({}): {e}",
            dir.display()
        ))
    })?;
    if !st_dir.file_type().is_dir() || st_dir.file_type().is_symlink() {
        return Err(Recusa::erro_interno(format!(
            "pasta de segredos das rotinas recusada (não é pasta comum: {})",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao aplicar permissão 0700 na pasta de segredos ({}): {e}",
                dir.display()
            ))
        })?;
    }

    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw)
        .map_err(|e| Recusa::erro_interno(format!("falha ao gerar entropia para chave: {e}")))?;
    let mut sufixo = [0u8; 6];
    let _ = getrandom::fill(&mut sufixo);
    let tmp = dir.join(format!(
        ".tmp-{}-{}-aprovacao-rotinas.key",
        std::process::id(),
        codificar_hex(&sufixo)
    ));
    let hex_chave = Zeroizing::new(format!("{}\n", codificar_hex(&*raw)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = opts.open(&tmp).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao gravar arquivo temporário de chave ({}): {e}",
                tmp.display()
            ))
        })?;
        f.write_all(hex_chave.as_bytes()).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            Recusa::erro_interno(format!("falha ao escrever chave temporária: {e}"))
        })?;
    }

    // Publicação atômica via hard_link: quem criar primeiro fica
    match fs::hard_link(&tmp, &arq) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(ChaveAberta {
                chave: ChaveAprovacao(raw),
                nova: true,
                origem: OrigemChaveAprovacao::Arquivo,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            let chave = ler_arquivo_chave_seguro(&arq)?;
            Ok(ChaveAberta {
                chave,
                nova: false,
                origem: OrigemChaveAprovacao::Arquivo,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(Recusa::erro_interno(format!(
                "falha ao publicar chave de aprovação ({}): {e}",
                arq.display()
            )))
        }
    }
}
