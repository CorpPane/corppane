#![forbid(unsafe_code)]
//! Versões automáticas (`SEG-12`, `C5-18..C5-24`, `ARQ-30..37`) e sincronização GitHub (`orq-envio`).
//!
//! - Neutralização determinística de ambiente e linha de comando do `git` (`C5-18`).
//! - Parser/inspetor seguro de `.git/config` que neutraliza diretivas perigosas sobrescrevíveis
//!   e recusa de forma dura diretivas não neutralizáveis (`include.path`, `includeIf.*.path`,
//!   `extensions.partialClone`, `remote.*.promisor`, URLs `ext::`/`file::`).
//! - Classificador de caminhos relativo alinhado a `C5-07.2` (`.git` oculto), `C5-07.3` (trancados
//!   com exceção exata de `.env.example`, `.env.sample`, `.env.template`, `.env.dist`) e `C5-07.4`.
//! - Detecção de arquivos pesados (`> 50 MiB` ou extensões de `C5-22.1`), pathspecs negativos
//!   `:(exclude)<subrepo>` e bloco gerenciado `.git/info/exclude` sem tocar no `.gitignore`.
//! - Seleção de delta contra marca de início de turno (teto `5.000` arquivos, bloqueio de trancados
//!   e segredos em conteúdo), formatação sanitizada da mensagem de commit e identidade do servidor.
//! - Avaliador puro de proteção de histórico (`C5-23` / `ARQ-34`).
//! - Validação de `ConfigSyncArea`, estabilidade `mtime >= 120 s`, rate-limit `1 / 15 s` e detecção
//!   de estados Git intermediários travados (`C5-24`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c5::{
    ErroC5, PapelConta, TipoAtor, contem_anomalia_m73, eh_nome_reservado_windows,
    normalizar_nfc_basico, validar_url_https_r12,
};
use crate::texto::cortar_chars;

/// Teto de tamanho de arquivo para versionamento automático (`50 MiB`, `C5-22.1`).
pub const LIMITE_ARQUIVO_PESADO_BYTES: u64 = 52_428_800;

/// Teto de arquivos por commit automático de turno (`C5-20.2`).
pub const LIMITE_ARQUIVOS_COMMIT_AUTO: usize = 5_000;

/// Comprimento máximo da primeira linha da mensagem de commit automático (`C5-20.4`).
pub const LIMITE_PRIMEIRA_LINHA_COMMIT: usize = 72;

/// Tempo mínimo de estabilidade (`mtime`) antes de coletar arquivo no `orq-envio` (`2 min`, `C5-24.2.2`).
pub const ESTABILIDADE_SYNC_SEGUNDOS: i64 = 120;

/// Intervalo mínimo entre disparos manuais de sync por área (`15 s`, `C5-24.1`).
pub const INTERVALO_MIN_DISPARO_SYNC_S: i64 = 15;

/// Intervalo padrão (em minutos) da sincronização periódica `orq-envio` (`C5-24.1`).
pub const INTERVALO_SYNC_PADRAO_MIN: u32 = 15;

/// Intervalo mínimo e máximo permitido para `intervalo_min` na configuração de sync (`5..=1440`, §8.1).
pub const INTERVALO_SYNC_MIN: u32 = 5;
pub const INTERVALO_SYNC_MAX: u32 = 1_440;

/// Teto de tamanho do `.git/config` aceito pelo inspetor estático (anti-DoS: `1 MiB`).
pub const MAX_BYTES_GIT_CONFIG: usize = 1_048_576;

/// Marcadores do bloco gerenciado exclusivamente em `.git/info/exclude` (`C5-21.1`, `C5-22.1`).
pub const MARCADOR_EXCLUDE_INICIO: &str =
    "# >>> nucleo:versoes:inicio (gerenciado automaticamente — não editar) >>>";
pub const MARCADOR_EXCLUDE_FIM: &str = "# <<< nucleo:versoes:fim <<<";

/// Lista fechada de extensões pesadas excluídas automaticamente do versionamento (`C5-22.1`).
pub const EXTENSOES_PESADAS_PADRAO: [&str; 16] = [
    ".mp4",
    ".mov",
    ".mkv",
    ".webm",
    ".avi",
    ".wav",
    ".flac",
    ".zip",
    ".tar.gz",
    ".tgz",
    ".7z",
    ".rar",
    ".iso",
    ".dmg",
    ".sqlite-wal",
    ".sqlite-shm",
];

/// Exceções exatas permitidas para `.env.*` segundo `C5-07.3`.
pub const EXCECOES_ENV_PERMITIDAS: [&str; 4] =
    [".env.example", ".env.sample", ".env.template", ".env.dist"];

/// Marcadores de estado Git intermediário travado em `.git/` (`C5-24.2.1`).
pub const MARCADORES_ESTADO_GIT_TRAVADO: [&str; 5] = [
    "MERGE_HEAD",
    "rebase-merge",
    "rebase-apply",
    "CHERRY_PICK_HEAD",
    "BISECT_LOG",
];

const PASTAS_TRANCADAS_SIMPLES: [&str; 8] = [
    ".secrets",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
];

const ARQUIVOS_TRANCADOS_EXATOS: [&str; 11] = [
    ".env",
    ".envrc",
    ".npmrc",
    ".yarnrc.yml",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    "auth.json",
];

const SUFIXOS_TRANCADOS: [&str; 9] = [
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".cookies",
];

const PREFIXOS_CHAVE_SSH_PRIVADA: [&str; 4] = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

const MAX_CAMINHO_BYTES: usize = 1_024;
const MAX_COMPONENTE_BYTES: usize = 255;
const MAX_PROFUNDIDADE_CAMINHO: usize = 64;

// =========================================================================
// 1. Neutralização Git (C5-18 / SEG-12) e inspetor seguro de .git/config
// =========================================================================

/// Modo da operação Git para definir o protocolo permitido (`GIT_ALLOW_PROTOCOL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoOperacaoGit {
    /// Operações puramente locais (`status`, `diff`, `add`, `commit`, `log`, `show`, `rev-parse`).
    /// Define `GIT_ALLOW_PROTOCOL=none`.
    Local,
    /// Operações de sincronização/clone remoto autorizado sobre HTTPS (`fetch`, `push`, `clone`).
    /// Define `GIT_ALLOW_PROTOCOL=https`.
    RemotoHttps,
}

/// Constrói o mapa determinístico de variáveis de ambiente controladas para invocação do `git`
/// segundo `C5-18.1` (`SEG-12`) + mitigação de `partialClone` (`GIT_NO_LAZY_FETCH=1`, `GIT_ALLOW_PROTOCOL`).
pub fn ambiente_git_controlado(modo: ModoOperacaoGit) -> BTreeMap<String, String> {
    let protocolo = match modo {
        ModoOperacaoGit::Local => "none",
        ModoOperacaoGit::RemotoHttps => "https",
    };
    let mut env = BTreeMap::new();
    env.insert("GIT_ALLOW_PROTOCOL".to_owned(), protocolo.to_owned());
    env.insert("GIT_ASKPASS".to_owned(), "/bin/false".to_owned());
    env.insert("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned());
    env.insert("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned());
    env.insert("GIT_LITERAL_PATHSPECS".to_owned(), "1".to_owned());
    env.insert("GIT_NO_LAZY_FETCH".to_owned(), "1".to_owned());
    env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
    env.insert("SSH_ASKPASS".to_owned(), "/bin/false".to_owned());
    env
}

/// Lista fechada de sobrescritas de linha de comando obrigatórias antes do subcomando `git` (`C5-18.1`).
pub fn sobrescritas_cli_git_base() -> Vec<String> {
    [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.editor=/bin/false",
        "-c",
        "core.sshCommand=/bin/false",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.alternateRefsCommand=",
        "-c",
        "credential.helper=",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "diff.external=",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "tag.gpgSign=false",
        "-c",
        "gpg.program=/bin/false",
        "-c",
        "gpg.ssh.program=/bin/false",
        "-c",
        "gpg.ssh.defaultKeyCommand=/bin/false",
        "-c",
        "uploadpack.packObjectsHook=",
        "-c",
        "http.proxy=",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.cookieFile=",
        "--no-replace-objects",
        "--literal-pathspecs",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Achado individual retornado pelo inspetor de `.git/config` (`C5-18.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AchadoGitConfig {
    pub chave: String,
    pub linha: usize,
    pub neutralizavel: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sobrescrita_cli: Option<String>,
    pub motivo: String,
}

/// Resultado consolidado da inspeção de segurança de `.git/config` (`C5-18.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspecaoGitConfig {
    pub seguro_para_executar: bool,
    pub recusado: bool,
    pub achados: Vec<AchadoGitConfig>,
    /// Argumentos `-c <chave>=<valor>` prontos para prefixar antes do subcomando `git`.
    pub sobrescritas_cli: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aviso_seguranca: Option<String>,
}

/// Invocação Git completamente sanitizada (ambiente controlado + sobrescritas CLI + subcomando).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocacaoGitSegura {
    pub env: BTreeMap<String, String>,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
struct SecaoGitConfig {
    nome_lower: String,
    subsecao: Option<String>,
}

/// Remove comentários `#` ou `;` fora de aspas duplas em uma linha de `.git/config`.
fn remover_comentario_git_config(linha: &str) -> String {
    let mut out = String::with_capacity(linha.len());
    let mut em_aspas = false;
    let mut escapado = false;
    for ch in linha.chars() {
        if escapado {
            out.push(ch);
            escapado = false;
            continue;
        }
        if ch == '\\' {
            out.push(ch);
            escapado = true;
            continue;
        }
        if ch == '"' {
            em_aspas = !em_aspas;
            out.push(ch);
            continue;
        }
        if !em_aspas && (ch == '#' || ch == ';') {
            break;
        }
        out.push(ch);
    }
    out
}

/// Une linhas físicas com continuação por `\` no final, preservando a linha inicial lógica.
fn juntar_linhas_git_config(conteudo: &str) -> Vec<(usize, String)> {
    let mut resultado = Vec::new();
    let mut atual = String::new();
    let mut linha_inicio: usize = 0;

    for (idx, linha_crua) in conteudo.lines().enumerate() {
        let num = idx + 1;
        let linha = linha_crua.strip_suffix('\r').unwrap_or(linha_crua);
        if atual.is_empty() {
            linha_inicio = num;
        }
        let sem_com = remover_comentario_git_config(linha);
        // Conta barras invertidas consecutivas ao fim: quantidade ímpar significa continuação.
        let qtd_barras = sem_com.chars().rev().take_while(|&c| c == '\\').count();
        if qtd_barras % 2 == 1 {
            let sem_barra = sem_com.strip_suffix('\\').unwrap_or(&sem_com);
            atual.push_str(sem_barra);
        } else {
            atual.push_str(&sem_com);
            resultado.push((linha_inicio, std::mem::take(&mut atual)));
        }
    }
    if !atual.is_empty() {
        resultado.push((linha_inicio, atual));
    }
    resultado
}

/// Interpreta cabeçalho de seção `[sec]`, `[sec "sub"]` ou legado `[sec.sub]`.
fn parsear_cabecalho_secao(linha: &str) -> Option<(SecaoGitConfig, String)> {
    let interno = linha.strip_prefix('[')?;
    let mut em_aspas = false;
    let mut escapado = false;
    let mut pos_fecho = None;

    for (i, ch) in interno.char_indices() {
        if escapado {
            escapado = false;
            continue;
        }
        if ch == '\\' && em_aspas {
            escapado = true;
            continue;
        }
        if ch == '"' {
            em_aspas = !em_aspas;
            continue;
        }
        if ch == ']' && !em_aspas {
            pos_fecho = Some(i);
            break;
        }
    }
    let idx_fecho = pos_fecho?;
    let cabeca = interno.get(..idx_fecho)?.trim();
    let resto = interno.get(idx_fecho + 1..)?.trim().to_owned();
    if cabeca.is_empty() {
        return None;
    }

    if let Some(pos_aspas) = cabeca.find('"') {
        let nome = cabeca.get(..pos_aspas)?.trim();
        if nome.is_empty() || !nome.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let sub_cru = cabeca.get(pos_aspas + 1..)?;
        let mut sub = String::new();
        let mut esc = false;
        let mut fechou = false;
        let mut sobra = "";
        for (i, ch) in sub_cru.char_indices() {
            if esc {
                sub.push(ch);
                esc = false;
                continue;
            }
            if ch == '\\' {
                esc = true;
                continue;
            }
            if ch == '"' {
                fechou = true;
                sobra = sub_cru.get(i + 1..)?.trim();
                break;
            }
            sub.push(ch);
        }
        if !fechou || !sobra.is_empty() {
            return None;
        }
        Some((
            SecaoGitConfig {
                nome_lower: nome.to_ascii_lowercase(),
                subsecao: Some(sub),
            },
            resto,
        ))
    } else if let Some((nome, sub)) = cabeca.split_once('.') {
        if nome.is_empty()
            || sub.is_empty()
            || !nome.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        Some((
            SecaoGitConfig {
                nome_lower: nome.to_ascii_lowercase(),
                subsecao: Some(sub.to_ascii_lowercase()),
            },
            resto,
        ))
    } else {
        if !cabeca
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        Some((
            SecaoGitConfig {
                nome_lower: cabeca.to_ascii_lowercase(),
                subsecao: None,
            },
            resto,
        ))
    }
}

fn desescapar_valor_git_config(bruto: &str) -> String {
    let mut out = String::with_capacity(bruto.len());
    let mut escapado = false;
    for ch in bruto.trim().chars() {
        if escapado {
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                other => out.push(other),
            }
            escapado = false;
            continue;
        }
        if ch == '\\' {
            escapado = true;
            continue;
        }
        if ch == '"' {
            continue;
        }
        out.push(ch);
    }
    if escapado {
        out.push('\\');
    }
    out.trim().to_owned()
}

fn valor_booleano_git_ativo(valor: &str) -> bool {
    let lower = valor.trim().to_ascii_lowercase();
    !matches!(lower.as_str(), "false" | "no" | "off" | "0" | "")
}

fn url_git_perigosa(valor: &str) -> bool {
    let lower = valor.trim().to_ascii_lowercase();
    if lower.starts_with("file://") {
        return true;
    }
    // Recusa qualquer remote-helper genérico `<helper>::<alvo>` (ex.: ext::, file::, fd::, hg::).
    if let Some(pos_dd) = lower.find("::")
        && let Some(prefixo) = lower.as_bytes().get(..pos_dd)
        && !prefixo.is_empty()
        && prefixo
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return true;
    }
    false
}

fn subsecao_segura_para_cli(sub: &str) -> bool {
    !sub.is_empty()
        && !sub.contains('=')
        && !sub.contains('\n')
        && !sub.contains('\r')
        && !sub.contains('\0')
}

fn montar_chave_canonica(secao: &SecaoGitConfig, chave_lower: &str) -> String {
    match &secao.subsecao {
        Some(sub) => format!("{}.{}.{}", secao.nome_lower, sub, chave_lower),
        None => format!("{}.{}", secao.nome_lower, chave_lower),
    }
}

/// Inspeciona o conteúdo de um `.git/config` segundo `C5-18.2` (`SEG-12`).
///
/// Identifica chaves perigosas (`filter.*`, `diff.*.textconv`, `merge.*.driver`, `core.fsmonitor`,
/// `core.hooksPath`, `core.sshCommand`, `core.worktree`, `core.bare`, `core.alternateRefsCommand`,
/// `credential.*`, `alias.*`, `protocol.*.allow`, `remote.*.promisor`, `remote.*.vcs`,
/// `remote.*.proxy`, `extensions.*` fora da allowlist, `include.path`, `includeIf.*.path`,
/// `url.*.insteadOf`/`pushInsteadOf`, `http.*.proxy`, `http.*extraHeader`, `http.sslVerify=false`,
/// `gpg.*.{program,defaultKeyCommand}`, `ssh.variant`, `uploadpack.packObjectsHook` e URLs
/// `<helper>::`/`file://`), devolvendo sobrescritas `-c` neutralizáveis e recusando de forma dura
/// diretivas não neutralizáveis.
pub fn inspecionar_git_config(conteudo: &str) -> InspecaoGitConfig {
    let conteudo = conteudo.strip_prefix('\u{FEFF}').unwrap_or(conteudo);
    let mut acumulador = AcumuladorGitConfig {
        achados: Vec::new(),
        sobrescritas: BTreeSet::new(),
        recusas: Vec::new(),
    };

    if conteudo.len() > MAX_BYTES_GIT_CONFIG {
        let msg = format!(
            ".git/config excede o limite de {MAX_BYTES_GIT_CONFIG} bytes (recusa fail-closed)."
        );
        acumulador.achados.push(AchadoGitConfig {
            chave: "<config>".to_owned(),
            linha: 1,
            neutralizavel: false,
            sobrescrita_cli: None,
            motivo: msg.clone(),
        });
        return InspecaoGitConfig {
            seguro_para_executar: false,
            recusado: true,
            achados: acumulador.achados,
            sobrescritas_cli: Vec::new(),
            aviso_seguranca: Some(msg),
        };
    }

    if conteudo.contains('\0') {
        let msg = ".git/config contém byte nulo (recusa fail-closed).".to_owned();
        acumulador.achados.push(AchadoGitConfig {
            chave: "<config>".to_owned(),
            linha: 1,
            neutralizavel: false,
            sobrescrita_cli: None,
            motivo: msg.clone(),
        });
        return InspecaoGitConfig {
            seguro_para_executar: false,
            recusado: true,
            achados: acumulador.achados,
            sobrescritas_cli: Vec::new(),
            aviso_seguranca: Some(msg),
        };
    }

    let mut secao_atual: Option<SecaoGitConfig> = None;

    for (linha_num, texto_logico) in juntar_linhas_git_config(conteudo) {
        let mut pendente = texto_logico.trim().to_owned();
        while !pendente.is_empty() {
            if pendente.starts_with('[') {
                match parsear_cabecalho_secao(&pendente) {
                    Some((sec, resto)) => {
                        secao_atual = Some(sec);
                        pendente = resto;
                        continue;
                    }
                    None => {
                        let msg = format!(
                            "Cabeçalho de seção malformado em .git/config na linha {linha_num}."
                        );
                        acumulador.registrar_recusa("<secao_invalida>", linha_num, msg);
                        break;
                    }
                }
            }

            let Some(sec) = secao_atual.as_ref() else {
                let msg = format!(
                    "Diretiva fora de seção em .git/config na linha {linha_num} (recusa fail-closed)."
                );
                acumulador.registrar_recusa("<fora_de_secao>", linha_num, msg);
                break;
            };

            let (chave_crua, valor_cru) = match pendente.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (pendente.trim(), "true"),
            };
            let chave_lower = chave_crua.to_ascii_lowercase();
            let valor = desescapar_valor_git_config(valor_cru);
            let chave_canonica = montar_chave_canonica(sec, &chave_lower);

            acumulador.analisar_diretiva(sec, &chave_lower, &chave_canonica, &valor, linha_num);
            break;
        }
    }

    let mut sobrescritas_cli = Vec::with_capacity(acumulador.sobrescritas.len() * 2);
    for kv in acumulador.sobrescritas {
        sobrescritas_cli.push("-c".to_owned());
        sobrescritas_cli.push(kv);
    }

    let recusado = !acumulador.recusas.is_empty();
    let aviso_seguranca = if recusado {
        Some(format!(
            "Operação Git recusada por segurança (SEG-12): {}",
            acumulador.recusas.join("; ")
        ))
    } else {
        None
    };

    InspecaoGitConfig {
        seguro_para_executar: !recusado,
        recusado,
        achados: acumulador.achados,
        sobrescritas_cli,
        aviso_seguranca,
    }
}

struct AcumuladorGitConfig {
    achados: Vec<AchadoGitConfig>,
    sobrescritas: BTreeSet<String>,
    recusas: Vec<String>,
}

impl AcumuladorGitConfig {
    fn registrar_recusa(&mut self, chave_canonica: &str, linha_num: usize, motivo: String) {
        self.recusas.push(motivo.clone());
        self.achados.push(AchadoGitConfig {
            chave: chave_canonica.to_owned(),
            linha: linha_num,
            neutralizavel: false,
            sobrescrita_cli: None,
            motivo,
        });
    }

    fn registrar_neutralizacao(
        &mut self,
        sec: &SecaoGitConfig,
        chave_canonica: &str,
        linha_num: usize,
        valor_override: &str,
        motivo: String,
    ) {
        if let Some(sub) = &sec.subsecao
            && !subsecao_segura_para_cli(sub)
        {
            let msg = format!(
                "Subseção de '{chave_canonica}' na linha {linha_num} não pode ser neutralizada com segurança via -c."
            );
            self.registrar_recusa(chave_canonica, linha_num, msg);
            return;
        }
        let kv = format!("{chave_canonica}={valor_override}");
        self.sobrescritas.insert(kv.clone());
        self.achados.push(AchadoGitConfig {
            chave: chave_canonica.to_owned(),
            linha: linha_num,
            neutralizavel: true,
            sobrescrita_cli: Some(kv),
            motivo,
        });
    }

    fn analisar_diretiva(
        &mut self,
        sec: &SecaoGitConfig,
        chave_lower: &str,
        chave_canonica: &str,
        valor: &str,
        linha_num: usize,
    ) {
        match sec.nome_lower.as_str() {
            // Diretivas não neutralizáveis: inclusão externa de outros arquivos de config.
            "include" if chave_lower == "path" => {
                self.registrar_recusa(
                    chave_canonica,
                    linha_num,
                    format!(
                        "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} pode carregar configuração arbitrária."
                    ),
                );
            }
            "includeif" if chave_lower == "path" => {
                self.registrar_recusa(
                    chave_canonica,
                    linha_num,
                    format!(
                        "Diretiva condicional não neutralizável '{chave_canonica}' na linha {linha_num} pode carregar configuração arbitrária."
                    ),
                );
            }
            // Extensões de formato: allowlist estrita (somente `extensions.objectFormat=sha1|sha256`).
            // Qualquer outra extensão (ex.: `worktreeConfig`, `partialClone`) é recusada de forma dura.
            "extensions" => {
                let permitida = sec.subsecao.is_none()
                    && chave_lower == "objectformat"
                    && matches!(
                        valor.trim().to_ascii_lowercase().as_str(),
                        "sha1" | "sha256"
                    );
                if !permitida {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} fora da allowlist de extensões seguras."
                        ),
                    );
                }
            }
            // Remotos: promisor ativo, remote.*.vcs, remote.*.proxy ou URL com esquema perigoso.
            "remote" => {
                if chave_lower == "promisor" && valor_booleano_git_ativo(valor) {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} habilita remoto promisor."
                        ),
                    );
                } else if chave_lower == "vcs" {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} invoca remote-helper arbitrário."
                        ),
                    );
                } else if chave_lower == "proxy" {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} redireciona tráfego remoto por proxy."
                        ),
                    );
                } else if matches!(chave_lower, "url" | "pushurl") && url_git_perigosa(valor) {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "URL remota perigosa (<helper>::/file://) detectada em '{chave_canonica}' na linha {linha_num}."
                        ),
                    );
                } else if matches!(chave_lower, "uploadpack" | "receivepack") {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "",
                        format!("Comando remoto '{chave_canonica}' neutralizado."),
                    );
                }
            }
            "submodule" if chave_lower == "url" && url_git_perigosa(valor) => {
                self.registrar_recusa(
                    chave_canonica,
                    linha_num,
                    format!(
                        "URL de submódulo perigosa (<helper>::/file://) detectada em '{chave_canonica}' na linha {linha_num}."
                    ),
                );
            }
            // Reescrita de URL (`url.*.insteadOf` / `url.*.pushInsteadOf`): recusa dura (multi-valor / SSRF).
            "url" if matches!(chave_lower, "insteadof" | "pushinsteadof") => {
                self.registrar_recusa(
                    chave_canonica,
                    linha_num,
                    format!(
                        "Reescrita de URL não neutralizável '{chave_canonica}' na linha {linha_num} pode redirecionar destinos remotos."
                    ),
                );
            }
            // HTTP (`http.*` e qualquer diretiva por escopo `[http "<url>"]`).
            "http" => {
                if sec.subsecao.is_some() {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} define configuração HTTP por escopo."
                        ),
                    );
                } else {
                    match chave_lower {
                        "proxy" => {
                            self.registrar_neutralizacao(
                                sec,
                                chave_canonica,
                                linha_num,
                                "",
                                "http.proxy neutralizado via -c.".to_owned(),
                            );
                        }
                        "extraheader" => {
                            self.registrar_recusa(
                                chave_canonica,
                                linha_num,
                                format!(
                                    "Diretiva multi-valor não neutralizável '{chave_canonica}' na linha {linha_num} pode injetar cabeçalhos HTTP."
                                ),
                            );
                        }
                        "sslverify" => {
                            let lower = valor.trim().to_ascii_lowercase();
                            if !matches!(lower.as_str(), "true" | "yes" | "on" | "1") {
                                self.registrar_recusa(
                                    chave_canonica,
                                    linha_num,
                                    format!(
                                        "Diretiva '{chave_canonica}' na linha {linha_num} com valor inválido ou inseguro para validação TLS."
                                    ),
                                );
                            }
                        }
                        "followredirects"
                        | "cookiefile"
                        | "sslcainfo"
                        | "sslcapath"
                        | "sslcert"
                        | "sslkey"
                        | "sslbackend"
                        | "schannelcheckrevoke"
                        | "pinnedpubkey" => {
                            self.registrar_recusa(
                                chave_canonica,
                                linha_num,
                                format!(
                                    "Diretiva não permitida '{chave_canonica}' na linha {linha_num} altera comportamento HTTP/TLS."
                                ),
                            );
                        }
                        _ => {}
                    }
                }
            }
            // Filtros de conteúdo (`clean` / `smudge` / `process` / `required`): neutraliza e emite `required=false`.
            "filter" if matches!(chave_lower, "clean" | "smudge" | "process" | "required") => {
                if chave_lower == "required" {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "false",
                        format!("Obrigatoriedade do filtro '{chave_canonica}' neutralizada."),
                    );
                } else {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "",
                        format!("Filtro Git '{chave_canonica}' neutralizado via -c."),
                    );
                    if let Some(sub) = &sec.subsecao
                        && subsecao_segura_para_cli(sub)
                    {
                        self.sobrescritas
                            .insert(format!("filter.{sub}.required=false"));
                    }
                }
            }
            // Diff externo / textconv.
            "diff" if matches!(chave_lower, "textconv" | "external" | "command") => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Driver de diff '{chave_canonica}' neutralizado via -c."),
                );
            }
            // Merge driver arbitrário.
            "merge" if chave_lower == "driver" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Driver de merge '{chave_canonica}' neutralizado via -c."),
                );
            }
            // Núcleo (`core.*`).
            "core" => match chave_lower {
                "worktree" => {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}' na linha {linha_num} redireciona a árvore de trabalho."
                        ),
                    );
                }
                "bare" if valor_booleano_git_ativo(valor) => {
                    self.registrar_recusa(
                        chave_canonica,
                        linha_num,
                        format!(
                            "Diretiva não neutralizável '{chave_canonica}=true' na linha {linha_num} em área de trabalho."
                        ),
                    );
                }
                "fsmonitor" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "false",
                        "core.fsmonitor neutralizado para impedir execução de daemon externo."
                            .to_owned(),
                    );
                }
                "hookspath" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "/dev/null",
                        "core.hooksPath neutralizado para impedir execução de hooks.".to_owned(),
                    );
                }
                "sshcommand" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "/bin/false",
                        "core.sshCommand neutralizado para impedir execução arbitrária via SSH."
                            .to_owned(),
                    );
                }
                "pager" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "cat",
                        "core.pager neutralizado.".to_owned(),
                    );
                }
                "editor" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "/bin/false",
                        "core.editor neutralizado.".to_owned(),
                    );
                }
                "attributesfile" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "/dev/null",
                        "core.attributesFile neutralizado.".to_owned(),
                    );
                }
                "gitproxy" | "askpass" | "alternaterefscommand" => {
                    self.registrar_neutralizacao(
                        sec,
                        chave_canonica,
                        linha_num,
                        "",
                        format!("Diretiva executável '{chave_canonica}' neutralizada."),
                    );
                }
                _ => {}
            },
            // Credenciais (`credential.*`).
            "credential" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Helper/configuração de credencial '{chave_canonica}' neutralizado."),
                );
            }
            // Aliases (`alias.*`).
            "alias" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Alias '{chave_canonica}' neutralizado para impedir comandos shell."),
                );
            }
            // Protocolos (`protocol.*.allow` / `protocol.allow`).
            "protocol" if chave_lower == "allow" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "never",
                    format!("Política de protocolo '{chave_canonica}' neutralizada para never."),
                );
            }
            // Assinatura automática (`commit.gpgSign`, `tag.gpgSign`).
            "commit" | "tag" if chave_lower == "gpgsign" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "false",
                    format!("Assinatura automática '{chave_canonica}' neutralizada."),
                );
            }
            // Programas GPG/SSH (`gpg.program`, `gpg.*.program`, `gpg.*.defaultKeyCommand`).
            "gpg" if matches!(chave_lower, "program" | "defaultkeycommand") => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "/bin/false",
                    format!("Comando GPG/SSH '{chave_canonica}' neutralizado."),
                );
            }
            // SSH (`ssh.variant`).
            "ssh" if chave_lower == "variant" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "simple",
                    format!("Variante SSH '{chave_canonica}' neutralizada."),
                );
            }
            // Hook de uploadpack (`uploadpack.packObjectsHook`).
            "uploadpack" if chave_lower == "packobjectshook" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Hook '{chave_canonica}' neutralizado."),
                );
            }
            "sequence" if chave_lower == "editor" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "",
                    format!("Editor '{chave_canonica}' neutralizado."),
                );
            }
            "pager" => {
                self.registrar_neutralizacao(
                    sec,
                    chave_canonica,
                    linha_num,
                    "false",
                    format!("Paginador '{chave_canonica}' neutralizado."),
                );
            }
            _ => {}
        }
    }
}

/// Monta a invocação segura completa de um comando `git` combinando:
/// 1. Ambiente controlado (`ambiente_git_controlado`);
/// 2. Identidade não forjável fornecida pelo servidor (quando presente);
/// 3. Sobrescritas CLI base (`C5-18.1`);
/// 4. Sobrescritas dinâmicas do inspetor `.git/config` (`C5-18.2`), recusando se `inspecao.recusado`.
pub fn montar_invocacao_git(
    modo: ModoOperacaoGit,
    inspecao: &InspecaoGitConfig,
    subcomando_e_args: &[String],
    identidade: Option<&IdentidadeServidorGit>,
) -> Result<InvocacaoGitSegura, ErroC5> {
    if inspecao.recusado {
        return Err(ErroC5::proibido(
            "versoes.config_git_perigosa",
            inspecao.aviso_seguranca.clone().unwrap_or_else(|| {
                "Configuração Git perigosa não neutralizável detectada.".to_owned()
            }),
        )
        .com_detalhes(json!({ "achados": inspecao.achados })));
    }
    let mut env = ambiente_git_controlado(modo);
    if let Some(id) = identidade {
        for (k, v) in id.como_env_git()? {
            env.insert(k, v);
        }
    }
    let mut args = sobrescritas_cli_git_base();
    args.extend(inspecao.sobrescritas_cli.iter().cloned());
    args.extend(subcomando_e_args.iter().cloned());
    Ok(InvocacaoGitSegura { env, args })
}

// =========================================================================
// 2. Classificação de caminhos (C5-07.2 / C5-07.3 / C5-07.4)
// =========================================================================

/// Classificação de segurança de um caminho relativo de área (`C5-07`).
/// Precedência normativa (`C5-07.4`): `OcultoGit > Trancado > ExecucaoAutomatica > Comum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificacaoCaminho {
    Comum,
    ExecucaoAutomatica,
    Trancado,
    OcultoGit,
}

/// Valida um caminho relativo segundo `C5-05.2` (incluindo travas portáteis anti-bypass: `:`,
/// ponto/espaço no fim do componente e nomes reservados Windows) e devolve seus componentes limpos.
pub fn validar_caminho_relativo_c5(caminho: &str) -> Result<Vec<String>, ErroC5> {
    if caminho.is_empty() || caminho.len() > MAX_CAMINHO_BYTES {
        return Err(ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Caminho relativo vazio ou acima de 1.024 bytes.",
        ));
    }
    if caminho.starts_with('/')
        || caminho.contains('\\')
        || caminho.contains('\0')
        || caminho.contains(':')
    {
        return Err(ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Caminho relativo não pode começar com '/', conter '\\', ':' ou byte nulo.",
        ));
    }
    for ch in caminho.chars() {
        let cp = ch as u32;
        if cp <= 0x1F || (0x7F..=0x9F).contains(&cp) {
            return Err(ErroC5::invalido(
                "arquivo.caminho_invalido",
                "Caminho relativo contém caractere de controle proibido.",
            ));
        }
    }

    let mut componentes = Vec::new();
    for seg in caminho.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErroC5::invalido(
                "arquivo.caminho_invalido",
                "Caminho relativo contém segmento vazio, '.' ou '..'.",
            ));
        }
        if seg.len() > MAX_COMPONENTE_BYTES {
            return Err(ErroC5::invalido(
                "arquivo.caminho_invalido",
                "Componente de caminho excede 255 bytes.",
            ));
        }
        if seg.ends_with('.') || seg.ends_with(' ') || eh_nome_reservado_windows(seg) {
            return Err(ErroC5::invalido(
                "arquivo.caminho_invalido",
                "Componente de caminho terminado em ponto/espaço ou nome reservado de dispositivo.",
            ));
        }
        componentes.push(seg.to_owned());
    }
    if componentes.len() > MAX_PROFUNDIDADE_CAMINHO {
        return Err(ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Profundidade do caminho excede 64 níveis.",
        ));
    }
    Ok(componentes)
}

fn eh_nome_arquivo_trancado(nome_lower: &str) -> bool {
    if EXCECOES_ENV_PERMITIDAS.contains(&nome_lower) {
        return false;
    }
    if ARQUIVOS_TRANCADOS_EXATOS.contains(&nome_lower) {
        return true;
    }
    if nome_lower.starts_with(".env.") {
        return true;
    }
    if SUFIXOS_TRANCADOS
        .iter()
        .any(|suf| nome_lower.ends_with(suf))
    {
        return true;
    }
    if !nome_lower.ends_with(".pub")
        && PREFIXOS_CHAVE_SSH_PRIVADA
            .iter()
            .any(|pref| nome_lower.starts_with(pref))
    {
        return true;
    }
    if nome_lower.ends_with(".json")
        && (nome_lower.starts_with("credentials")
            || nome_lower.ends_with("-credentials.json")
            || nome_lower.starts_with("service-account")
            || nome_lower.starts_with("token")
            || nome_lower.starts_with("cookies")
            || nome_lower.starts_with("storage-state")
            || nome_lower.starts_with("storagestate"))
    {
        return true;
    }
    false
}

fn eh_execucao_automatica(comps_lower: &[String]) -> bool {
    if comps_lower.iter().any(|c| c == ".mcp.json") {
        return true;
    }
    for (idx, comp) in comps_lower.iter().enumerate() {
        if matches!(comp.as_str(), ".codex" | ".husky" | ".githooks") {
            return true;
        }
        if comp == ".claude"
            && let Some(prox) = comps_lower.get(idx + 1)
            && (prox == "hooks" || (prox.starts_with("settings") && prox.ends_with(".json")))
        {
            return true;
        }
        if comp == ".github" && comps_lower.get(idx + 1).map(String::as_str) == Some("workflows") {
            return true;
        }
    }
    false
}

/// Classifica um caminho relativo segundo `C5-07.2` (`.git` oculto em qualquer profundidade),
/// `C5-07.3` (pastas e arquivos trancados com exceção exata de `.env.example`, `.env.sample`,
/// `.env.template`, `.env.dist`, case-insensitive com normalização NFC por componente) e `C5-07.4`.
pub fn classificar_caminho_relativo(caminho: &str) -> Result<ClassificacaoCaminho, ErroC5> {
    let componentes = validar_caminho_relativo_c5(caminho)?;
    let lower: Vec<String> = componentes
        .iter()
        .map(|c| normalizar_nfc_basico(c).to_lowercase())
        .collect();

    // 1. Ocultos (`C5-07.2`): `.git` em qualquer profundidade prevalece sobre tudo.
    if lower.iter().any(|c| c == ".git") {
        return Ok(ClassificacaoCaminho::OcultoGit);
    }

    // 2. Trancados (`C5-07.3`): prevalecem sobre execução automática (`C5-07.4`).
    for (idx, comp) in lower.iter().enumerate() {
        if PASTAS_TRANCADAS_SIMPLES.contains(&comp.as_str()) {
            return Ok(ClassificacaoCaminho::Trancado);
        }
        if comp == ".config" && lower.get(idx + 1).map(String::as_str) == Some("gcloud") {
            return Ok(ClassificacaoCaminho::Trancado);
        }
        if comp == ".claude"
            && lower.get(idx + 1).map(String::as_str) == Some("settings.local.json")
        {
            return Ok(ClassificacaoCaminho::Trancado);
        }
    }
    if let Some(ultimo) = lower.last()
        && eh_nome_arquivo_trancado(ultimo)
    {
        return Ok(ClassificacaoCaminho::Trancado);
    }

    // 3. Execução automática (`C5-07.4`).
    if eh_execucao_automatica(&lower) {
        return Ok(ClassificacaoCaminho::ExecucaoAutomatica);
    }

    Ok(ClassificacaoCaminho::Comum)
}

// =========================================================================
// 3. Arquivos pesados (C5-22.1), sub-repos (C5-21) e .git/info/exclude
// =========================================================================

/// Motivo de exclusão automática por peso (`C5-22.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoArquivoPesado {
    TamanhoExcedido,
    ExtensaoPesada,
}

/// Verifica se um arquivo deve ficar fora de versões (`> 50 MiB` ou extensão pesada de `C5-22.1`).
pub fn detectar_arquivo_pesado(
    caminho_rel: &str,
    tamanho_bytes: u64,
    extensoes_extras: &[String],
) -> Option<MotivoArquivoPesado> {
    if tamanho_bytes > LIMITE_ARQUIVO_PESADO_BYTES {
        return Some(MotivoArquivoPesado::TamanhoExcedido);
    }
    let nome = caminho_rel.rsplit('/').next().unwrap_or(caminho_rel);
    let nome_lower = nome.to_ascii_lowercase();
    for ext in EXTENSOES_PESADAS_PADRAO {
        if nome_lower.len() > ext.len() && nome_lower.ends_with(ext) {
            return Some(MotivoArquivoPesado::ExtensaoPesada);
        }
    }
    for extra in extensoes_extras {
        let ext_norm = extra.trim().to_ascii_lowercase();
        let ext_com_ponto = if ext_norm.starts_with('.') {
            ext_norm
        } else if ext_norm.is_empty() {
            continue;
        } else {
            format!(".{ext_norm}")
        };
        if nome_lower.len() > ext_com_ponto.len() && nome_lower.ends_with(&ext_com_ponto) {
            return Some(MotivoArquivoPesado::ExtensaoPesada);
        }
    }
    None
}

fn normalizar_subcaminho_exclude(caminho: &str) -> Result<String, ErroC5> {
    let limpo = caminho.trim_end_matches('/');
    let comps = validar_caminho_relativo_c5(limpo)?;
    Ok(comps.join("/"))
}

/// Gera pathspecs negativos determinísticos `:(exclude,literal)<subrepo>` para preservar
/// sub-repositórios próprios (inclusive nomes com metacaracteres glob) durante `git add` (`C5-21.1`).
pub fn gerar_pathspecs_exclusao_subrepos(subrepos: &[String]) -> Result<Vec<String>, ErroC5> {
    let mut unicos = BTreeSet::new();
    for sub in subrepos {
        let norm = normalizar_subcaminho_exclude(sub)?;
        unicos.insert(norm);
    }
    Ok(unicos
        .into_iter()
        .map(|s| format!(":(exclude,literal){s}"))
        .collect())
}

fn escapar_padrao_gitignore(caminho_rel: &str) -> String {
    let mut out = String::with_capacity(caminho_rel.len() + 8);
    let chars: Vec<char> = caminho_rel.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let eh_ultimo = idx + 1 == chars.len();
        if matches!(ch, '\\' | '*' | '?' | '[' | ']' | '#' | '!') || (eh_ultimo && ch == ' ') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Atualiza deterministicamente o bloco gerenciado pelo núcleo em `.git/info/exclude`,
/// preservando integralmente linhas manuais fora dos marcadores e sem jamais tocar no `.gitignore`
/// versionado (`C5-21.1`, `C5-22.1`).
pub fn atualizar_bloco_info_exclude(
    conteudo_atual: &str,
    subrepos: &[String],
    arquivos_pesados: &[String],
) -> Result<String, ErroC5> {
    let mut entradas = BTreeSet::new();
    for sub in subrepos {
        let norm = normalizar_subcaminho_exclude(sub)?;
        entradas.insert(format!("/{}/", escapar_padrao_gitignore(&norm)));
    }
    for arq in arquivos_pesados {
        let norm = normalizar_subcaminho_exclude(arq)?;
        entradas.insert(format!("/{}", escapar_padrao_gitignore(&norm)));
    }

    let mut linhas_fora: Vec<String> = Vec::new();
    let mut dentro_bloco = false;
    for linha_crua in conteudo_atual.lines() {
        let linha = linha_crua.strip_suffix('\r').unwrap_or(linha_crua);
        if linha.trim() == MARCADOR_EXCLUDE_INICIO {
            dentro_bloco = true;
            continue;
        }
        if dentro_bloco {
            if linha.trim() == MARCADOR_EXCLUDE_FIM {
                dentro_bloco = false;
            }
            continue;
        }
        linhas_fora.push(linha.to_owned());
    }

    while linhas_fora.last().is_some_and(|l| l.is_empty()) {
        linhas_fora.pop();
    }

    let mut saida = String::new();
    for linha in &linhas_fora {
        saida.push_str(linha);
        saida.push('\n');
    }
    if !entradas.is_empty() {
        if !saida.is_empty() {
            saida.push('\n');
        }
        saida.push_str(MARCADOR_EXCLUDE_INICIO);
        saida.push('\n');
        for ent in entradas {
            saida.push_str(&ent);
            saida.push('\n');
        }
        saida.push_str(MARCADOR_EXCLUDE_FIM);
        saida.push('\n');
    }
    Ok(saida)
}

// =========================================================================
// 4. Seleção de delta de turno, detector de segredos e mensagem de commit
// =========================================================================

/// Estado de trabalho observado para um arquivo ao fim do turno (`C5-20.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoArquivoTrabalho {
    Criado,
    Modificado,
    Apagado,
}

/// Retrato leve de arquivo já modificado antes do início do turno (`C5-20.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarcaArquivoTurno {
    pub caminho: String,
    pub tamanho: u64,
    pub mtime_ns: i128,
    pub sha256_parcial: String,
}

/// Arquivo candidato encontrado na árvore de trabalho ao fim do turno (`C5-20.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatoArquivoTurno {
    pub caminho: String,
    pub estado: EstadoArquivoTrabalho,
    pub tamanho: u64,
    pub mtime_ns: i128,
    pub sha256_parcial: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amostra_conteudo: Option<String>,
}

/// Tipo de padrão sensível detectado no conteúdo de um arquivo (`C5-22.2`, `C5-24.2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoSegredoDetectado {
    ChavePrivadaPem,
    TokenGithub,
    ChaveApiSk,
    ChaveAwsAkia,
}

/// Registro sanitizado de segredo detectado em conteúdo (jamais armazena o valor do segredo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AchadoSegredoConteudo {
    pub tipo: TipoSegredoDetectado,
    pub linha: usize,
}

fn eh_fronteira_ident(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || c == b'_'),
    }
}

fn contem_token_com_prefixo(
    linha: &str,
    prefixo: &str,
    min_sufixo: usize,
    permitir_hifen: bool,
    somente_maiuscula_digito: bool,
) -> bool {
    let bytes = linha.as_bytes();
    let plen = prefixo.len();
    let mut pos = 0;
    while pos + plen <= bytes.len() {
        if let Some(rel) = linha.get(pos..).and_then(|s| s.find(prefixo)) {
            let idx = pos + rel;
            let antes = if idx > 0 { Some(bytes[idx - 1]) } else { None };
            if eh_fronteira_ident(antes) {
                let inicio_suf = idx + plen;
                let mut fim = inicio_suf;
                while fim < bytes.len() {
                    let b = bytes[fim];
                    let ok = if somente_maiuscula_digito {
                        b.is_ascii_uppercase() || b.is_ascii_digit()
                    } else {
                        b.is_ascii_alphanumeric() || b == b'_' || (permitir_hifen && b == b'-')
                    };
                    if ok {
                        fim += 1;
                    } else {
                        break;
                    }
                }
                let tam = fim - inicio_suf;
                let depois = bytes.get(fim).copied();
                if tam >= min_sufixo
                    && (!somente_maiuscula_digito
                        || (tam == min_sufixo && eh_fronteira_ident(depois)))
                {
                    return true;
                }
            }
            pos = idx + 1;
        } else {
            break;
        }
    }
    false
}

fn linha_contem_chave_privada(linha: &str) -> bool {
    let mut inicio_busca = 0;
    while let Some(rel) = linha.get(inicio_busca..).and_then(|s| s.find("BEGIN ")) {
        let pos = inicio_busca + rel + 6;
        if let Some(resto) = linha.get(pos..)
            && let Some(fim) = resto.find("PRIVATE KEY")
            && let Some(meio) = resto.get(..fim)
            && meio.len() <= 40
            && meio
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
        {
            return true;
        }
        inicio_busca = pos;
    }
    false
}

/// Varre texto em busca de padrões básicos de segredo (`BEGIN * PRIVATE KEY`, `ghp_`, `github_pat_`,
/// `sk-`, `AKIA`) sem jamais retornar ou copiar o valor do segredo (`C5-22.2`, `C5-24.2.3`).
pub fn detectar_segredos_em_conteudo(conteudo: &str) -> Vec<AchadoSegredoConteudo> {
    let mut achados = Vec::new();
    for (idx, linha) in conteudo.lines().enumerate() {
        let num = idx + 1;
        if linha_contem_chave_privada(linha) {
            achados.push(AchadoSegredoConteudo {
                tipo: TipoSegredoDetectado::ChavePrivadaPem,
                linha: num,
            });
        }
        if contem_token_com_prefixo(linha, "ghp_", 12, false, false)
            || contem_token_com_prefixo(linha, "github_pat_", 16, false, false)
            || contem_token_com_prefixo(linha, "gho_", 12, false, false)
            || contem_token_com_prefixo(linha, "ghu_", 12, false, false)
            || contem_token_com_prefixo(linha, "ghs_", 12, false, false)
            || contem_token_com_prefixo(linha, "ghr_", 12, false, false)
        {
            achados.push(AchadoSegredoConteudo {
                tipo: TipoSegredoDetectado::TokenGithub,
                linha: num,
            });
        }
        if contem_token_com_prefixo(linha, "sk-", 16, true, false) {
            achados.push(AchadoSegredoConteudo {
                tipo: TipoSegredoDetectado::ChaveApiSk,
                linha: num,
            });
        }
        if contem_token_com_prefixo(linha, "AKIA", 16, false, true) {
            achados.push(AchadoSegredoConteudo {
                tipo: TipoSegredoDetectado::ChaveAwsAkia,
                linha: num,
            });
        }
    }
    achados
}

/// Bloqueio de arquivo com padrão de segredo no conteúdo (sem vazar conteúdo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloqueioSegredoArquivo {
    pub caminho: String,
    pub achados: Vec<AchadoSegredoConteudo>,
}

/// Resultado determinístico da seleção de delta de turno (`C5-20.1/.2`, `C5-21`, `C5-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelecaoDeltaTurno {
    pub incluidos: Vec<String>,
    pub ignorados_anteriores_ao_turno: Vec<String>,
    pub ignorados_subrepo: Vec<String>,
    pub ignorados_pesados: Vec<String>,
    pub bloqueados_trancados: Vec<String>,
    pub bloqueados_segredo: Vec<BloqueioSegredoArquivo>,
    pub limite_excedido: bool,
    pub total_candidatos_turno: usize,
    pub pode_commitar_local: bool,
    pub seguro_para_envio_remoto: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aviso: Option<String>,
}

fn caminho_dentro_de_subrepo(caminho: &str, subrepos_norm: &[String]) -> bool {
    subrepos_norm.iter().any(|sub| {
        caminho == sub
            || caminho
                .strip_prefix(sub.as_str())
                .is_some_and(|r| r.starts_with('/'))
    })
}

/// Seleciona apenas o delta produzido durante o turno atual comparando `candidatos_atuais` contra
/// `marca_inicio`, respeitando sub-repositórios, arquivos pesados (`> 50 MiB` ou extensão `C5-22.1`),
/// caminhos trancados (`C5-07.3`), padrões de segredo em conteúdo e teto de `5.000` arquivos (`C5-20.2`).
pub fn selecionar_delta_turno(
    marca_inicio: &[MarcaArquivoTurno],
    candidatos_atuais: &[CandidatoArquivoTurno],
    subrepos: &[String],
    extensoes_pesadas_extras: &[String],
) -> Result<SelecaoDeltaTurno, ErroC5> {
    let mut mapa_inicio: BTreeMap<String, &MarcaArquivoTurno> = BTreeMap::new();
    for m in marca_inicio {
        let norm = validar_caminho_relativo_c5(&m.caminho)?.join("/");
        mapa_inicio.insert(norm, m);
    }

    let mut subrepos_norm: Vec<String> = Vec::with_capacity(subrepos.len());
    for sub in subrepos {
        subrepos_norm.push(normalizar_subcaminho_exclude(sub)?);
    }
    subrepos_norm.sort();
    subrepos_norm.dedup();

    let mut incluidos_set = BTreeSet::new();
    let mut anteriores_set = BTreeSet::new();
    let mut subrepo_set = BTreeSet::new();
    let mut pesados_set = BTreeSet::new();
    let mut trancados_set = BTreeSet::new();
    let mut bloqueados_segredo_map: BTreeMap<String, Vec<AchadoSegredoConteudo>> = BTreeMap::new();

    for cand in candidatos_atuais {
        let norm = validar_caminho_relativo_c5(&cand.caminho)?.join("/");
        let classificacao = classificar_caminho_relativo(&norm)?;

        // `.git` nunca entra no staging da área (`C5-07.2`).
        if classificacao == ClassificacaoCaminho::OcultoGit {
            continue;
        }

        // Arquivo já sujo antes do turno e sem nenhuma alteração durante o turno: ignorar (`C5-20.1`).
        if cand.estado != EstadoArquivoTrabalho::Apagado
            && let Some(antes) = mapa_inicio.get(&norm)
            && antes.tamanho == cand.tamanho
            && antes.mtime_ns == cand.mtime_ns
            && antes.sha256_parcial == cand.sha256_parcial
        {
            anteriores_set.insert(norm);
            continue;
        }

        // Preservação automática de sub-repositórios próprios (`C5-21.1`).
        if caminho_dentro_de_subrepo(&norm, &subrepos_norm) {
            subrepo_set.insert(norm);
            continue;
        }

        // Caminhos trancados (`C5-07.3`) nunca entram em commit automático nem envio remoto (`C5-22.2`).
        if classificacao == ClassificacaoCaminho::Trancado {
            trancados_set.insert(norm);
            continue;
        }

        // Arquivos pesados ficam no disco com `fora_versoes` e vão para `.git/info/exclude` (`C5-22.1`).
        if cand.estado != EstadoArquivoTrabalho::Apagado
            && detectar_arquivo_pesado(&norm, cand.tamanho, extensoes_pesadas_extras).is_some()
        {
            pesados_set.insert(norm);
            continue;
        }

        // Padrão de segredo no conteúdo bloqueia staging e push (`C5-22.2`).
        if cand.estado != EstadoArquivoTrabalho::Apagado
            && let Some(amostra) = cand.amostra_conteudo.as_deref()
        {
            let achados = detectar_segredos_em_conteudo(amostra);
            if !achados.is_empty() {
                bloqueados_segredo_map.insert(norm, achados);
                continue;
            }
        }

        incluidos_set.insert(norm);
    }

    let total_candidatos_turno = incluidos_set.len();
    let limite_excedido = total_candidatos_turno > LIMITE_ARQUIVOS_COMMIT_AUTO;
    let incluidos: Vec<String> = if limite_excedido {
        Vec::new()
    } else {
        incluidos_set.into_iter().collect()
    };

    let bloqueados_trancados: Vec<String> = trancados_set.into_iter().collect();
    let bloqueados_segredo: Vec<BloqueioSegredoArquivo> = bloqueados_segredo_map
        .into_iter()
        .map(|(caminho, achados)| BloqueioSegredoArquivo { caminho, achados })
        .collect();

    let tem_bloqueio_seguranca = !bloqueados_trancados.is_empty() || !bloqueados_segredo.is_empty();
    let pode_commitar_local = !limite_excedido && !incluidos.is_empty();
    let seguro_para_envio_remoto = !limite_excedido && !tem_bloqueio_seguranca;

    let mut motivos_aviso = Vec::new();
    if limite_excedido {
        motivos_aviso.push(format!(
            "Delta do turno com {total_candidatos_turno} arquivos excede o teto de {LIMITE_ARQUIVOS_COMMIT_AUTO}; commit automático pulado sem perda de dados em disco."
        ));
    }
    if !bloqueados_trancados.is_empty() {
        motivos_aviso.push(format!(
            "{} caminho(s) trancado(s) bloqueado(s) do versionamento automático.",
            bloqueados_trancados.len()
        ));
    }
    if !bloqueados_segredo.is_empty() {
        motivos_aviso.push(format!(
            "{} arquivo(s) com padrão de segredo bloqueado(s) do versionamento/envio.",
            bloqueados_segredo.len()
        ));
    }
    let aviso = if motivos_aviso.is_empty() {
        None
    } else {
        Some(motivos_aviso.join(" "))
    };

    Ok(SelecaoDeltaTurno {
        incluidos,
        ignorados_anteriores_ao_turno: anteriores_set.into_iter().collect(),
        ignorados_subrepo: subrepo_set.into_iter().collect(),
        ignorados_pesados: pesados_set.into_iter().collect(),
        bloqueados_trancados,
        bloqueados_segredo,
        limite_excedido,
        total_candidatos_turno,
        pode_commitar_local,
        seguro_para_envio_remoto,
        aviso,
    })
}

/// Origem estruturada de um commit automático (`C5-20.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemCommitAuto {
    Turno,
    Tela,
    Restauracao,
}

impl OrigemCommitAuto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Turno => "turno",
            Self::Tela => "tela",
            Self::Restauracao => "restauracao",
        }
    }

    const fn titulo_padrao(self) -> &'static str {
        match self {
            Self::Turno => "Atualização automática de turno",
            Self::Tela => "Alteração salva pela tela",
            Self::Restauracao => "Restauração de versão anterior",
        }
    }
}

/// Identidade Git não forjável fornecida exclusivamente pelo `servico` (`C5-20.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentidadeServidorGit {
    pub nome: String,
    pub email: String,
}

impl IdentidadeServidorGit {
    /// Valida `nome` e `email` vindos do servidor e devolve as 4 variáveis de ambiente Git.
    pub fn como_env_git(&self) -> Result<BTreeMap<String, String>, ErroC5> {
        let nome = self.nome.trim();
        let email = self.email.trim();
        if nome.is_empty()
            || nome.chars().count() > 120
            || nome.contains('<')
            || nome.contains('>')
            || nome.contains('\n')
            || nome.contains('\r')
            || contem_anomalia_m73(nome)
        {
            return Err(ErroC5::invalido(
                "versoes.identidade_invalida",
                "Nome de autor/committer inválido na identidade do servidor.",
            ));
        }
        if email.is_empty()
            || email.len() > 254
            || !email.contains('@')
            || email.chars().any(char::is_whitespace)
            || email.contains('<')
            || email.contains('>')
            || contem_anomalia_m73(email)
        {
            return Err(ErroC5::invalido(
                "versoes.identidade_invalida",
                "E-mail de autor/committer inválido na identidade do servidor.",
            ));
        }
        let mut env = BTreeMap::new();
        env.insert("GIT_AUTHOR_EMAIL".to_owned(), email.to_owned());
        env.insert("GIT_AUTHOR_NAME".to_owned(), nome.to_owned());
        env.insert("GIT_COMMITTER_EMAIL".to_owned(), email.to_owned());
        env.insert("GIT_COMMITTER_NAME".to_owned(), nome.to_owned());
        Ok(env)
    }
}

/// Sanitiza o resumo do pedido (primeira linha `<= 72` chars, sem controles nem anomalias `M-73`)
/// e formata a mensagem de commit com os trailers obrigatórios `Nucleo-Origem` e `Nucleo-Sessao`
/// (`C5-20.4`).
pub fn formatar_mensagem_commit_auto(
    resumo_bruto: Option<&str>,
    origem: OrigemCommitAuto,
    sessao_id: Option<&str>,
) -> Result<String, ErroC5> {
    let primeira_linha_sanitizada = resumo_bruto
        .and_then(|txt| {
            txt.lines().find_map(|linha| {
                let mut limpa = String::with_capacity(linha.len());
                let mut espaco_anterior = false;
                for ch in linha.chars() {
                    if crate::c5::classificar_unicode_m73(ch).is_some()
                        || ch == '\t'
                        || ch == '\r'
                        || ch == '\n'
                    {
                        if !espaco_anterior && !limpa.is_empty() {
                            limpa.push(' ');
                            espaco_anterior = true;
                        }
                        continue;
                    }
                    if ch.is_whitespace() {
                        if !espaco_anterior && !limpa.is_empty() {
                            limpa.push(' ');
                            espaco_anterior = true;
                        }
                    } else {
                        limpa.push(ch);
                        espaco_anterior = false;
                    }
                }
                let trimmed = limpa.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(cortar_chars(trimmed, LIMITE_PRIMEIRA_LINHA_COMMIT, false))
                }
            })
        })
        .unwrap_or_else(|| origem.titulo_padrao().to_owned());

    let mut mensagem = format!(
        "{primeira_linha_sanitizada}\n\nNucleo-Origem: {}",
        origem.as_str()
    );

    if let Some(sid_cru) = sessao_id {
        let sid = sid_cru.trim();
        if sid.is_empty()
            || sid.len() > 128
            || !sid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(ErroC5::invalido(
                "versoes.sessao_invalida",
                "Identificador de sessão inválido para trailer Nucleo-Sessao.",
            ));
        }
        mensagem.push_str("\nNucleo-Sessao: ");
        mensagem.push_str(sid);
    }

    Ok(mensagem)
}

// =========================================================================
// 5. Proteção de histórico em área com membro (C5-23 / ARQ-34)
// =========================================================================

/// Operações de histórico Git avaliadas pela trava `ARQ-34` (`C5-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoHistoricoGit {
    PushForce,
    PushForceWithLease,
    PushDelete,
    ResetHard,
    Rebase,
    FilterRepo,
    FilterBranch,
    CommitAmendPublicado,
    CheckoutOrphan,
    RemoverRamoOuTag,
    EditarGitConfigOuRemotos,
    NormalNaoDestrutiva,
}

impl OperacaoHistoricoGit {
    pub const fn eh_destrutiva(self) -> bool {
        !matches!(self, Self::NormalNaoDestrutiva)
    }

    pub const fn rotulo(self) -> &'static str {
        match self {
            Self::PushForce => "push --force",
            Self::PushForceWithLease => "push --force-with-lease",
            Self::PushDelete => "push --delete",
            Self::ResetHard => "reset --hard",
            Self::Rebase => "rebase",
            Self::FilterRepo => "filter-repo",
            Self::FilterBranch => "filter-branch",
            Self::CommitAmendPublicado => "commit --amend (publicado)",
            Self::CheckoutOrphan => "checkout --orphan",
            Self::RemoverRamoOuTag => "remoção de ramo/tag",
            Self::EditarGitConfigOuRemotos => "edição de .git/config ou remotos",
            Self::NormalNaoDestrutiva => "operação normal",
        }
    }
}

fn separar_opcoes_e_posicionais<'a>(
    args: &[&'a str],
) -> (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>) {
    let mut opcoes = Vec::new();
    let mut posicionais = Vec::new();
    let mut apos_duplo_hifen = Vec::new();
    let mut passou_duplo_hifen = false;

    for &arg in args {
        if passou_duplo_hifen {
            apos_duplo_hifen.push(arg);
            continue;
        }
        if arg == "--" {
            passou_duplo_hifen = true;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            opcoes.push(arg);
        } else {
            posicionais.push(arg);
        }
    }
    (opcoes, posicionais, apos_duplo_hifen)
}

fn tem_flag_curta(opcoes: &[&str], letra: char) -> bool {
    opcoes.iter().any(|&opt| {
        if let Some(curtas) = opt.strip_prefix('-')
            && !curtas.starts_with('-')
            && !curtas.is_empty()
        {
            curtas.chars().any(|c| c == letra)
        } else {
            false
        }
    })
}

fn eh_git_config_somente_leitura_estrita(resto: &[&str]) -> bool {
    let mut viu_list = false;
    let mut viu_get = false;
    let mut posicionais_antes_acao = 0usize;
    let mut posicionais_total = 0usize;
    let mut passou_duplo_hifen = false;
    let mut i = 0;

    while i < resto.len() {
        let a = resto[i];
        if passou_duplo_hifen {
            posicionais_total += 1;
            if !viu_list && !viu_get {
                posicionais_antes_acao += 1;
            }
            i += 1;
            continue;
        }
        if a == "--" {
            passou_duplo_hifen = true;
            i += 1;
            continue;
        }
        // Flags de escrita ou alteração de arquivo/escopo global/system/worktree são sempre recusadas.
        if matches!(
            a,
            "--add"
                | "--replace-all"
                | "--unset"
                | "--unset-all"
                | "--rename-section"
                | "--remove-section"
                | "--edit"
                | "-e"
                | "--file"
                | "-f"
                | "--global"
                | "--system"
                | "--worktree"
        ) || a.starts_with("--file=")
        {
            return false;
        }
        if a == "--list" || a == "-l" {
            viu_list = true;
            i += 1;
            continue;
        }
        if matches!(a, "--get" | "--get-all" | "--get-regexp") {
            viu_get = true;
            i += 1;
            continue;
        }
        if matches!(
            a,
            "--show-origin" | "--show-scope" | "--local" | "--null" | "-z" | "--name-only"
        ) {
            i += 1;
            continue;
        }
        if matches!(a, "--type" | "--default") {
            // Consome o valor da flag sem contar como posicional de escrita.
            i += 2;
            continue;
        }
        if a.starts_with("--type=") || a.starts_with("--default=") {
            i += 1;
            continue;
        }
        // Agrupamento de flags curtas (ex.: `-lz`): só permite `l` e `z`.
        if let Some(curtas) = a.strip_prefix('-')
            && !curtas.starts_with('-')
            && !curtas.is_empty()
        {
            if !curtas.chars().all(|c| matches!(c, 'l' | 'z')) {
                return false;
            }
            if curtas.contains('l') {
                viu_list = true;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return false;
        }

        // Argumento posicional.
        if matches!(a, "set" | "unset") && posicionais_total == 0 {
            return false;
        }
        if !viu_list && !viu_get {
            posicionais_antes_acao += 1;
        }
        posicionais_total += 1;
        i += 1;
    }

    if posicionais_antes_acao > 0 {
        return false;
    }
    if viu_list && !viu_get {
        return posicionais_total == 0;
    }
    if viu_get && !viu_list {
        return posicionais_total == 1;
    }
    false
}

/// Classifica um subcomando/argumentos Git em [`OperacaoHistoricoGit`] para aplicação de `C5-23`.
pub fn classificar_args_operacao_historico(
    args: &[&str],
    commit_publicado: bool,
) -> OperacaoHistoricoGit {
    // Pula opções globais antes do subcomando (ex.: `-C dir`, `-c k=v`, `--config-env k=v`, `--no-pager`).
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if matches!(
            a,
            "-C" | "-c"
                | "--config-env"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--exec-path"
        ) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let Some(&sub) = args.get(i) else {
        return OperacaoHistoricoGit::NormalNaoDestrutiva;
    };
    let resto = args.get(i + 1..).unwrap_or(&[]);
    let (opcoes, posicionais, apos_duplo_hifen) = separar_opcoes_e_posicionais(resto);

    match sub {
        "push" => {
            let tem_refspec_delete = posicionais
                .iter()
                .chain(apos_duplo_hifen.iter())
                .any(|&a| a.starts_with(':'));
            let tem_refspec_force = posicionais
                .iter()
                .chain(apos_duplo_hifen.iter())
                .any(|&a| a.starts_with('+'));

            if opcoes.contains(&"--delete")
                || tem_flag_curta(&opcoes, 'd')
                || opcoes.contains(&"--prune")
                || tem_refspec_delete
            {
                return OperacaoHistoricoGit::PushDelete;
            }
            if opcoes
                .iter()
                .any(|&a| a == "--force-with-lease" || a.starts_with("--force-with-lease="))
            {
                return OperacaoHistoricoGit::PushForceWithLease;
            }
            if opcoes.contains(&"--force")
                || opcoes.contains(&"--force-if-includes")
                || opcoes.contains(&"--mirror")
                || tem_flag_curta(&opcoes, 'f')
                || tem_refspec_force
            {
                return OperacaoHistoricoGit::PushForce;
            }
            OperacaoHistoricoGit::NormalNaoDestrutiva
        }
        "reset" => {
            if opcoes.contains(&"--hard") {
                OperacaoHistoricoGit::ResetHard
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "rebase" => OperacaoHistoricoGit::Rebase,
        "pull" => {
            // Regra de precedência do Git: a última flag entre `--no-rebase`/`--rebase=false` e
            // `--rebase`/`--rebase=*`/`-r` antes de `--` define o modo efetivo.
            let mut rebase_ativo = false;
            for &opt in &opcoes {
                if opt == "--no-rebase" || opt.eq_ignore_ascii_case("--rebase=false") {
                    rebase_ativo = false;
                } else if opt == "--rebase" || opt.starts_with("--rebase=") {
                    rebase_ativo = true;
                } else if let Some(curtas) = opt.strip_prefix('-')
                    && !curtas.starts_with('-')
                    && curtas.contains('r')
                {
                    rebase_ativo = true;
                }
            }
            if rebase_ativo {
                OperacaoHistoricoGit::Rebase
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "filter-repo" => OperacaoHistoricoGit::FilterRepo,
        "filter-branch" => OperacaoHistoricoGit::FilterBranch,
        "commit" => {
            if commit_publicado && opcoes.contains(&"--amend") {
                OperacaoHistoricoGit::CommitAmendPublicado
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "checkout" => {
            if opcoes.contains(&"--orphan") {
                OperacaoHistoricoGit::CheckoutOrphan
            } else if tem_flag_curta(&opcoes, 'B') {
                OperacaoHistoricoGit::RemoverRamoOuTag
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "switch" => {
            if opcoes.contains(&"--orphan") {
                OperacaoHistoricoGit::CheckoutOrphan
            } else if opcoes.contains(&"--force-create") || tem_flag_curta(&opcoes, 'C') {
                OperacaoHistoricoGit::RemoverRamoOuTag
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "branch" => {
            if opcoes.contains(&"--delete")
                || opcoes.contains(&"--force")
                || tem_flag_curta(&opcoes, 'd')
                || tem_flag_curta(&opcoes, 'D')
                || tem_flag_curta(&opcoes, 'f')
                || tem_flag_curta(&opcoes, 'M')
            {
                OperacaoHistoricoGit::RemoverRamoOuTag
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "tag" => {
            if opcoes.contains(&"--delete")
                || opcoes.contains(&"--force")
                || tem_flag_curta(&opcoes, 'd')
                || tem_flag_curta(&opcoes, 'f')
            {
                OperacaoHistoricoGit::RemoverRamoOuTag
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        "update-ref" => OperacaoHistoricoGit::RemoverRamoOuTag,
        "symbolic-ref" => {
            let tem_delete = opcoes.contains(&"--delete") || tem_flag_curta(&opcoes, 'd');
            let tem_msg = opcoes.contains(&"-m") || opcoes.iter().any(|&a| a.starts_with("-m"));
            let flags_leitura = opcoes
                .iter()
                .all(|&a| matches!(a, "--short" | "-q" | "--quiet"));
            let total_pos = posicionais.len() + apos_duplo_hifen.len();
            if !tem_delete && !tem_msg && flags_leitura && total_pos == 1 {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            } else {
                OperacaoHistoricoGit::RemoverRamoOuTag
            }
        }
        "config" => {
            if eh_git_config_somente_leitura_estrita(resto) {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            } else {
                OperacaoHistoricoGit::EditarGitConfigOuRemotos
            }
        }
        "remote" => {
            // Pula flags iniciais (ex.: `-v`, `--verbose`) antes do subcomando de `remote`.
            let sub_rem = posicionais.first().copied().unwrap_or("");
            if matches!(
                sub_rem,
                "add"
                    | "remove"
                    | "rm"
                    | "rename"
                    | "set-url"
                    | "set-head"
                    | "set-branches"
                    | "prune"
            ) {
                OperacaoHistoricoGit::EditarGitConfigOuRemotos
            } else {
                OperacaoHistoricoGit::NormalNaoDestrutiva
            }
        }
        _ => OperacaoHistoricoGit::NormalNaoDestrutiva,
    }
}

/// Avaliador puro de proteção de histórico (`C5-23` / `ARQ-34`).
///
/// Sob `historico_protegido == true`, qualquer operação destrutiva de histórico é recusada com
/// **`403 versoes.historico_protegido`** para `membro`, `usuario`, `tipo_ator == servico` ou
/// `administrador` sem confirmação Nível 3 (`nivel3_ok == false`). Permite apenas quando
/// `papel == Administrador && tipo_ator == Pessoa && nivel3_ok`.
pub fn avaliar_operacao_historico(
    historico_protegido: bool,
    papel: PapelConta,
    tipo_ator: TipoAtor,
    nivel3_ok: bool,
    operacao: OperacaoHistoricoGit,
) -> Result<(), ErroC5> {
    if !historico_protegido || !operacao.eh_destrutiva() {
        return Ok(());
    }
    if papel == PapelConta::Administrador && tipo_ator == TipoAtor::Pessoa && nivel3_ok {
        return Ok(());
    }
    let motivo = if tipo_ator != TipoAtor::Pessoa {
        format!(
            "Operação '{}' bloqueada pela proteção de histórico (ARQ-34): requer ação humana de administrador com Nível 3.",
            operacao.rotulo()
        )
    } else if papel != PapelConta::Administrador {
        format!(
            "Operação '{}' bloqueada pela proteção de histórico (ARQ-34): área com membros restringe reescrita de histórico ao administrador.",
            operacao.rotulo()
        )
    } else {
        format!(
            "Operação '{}' bloqueada pela proteção de histórico (ARQ-34): administrador precisa de confirmação Nível 3 ativa.",
            operacao.rotulo()
        )
    };
    Err(
        ErroC5::proibido("versoes.historico_protegido", motivo).com_detalhes(json!({
            "operacao": operacao,
            "historico_protegido": true,
            "exige_nivel3": true,
        })),
    )
}

// =========================================================================
// 6. Sync GitHub `orq-envio` (C5-24)
// =========================================================================

/// Estratégia de integração com o remoto configurada na área (`C5-24.2.6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoIntegracaoSync {
    #[default]
    FfOnly,
    Rebase,
}

/// Configuração de sincronização remota (`orq-envio`) de uma área (`C5-24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSyncArea {
    pub habilitado: bool,
    #[serde(default)]
    pub pausado: bool,
    pub remoto_url: String,
    pub ramo: String,
    #[serde(default = "intervalo_sync_padrao")]
    pub intervalo_min: u32,
    #[serde(default)]
    pub modo_integracao: ModoIntegracaoSync,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cofre_ref: Option<String>,
}

const fn intervalo_sync_padrao() -> u32 {
    INTERVALO_SYNC_PADRAO_MIN
}

impl Default for ConfigSyncArea {
    fn default() -> Self {
        Self {
            habilitado: false,
            pausado: false,
            remoto_url: String::new(),
            ramo: "main".to_owned(),
            intervalo_min: INTERVALO_SYNC_PADRAO_MIN,
            modo_integracao: ModoIntegracaoSync::FfOnly,
            cofre_ref: None,
        }
    }
}

/// Valida um nome de ramo Git seguro (sem `..`, `~`, `^`, `:`, espaço, controle nem prefixo `-`).
pub fn validar_nome_ramo_git(ramo: &str) -> Result<String, ErroC5> {
    if ramo.is_empty() || ramo.len() > 128 {
        return Err(ErroC5::invalido(
            "versoes.ramo_invalido",
            "Nome de ramo deve ter entre 1 e 128 caracteres.",
        ));
    }
    if ramo.starts_with('-')
        || ramo.starts_with('/')
        || ramo.ends_with('/')
        || ramo.starts_with('.')
        || ramo.ends_with('.')
        || ramo.ends_with(".lock")
        || ramo.contains("..")
        || ramo.contains("//")
        || ramo.contains("@{")
        || ramo == "@"
        || contem_anomalia_m73(ramo)
    {
        return Err(ErroC5::invalido(
            "versoes.ramo_invalido",
            "Nome de ramo contém sequência proibida pelo Git.",
        ));
    }
    for ch in ramo.chars() {
        let cp = ch as u32;
        if cp <= 0x20 || cp == 0x7F || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\') {
            return Err(ErroC5::invalido(
                "versoes.ramo_invalido",
                "Nome de ramo contém caractere proibido (espaço, controle ou metacaractere Git).",
            ));
        }
    }
    for seg in ramo.split('/') {
        if seg.is_empty() || seg.starts_with('.') || seg.ends_with(".lock") {
            return Err(ErroC5::invalido(
                "versoes.ramo_invalido",
                "Segmento de ramo inválido.",
            ));
        }
    }
    Ok(ramo.to_owned())
}

/// Valida `ConfigSyncArea` conforme `C5-24` e `R12`.
pub fn validar_config_sync_area(cfg: &ConfigSyncArea) -> Result<ConfigSyncArea, ErroC5> {
    if !(INTERVALO_SYNC_MIN..=INTERVALO_SYNC_MAX).contains(&cfg.intervalo_min) {
        return Err(ErroC5::invalido(
            "versoes.intervalo_invalido",
            format!(
                "intervalo_min deve estar entre {INTERVALO_SYNC_MIN} e {INTERVALO_SYNC_MAX} minutos."
            ),
        ));
    }
    let ramo = validar_nome_ramo_git(&cfg.ramo)?;
    let url_trim = cfg.remoto_url.trim();
    let remoto_url = if url_trim.is_empty() {
        if cfg.habilitado {
            return Err(ErroC5::invalido(
                "versoes.remoto_url_obrigatoria",
                "remoto_url é obrigatória quando o sync está habilitado.",
            ));
        }
        String::new()
    } else {
        validar_url_https_r12(url_trim, true, "versoes.remoto_url_invalida")?
    };

    let cofre_ref_validada = match &cfg.cofre_ref {
        Some(cofre_ref) => {
            let cr = cofre_ref.trim();
            let resto_esquema = cr
                .strip_prefix("cofre://")
                .or_else(|| cr.strip_prefix("pass://"))
                .or_else(|| cr.strip_prefix("op://"));
            let esquema_valido = resto_esquema.is_some_and(|r| !r.is_empty());
            if !esquema_valido
                || cr.len() > 256
                || cr.chars().any(char::is_whitespace)
                || contem_anomalia_m73(cr)
            {
                return Err(ErroC5::invalido(
                    "versoes.cofre_ref_invalida",
                    "Referência de cofre deve usar prefixo 'cofre://', 'pass://' ou 'op://' válido.",
                ));
            }
            Some(cr.to_owned())
        }
        None => None,
    };

    Ok(ConfigSyncArea {
        habilitado: cfg.habilitado,
        pausado: cfg.pausado,
        remoto_url,
        ramo,
        intervalo_min: cfg.intervalo_min,
        modo_integracao: cfg.modo_integracao,
        cofre_ref: cofre_ref_validada,
    })
}

/// Entrada de arquivo modificado para o filtro de estabilidade de `2 min` (`C5-24.2.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoModificadoSync {
    pub caminho: String,
    /// Instante da última modificação (`mtime`) em segundos Unix.
    pub mtime_s: i64,
}

/// Separação entre arquivos estáveis (`>= 120 s`) e arquivos recentes aguardando a próxima rodada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoFiltroEstabilidade {
    pub elegiveis: Vec<String>,
    pub aguardando_estabilidade: Vec<String>,
}

/// Filtra arquivos não commitados cujo `mtime` seja `>= 120 s` (`2 min`) anterior ao início da
/// rodada `orq-envio` (`C5-24.2.2`).
pub fn filtrar_estaveis_para_sync(
    arquivos: &[ArquivoModificadoSync],
    inicio_rodada_s: i64,
) -> ResultadoFiltroEstabilidade {
    let mut elegiveis = Vec::new();
    let mut aguardando_estabilidade = Vec::new();
    for arq in arquivos {
        let idade_s = inicio_rodada_s.saturating_sub(arq.mtime_s);
        if idade_s >= ESTABILIDADE_SYNC_SEGUNDOS {
            elegiveis.push(arq.caminho.clone());
        } else {
            aguardando_estabilidade.push(arq.caminho.clone());
        }
    }
    elegiveis.sort();
    aguardando_estabilidade.sort();
    ResultadoFiltroEstabilidade {
        elegiveis,
        aguardando_estabilidade,
    }
}

/// Aplica o limite de taxa de `1` disparo manual a cada `15 s` por área (`C5-24.1`), retornando
/// `429 versoes.sync_limite_taxa` com `retry_after_s` quando excedido.
pub fn avaliar_rate_limit_sync(ultimo_disparo_s: Option<i64>, agora_s: i64) -> Result<(), ErroC5> {
    if let Some(ultimo) = ultimo_disparo_s {
        let decorrido = agora_s.saturating_sub(ultimo);
        if decorrido < INTERVALO_MIN_DISPARO_SYNC_S {
            let retry_after_s = if decorrido < 0 {
                INTERVALO_MIN_DISPARO_SYNC_S
            } else {
                INTERVALO_MIN_DISPARO_SYNC_S - decorrido
            };
            return Err(ErroC5::muitas_requisicoes(
                "versoes.sync_limite_taxa",
                format!(
                    "Aguarde {retry_after_s} s antes de disparar nova sincronização manual nesta área."
                ),
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }
    }
    Ok(())
}

/// Estado do repositório na checagem de pré-condições de `orq-envio` (`C5-24.2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoSync {
    Inativo,
    Ok,
    Rodando,
    Pausado,
    PausadoErro,
    Travado,
}

/// Diagnóstico de estados intermediários Git em `.git/` (`C5-24.2.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticoEstadoGit {
    pub estado: EstadoSync,
    pub marcadores_encontrados: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
    pub nada_perdido: bool,
}

/// Detecta estados Git intermediários travados (`MERGE_HEAD`, `rebase-merge`, `rebase-apply`,
/// `CHERRY_PICK_HEAD`, `BISECT_LOG`) a partir dos nomes presentes em `.git/` (`C5-24.2.1`).
pub fn detectar_estado_git_intermediario(entradas_dot_git: &[String]) -> DiagnosticoEstadoGit {
    let mut encontrados = BTreeSet::new();
    for ent in entradas_dot_git {
        let nome = ent.trim().trim_end_matches('/');
        if MARCADORES_ESTADO_GIT_TRAVADO.contains(&nome) {
            encontrados.insert(nome.to_owned());
        }
    }
    if encontrados.is_empty() {
        DiagnosticoEstadoGit {
            estado: EstadoSync::Ok,
            marcadores_encontrados: Vec::new(),
            motivo: None,
            nada_perdido: true,
        }
    } else {
        let lista: Vec<String> = encontrados.into_iter().collect();
        let motivo = format!(
            "Repositório em estado intermediário ({}); sincronização interrompida sem alterar arquivos em disco.",
            lista.join(", ")
        );
        DiagnosticoEstadoGit {
            estado: EstadoSync::Travado,
            marcadores_encontrados: lista,
            motivo: Some(motivo),
            nada_perdido: true,
        }
    }
}

/// Inspeciona diretamente um diretório `.git` em disco (via `symlink_metadata`, sem seguir symlinks)
/// para detectar marcadores de estado intermediário travado (`C5-24.2.1`).
pub fn inspecionar_estado_git_em_disco(dir_git: &Path) -> Result<DiagnosticoEstadoGit, ErroC5> {
    let mut presentes = Vec::new();
    for marcador in MARCADORES_ESTADO_GIT_TRAVADO {
        let caminho = dir_git.join(marcador);
        match fs::symlink_metadata(&caminho) {
            Ok(_) => presentes.push(marcador.to_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ErroC5::interno(
                    "versoes.erro_inspecao_git",
                    format!("Falha ao inspecionar {marcador} em .git: {e}"),
                ));
            }
        }
    }
    Ok(detectar_estado_git_intermediario(&presentes))
}

/// Deduplicação de avisos periódicos de erro por `(area, motivo)` (`C5-24.2.3`).
pub fn deve_emitir_aviso_sync_deduplicado(
    ultimo_motivo_avisado: Option<&str>,
    motivo_atual: &str,
) -> bool {
    ultimo_motivo_avisado != Some(motivo_atual)
}
