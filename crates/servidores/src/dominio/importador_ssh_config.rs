//! Importador seguro de `~/.ssh/config` e `config.d/<nome>.conf` (`C13-15`, `TC13-17` / Achados `#4`, `#8`, `#17`).
//!
//! - Allowlist estrita (`config` ou `config.d/<nome>.conf` com `<nome>` `1..=64` chars antes de `.conf`);
//! - Abertura segura em Unix com `O_NOFOLLOW | O_NONBLOCK` (`OpenOptionsExt::custom_flags`, 100% safe Rust),
//!   `fstat` (`is_file`) e checagem de `MetadataExt::uid()` contra o dono esperado (`uid_admin`);
//!   *(Nota `S2-WIRE`: promover abertura de `dirfd` para `rustix::fs::openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.)*
//! - Limites cumulativos: `<= 16` arquivos, `<= 256 KiB` e `Include` restrito a profundidade `<= 1`;
//! - Descarte saneado de `Match`, `ProxyCommand` arbitrário, `LocalCommand`, `RemoteCommand`, `PermitLocalCommand`,
//!   `StrictHostKeyChecking`, `UserKnownHostsFile`, `RemoteForward`, `DynamicForward`, `LocalForward`,
//!   `ForwardAgent`, `KnownHostsCommand`, `PKCS11Provider`, `SecurityKeyProvider`, `SendEnv`, `SetEnv`, `IdentityFile`,
//!   registrando **apenas** nome da diretiva + motivo + `sinais_texto` (`M-73`, zero valor bruto);
//! - `ProxyCommand` aceito exclusivamente nos 5 tokens exatos de `cloudflared` ou `/usr/local/bin/cloudflared`.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};

use super::modelo::{
    ModoTransporte, validar_host_sintaxe, validar_hostname_access, validar_porta,
    validar_usuario_remoto,
};
use super::redator::{SinalTextoM73, detectar_sinais_m73};

pub const MAX_ARQUIVOS_SSH_CONFIG: usize = 16;
pub const MAX_BYTES_SSH_CONFIG: usize = 256 * 1024;
pub const MAX_PROFUNDIDADE_INCLUDE: usize = 1;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const FLAGS_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x800;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const FLAGS_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x10000 | 0x800;
#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))
))]
const FLAGS_OPEN_NOFOLLOW_NONBLOCK: i32 = 0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaRascunhoSsh {
    pub apelido: String,
    pub host: String,
    pub porta: u16,
    pub usuario_remoto: String,
    pub transporte: ModoTransporte,
    pub bastion_apelido: Option<String>,
    pub hostname_access: Option<String>,
    pub sinais_texto: Vec<SinalTextoM73>,
}

/// Diretiva descartada pelo saneador: **NUNCA** expõe o valor bruto da linha (`C13-15.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiretivaDescartada {
    pub host_apelido: String,
    pub diretiva: String,
    pub motivo: String,
    pub sinais_texto: Vec<SinalTextoM73>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoImportacaoSshConfig {
    pub entradas: Vec<EntradaRascunhoSsh>,
    pub diretivas_descartadas: Vec<DiretivaDescartada>,
    pub ignorados: Vec<String>,
}

/// Valida `caminho_rel` contra a allowlist fechada (`config` ou `config.d/<nome>.conf` com `<nome>` `1..=64` chars) sem oráculo.
pub fn validar_caminho_rel_ssh_config(caminho_rel: &str) -> Result<&str, Recusa> {
    if caminho_rel == "config" {
        return Ok(caminho_rel);
    }
    if let Some(arquivo) = caminho_rel.strip_prefix("config.d/")
        && let Some(nome) = arquivo.strip_suffix(".conf")
        && (1..=64).contains(&nome.len())
        && !nome.starts_with('.')
        && !nome.contains('/')
        && !nome.contains('\\')
        && !nome.contains("..")
        && nome
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Ok(caminho_rel);
    }
    Err(Recusa::entrada_invalida(
        "servidor.importacao_caminho_invalido",
    ))
}

fn abrir_e_ler_seguro_na_base(
    dir_base_canon: &Path,
    caminho_rel: &str,
    uid_esperado: Option<u32>,
    bytes_acumulados: &mut usize,
) -> Result<String, Recusa> {
    validar_caminho_rel_ssh_config(caminho_rel)?;

    // Verifica cada componente intermediário sem seguir symlinks
    let mut cursor = dir_base_canon.to_path_buf();
    for comp in caminho_rel.split('/') {
        cursor.push(comp);
        let meta = fs::symlink_metadata(&cursor)
            .map_err(|_| Recusa::nao_encontrado("servidor.importacao_arquivo_nao_encontrado"))?;
        if meta.file_type().is_symlink() {
            return Err(Recusa::proibido("servidor.importacao_symlink_proibido"));
        }
    }

    let canon_arq = fs::canonicalize(&cursor)
        .map_err(|_| Recusa::proibido("servidor.importacao_caminho_invalido"))?;
    if !canon_arq.starts_with(dir_base_canon) {
        return Err(Recusa::proibido("servidor.importacao_symlink_proibido"));
    }

    // Abre a folha com O_NOFOLLOW | O_NONBLOCK (evita TOCTOU de symlink e travamento em FIFO — Achado #8)
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if FLAGS_OPEN_NOFOLLOW_NONBLOCK != 0 {
        opts.custom_flags(FLAGS_OPEN_NOFOLLOW_NONBLOCK);
    }
    let arquivo = opts.open(&cursor).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Recusa::nao_encontrado("servidor.importacao_arquivo_nao_encontrado")
        } else {
            Recusa::proibido("servidor.importacao_symlink_proibido")
        }
    })?;

    // fstat pós-abertura sobre o descritor aberto (S_ISREG + st_uid == uid_esperado)
    let fmeta = arquivo
        .metadata()
        .map_err(|_| Recusa::proibido("servidor.importacao_tipo_invalido"))?;
    if !fmeta.file_type().is_file() {
        return Err(Recusa::proibido("servidor.importacao_tipo_invalido"));
    }
    #[cfg(unix)]
    if let Some(uid_req) = uid_esperado
        && fmeta.uid() != uid_req
    {
        return Err(Recusa::proibido("servidor.importacao_dono_invalido"));
    }
    #[cfg(not(unix))]
    {
        let _ = uid_esperado;
    }

    let restante = MAX_BYTES_SSH_CONFIG.saturating_sub(*bytes_acumulados);
    let mut buf = Vec::new();
    let lidos = arquivo
        .take((restante as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Recusa::erro_interno("falha ao ler arquivo de configuração SSH"))?;

    if *bytes_acumulados + lidos > MAX_BYTES_SSH_CONFIG {
        return Err(Recusa::nova(413, "servidor.importacao_limite_excedido"));
    }
    *bytes_acumulados += lidos;

    let texto = String::from_utf8(buf)
        .map_err(|_| Recusa::entrada_invalida("arquivo de configuração SSH não é UTF-8 válido"))?;
    if texto.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err(Recusa::proibido("servidor.importacao_segredo_detectado"));
    }
    Ok(texto)
}

fn resolver_padroes_include(
    dir_base_canon: &Path,
    valor_include: &str,
) -> Result<Vec<String>, Recusa> {
    let mut arquivos = Vec::new();
    for padrao in valor_include.split_whitespace() {
        let p = padrao.trim_matches('"').trim_matches('\'');
        if p == "config.d/*.conf" {
            let dir_d = dir_base_canon.join("config.d");
            let Ok(meta_d) = fs::symlink_metadata(&dir_d) else {
                continue;
            };
            if meta_d.file_type().is_symlink() {
                return Err(Recusa::proibido("servidor.importacao_symlink_proibido"));
            }
            if !meta_d.file_type().is_dir() {
                continue;
            }
            let Ok(leitura) = fs::read_dir(&dir_d) else {
                continue;
            };
            let mut nomes = Vec::new();
            for item in leitura.flatten() {
                if let Some(nome) = item.file_name().to_str() {
                    let rel = format!("config.d/{nome}");
                    if validar_caminho_rel_ssh_config(&rel).is_ok() {
                        nomes.push(rel);
                    }
                }
            }
            nomes.sort();
            arquivos.extend(nomes);
        } else if validar_caminho_rel_ssh_config(p).is_ok() {
            arquivos.push(p.to_owned());
        }
    }
    Ok(arquivos)
}

#[derive(Debug, Clone)]
struct BlocoHostEmConstrucao {
    apelido: String,
    hostname: Option<String>,
    porta: u16,
    usuario: Option<String>,
    transporte: ModoTransporte,
    bastion_apelido: Option<String>,
    hostname_access: Option<String>,
}

fn criar_descartada(host_apelido: String, diretiva: &str, motivo: &str) -> DiretivaDescartada {
    let mut sinais_texto = detectar_sinais_m73(&host_apelido);
    sinais_texto.extend(detectar_sinais_m73(diretiva));
    DiretivaDescartada {
        host_apelido,
        diretiva: diretiva.to_owned(),
        motivo: motivo.to_owned(),
        sinais_texto,
    }
}

fn finalizar_bloco(bloco: BlocoHostEmConstrucao, resultado: &mut ResultadoImportacaoSshConfig) {
    let host = bloco.hostname.unwrap_or_else(|| bloco.apelido.clone());
    if validar_host_sintaxe(&host).is_err() || validar_porta(bloco.porta).is_err() {
        resultado.ignorados.push(bloco.apelido);
        return;
    }
    let usuario_remoto = bloco.usuario.unwrap_or_else(|| "root".to_owned());
    if validar_usuario_remoto(&usuario_remoto).is_err() {
        resultado.ignorados.push(bloco.apelido);
        return;
    }

    let hostname_access = if matches!(bloco.transporte, ModoTransporte::CloudflaredAccess) {
        let resolvido = match bloco.hostname_access.as_deref() {
            Some("%h") | None => host.clone(),
            Some(outro) => outro.to_owned(),
        };
        if validar_hostname_access(&resolvido).is_err() {
            resultado.diretivas_descartadas.push(criar_descartada(
                bloco.apelido.clone(),
                "ProxyCommand",
                "hostname_access_invalido",
            ));
            resultado.ignorados.push(bloco.apelido);
            return;
        }
        Some(resolvido)
    } else {
        None
    };

    let mut sinais_texto = detectar_sinais_m73(&bloco.apelido);
    sinais_texto.extend(detectar_sinais_m73(&host));
    sinais_texto.extend(detectar_sinais_m73(&usuario_remoto));

    resultado.entradas.push(EntradaRascunhoSsh {
        apelido: bloco.apelido,
        host,
        porta: bloco.porta,
        usuario_remoto,
        transporte: bloco.transporte,
        bastion_apelido: bloco.bastion_apelido,
        hostname_access,
        sinais_texto,
    });
}

/// Valida `ProxyCommand` no formato estrito de exatos 5 tokens (`C13-15.4`, Achado #17):
/// `[("cloudflared" | "/usr/local/bin/cloudflared"), "access", "ssh", "--hostname", <host_ou_%h>]`.
pub fn parsear_proxy_command_cloudflared_estrito(valor: &str) -> Option<String> {
    if valor.bytes().any(|b| {
        matches!(
            b,
            b';' | b'&'
                | b'|'
                | b'`'
                | b'$'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'\n'
                | b'\r'
                | b'\0'
                | b'\\'
                | b'"'
                | b'\''
        )
    }) {
        return None;
    }
    let tokens: Vec<&str> = valor.split_whitespace().collect();
    if tokens.len() != 5 {
        return None;
    }
    let bin_ok = matches!(tokens[0], "cloudflared" | "/usr/local/bin/cloudflared");
    if !bin_ok || tokens[1] != "access" || tokens[2] != "ssh" || tokens[3] != "--hostname" {
        return None;
    }
    let alvo = tokens[4];
    if alvo == "%h" || validar_hostname_access(alvo).is_ok() {
        Some(alvo.to_owned())
    } else {
        None
    }
}

fn dividir_chave_valor_ssh_config(linha: &str) -> Option<(&str, &str)> {
    let limpo = linha.trim();
    if limpo.is_empty() || limpo.starts_with('#') {
        return None;
    }
    let idx = limpo.find(|c: char| c.is_ascii_whitespace() || c == '=')?;
    let chave = limpo[..idx].trim();
    let resto = limpo[idx..].trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=');
    let valor = resto.trim();
    if chave.is_empty() {
        None
    } else {
        Some((chave, valor))
    }
}

#[allow(clippy::too_many_arguments)]
fn processar_conteudo_ssh_config(
    dir_base_canon: &Path,
    conteudo: &str,
    profundidade: usize,
    uid_esperado: Option<u32>,
    visitados: &mut HashSet<String>,
    arquivos_lidos: &mut usize,
    bytes_acumulados: &mut usize,
    resultado: &mut ResultadoImportacaoSshConfig,
) -> Result<(), Recusa> {
    let mut bloco_atual: Option<BlocoHostEmConstrucao> = None;
    let mut dentro_match = false;

    for linha in conteudo.lines() {
        let Some((chave, valor)) = dividir_chave_valor_ssh_config(linha) else {
            continue;
        };
        let chave_lower = chave.to_ascii_lowercase();

        if chave_lower == "match" {
            if let Some(b) = bloco_atual.take() {
                finalizar_bloco(b, resultado);
            }
            dentro_match = true;
            resultado.diretivas_descartadas.push(criar_descartada(
                "*".to_owned(),
                "Match",
                "bloco_match_nao_suportado",
            ));
            continue;
        }

        if chave_lower == "host" {
            dentro_match = false;
            if let Some(b) = bloco_atual.take() {
                finalizar_bloco(b, resultado);
            }
            let alvos: Vec<&str> = valor.split_whitespace().collect();
            if alvos.len() != 1
                || alvos[0].contains('*')
                || alvos[0].contains('?')
                || alvos[0].starts_with('!')
            {
                resultado.ignorados.push(valor.to_owned());
                continue;
            }
            bloco_atual = Some(BlocoHostEmConstrucao {
                apelido: alvos[0].to_owned(),
                hostname: None,
                porta: 22,
                usuario: None,
                transporte: ModoTransporte::Direto,
                bastion_apelido: None,
                hostname_access: None,
            });
            continue;
        }

        if dentro_match {
            continue;
        }

        let apelido_ref = bloco_atual
            .as_ref()
            .map(|b| b.apelido.clone())
            .unwrap_or_else(|| "*".to_owned());

        if chave_lower == "include" {
            // Limita Include estritamente a profundidade == 0 (C13-15.3 / Achado #8)
            if profundidade >= MAX_PROFUNDIDADE_INCLUDE {
                resultado.diretivas_descartadas.push(criar_descartada(
                    apelido_ref,
                    "Include",
                    "profundidade_include_excedida",
                ));
                continue;
            }
            let filhos = resolver_padroes_include(dir_base_canon, valor)?;
            for filho in filhos {
                if !visitados.insert(filho.clone()) {
                    continue;
                }
                if *arquivos_lidos >= MAX_ARQUIVOS_SSH_CONFIG {
                    return Err(Recusa::nova(413, "servidor.importacao_limite_excedido"));
                }
                *arquivos_lidos += 1;
                let texto_filho = abrir_e_ler_seguro_na_base(
                    dir_base_canon,
                    &filho,
                    uid_esperado,
                    bytes_acumulados,
                )?;
                processar_conteudo_ssh_config(
                    dir_base_canon,
                    &texto_filho,
                    profundidade + 1,
                    uid_esperado,
                    visitados,
                    arquivos_lidos,
                    bytes_acumulados,
                    resultado,
                )?;
            }
            continue;
        }

        match chave_lower.as_str() {
            "hostname" => {
                if let Some(ref mut b) = bloco_atual {
                    b.hostname = Some(valor.to_owned());
                }
            }
            "port" => {
                if let Some(ref mut b) = bloco_atual
                    && let Ok(p) = valor.parse::<u16>()
                {
                    b.porta = p;
                }
            }
            "user" => {
                if let Some(ref mut b) = bloco_atual {
                    b.usuario = Some(valor.to_owned());
                }
            }
            "proxyjump" => {
                if let Some(ref mut b) = bloco_atual {
                    if !valor.is_empty()
                        && !valor.starts_with('-')
                        && !valor.contains(',')
                        && !valor
                            .bytes()
                            .any(|c| c <= 0x20 || matches!(c, b';' | b'&' | b'|' | b'$' | b'`'))
                    {
                        b.transporte = ModoTransporte::ProxyJump;
                        b.bastion_apelido = Some(valor.to_owned());
                        b.hostname_access = None;
                    } else {
                        resultado.diretivas_descartadas.push(criar_descartada(
                            apelido_ref,
                            "ProxyJump",
                            "proxy_jump_invalido_ou_multiplo",
                        ));
                    }
                }
            }
            "proxycommand" => {
                if let Some(alvo_cf) = parsear_proxy_command_cloudflared_estrito(valor) {
                    if let Some(ref mut b) = bloco_atual {
                        b.transporte = ModoTransporte::CloudflaredAccess;
                        b.hostname_access = Some(alvo_cf);
                        b.bastion_apelido = None;
                    }
                } else {
                    resultado.diretivas_descartadas.push(criar_descartada(
                        apelido_ref,
                        "ProxyCommand",
                        "proxy_command_arbitrario_proibido",
                    ));
                }
            }
            "localcommand"
            | "remotecommand"
            | "permitlocalcommand"
            | "stricthostkeychecking"
            | "userknownhostsfile"
            | "remoteforward"
            | "dynamicforward"
            | "localforward"
            | "forwardagent"
            | "knownhostscommand"
            | "pkcs11provider"
            | "securitykeyprovider"
            | "sendenv"
            | "setenv" => {
                resultado.diretivas_descartadas.push(criar_descartada(
                    apelido_ref,
                    chave,
                    "diretiva_perigosa_descartada",
                ));
            }
            "identityfile" => {
                resultado.diretivas_descartadas.push(criar_descartada(
                    apelido_ref,
                    "IdentityFile",
                    "chave_nao_importada_automaticamente",
                ));
            }
            _ => {}
        }
    }

    if let Some(b) = bloco_atual {
        finalizar_bloco(b, resultado);
    }
    Ok(())
}

/// Lê e sanea `~/.ssh/config` (ou `config.d/<nome>.conf`) exigindo `st_uid` igual ao dono de `dir_ssh`.
pub fn importar_ssh_config_de_diretorio(
    dir_ssh: &Path,
    caminho_rel: &str,
) -> Result<ResultadoImportacaoSshConfig, Recusa> {
    importar_ssh_config_de_diretorio_com_uid(dir_ssh, caminho_rel, None)
}

/// Lê e sanea `~/.ssh/config` validando `st_uid == uid_esperado` (quando informado; caso `None`,
/// valida que todos os arquivos pertencem ao mesmo UID dono de `dir_ssh` — `C13-15.3`, Achado #8).
pub fn importar_ssh_config_de_diretorio_com_uid(
    dir_ssh: &Path,
    caminho_rel: &str,
    uid_esperado: Option<u32>,
) -> Result<ResultadoImportacaoSshConfig, Recusa> {
    validar_caminho_rel_ssh_config(caminho_rel)?;

    let meta_base = fs::symlink_metadata(dir_ssh)
        .map_err(|_| Recusa::nao_encontrado("servidor.importacao_diretorio_ausente"))?;
    if meta_base.file_type().is_symlink() || !meta_base.file_type().is_dir() {
        return Err(Recusa::proibido("servidor.importacao_symlink_proibido"));
    }

    #[cfg(unix)]
    let uid_validado = {
        let dono_dir = meta_base.uid();
        if let Some(req) = uid_esperado
            && dono_dir != req
        {
            return Err(Recusa::proibido("servidor.importacao_dono_invalido"));
        }
        Some(uid_esperado.unwrap_or(dono_dir))
    };
    #[cfg(not(unix))]
    let uid_validado = uid_esperado;

    let dir_base_canon: PathBuf = fs::canonicalize(dir_ssh)
        .map_err(|_| Recusa::nao_encontrado("servidor.importacao_diretorio_ausente"))?;

    let mut visitados = HashSet::new();
    visitados.insert(caminho_rel.to_owned());
    let mut arquivos_lidos = 1usize;
    let mut bytes_acumulados = 0usize;
    let mut resultado = ResultadoImportacaoSshConfig::default();

    let conteudo = abrir_e_ler_seguro_na_base(
        &dir_base_canon,
        caminho_rel,
        uid_validado,
        &mut bytes_acumulados,
    )?;
    processar_conteudo_ssh_config(
        &dir_base_canon,
        &conteudo,
        0,
        uid_validado,
        &mut visitados,
        &mut arquivos_lidos,
        &mut bytes_acumulados,
        &mut resultado,
    )?;

    Ok(resultado)
}
