#![forbid(unsafe_code)]
//! Guarda de integridade pré-`spawn` para CLIs pinadas (`C12-03.2`, `C8-21.3`, `TC12-02`).
//!
//! Antes de qualquer `spawn` de um executável pinado (registrado em
//! `<dados>/clis_instaladas.json` ou com `sha256` declarado), abre o arquivo
//! com `O_NOFOLLOW`, confere que é arquivo regular com permissão somente leitura
//! (sem bits de escrita `0o222` nem SUID/SGID `0o6000`) e valida o `SHA-256`
//! lido do próprio descritor aberto.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Nome canônico do manifesto local de CLIs instaladas sob `Pastas::dados`.
pub const ARQUIVO_CLIS_INSTALADAS: &str = "clis_instaladas.json";

/// Entrada de uma CLI instalada no manifesto local (`C8-21.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroCliInstalada {
    #[serde(default)]
    pub cli_id: String,
    #[serde(default)]
    pub caminho: Option<PathBuf>,
    pub sha256: String,
    #[serde(default)]
    pub versao: Option<String>,
}

/// Erro fechado de integridade pré-execução (mapeado no motor para `cli.integridade_violada`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroIntegridade {
    pub motivo: &'static str,
    pub detalhe: String,
}

impl std::fmt::Display for ErroIntegridade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.motivo, self.detalhe)
    }
}

impl std::error::Error for ErroIntegridade {}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FormatoManifesto {
    Mapa(BTreeMap<String, RegistroCliInstalada>),
    Lista(Vec<RegistroCliInstalada>),
    ObjetoClis { clis: Vec<RegistroCliInstalada> },
}

/// Carrega `<dados>/clis_instaladas.json` e busca o registro do `cli_id`.
///
/// - Arquivo ausente → `Ok(None)` (nenhum registro pinado neste diretório);
/// - Arquivo existente porém ilegível ou malformado → `Err(ErroIntegridade)` (fail-closed).
pub fn buscar_registro_pinado(
    dados_dir: &Path,
    cli_id: &str,
) -> Result<Option<RegistroCliInstalada>, ErroIntegridade> {
    let arq = dados_dir.join(ARQUIVO_CLIS_INSTALADAS);
    let meta = match std::fs::symlink_metadata(&arq) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ErroIntegridade {
                motivo: "manifesto_ilegivel",
                detalhe: format!("falha ao inspecionar {}: {e}", arq.display()),
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ErroIntegridade {
            motivo: "manifesto_invalido",
            detalhe: format!("{} não é arquivo regular", arq.display()),
        });
    }
    let f = abrir_sem_seguir(&arq).map_err(|e| ErroIntegridade {
        motivo: "manifesto_ilegivel",
        detalhe: format!("falha ao abrir {}: {e}", arq.display()),
    })?;
    let mut texto = String::new();
    let limite = 2 * 1024 * 1024u64;
    f.take(limite + 1)
        .read_to_string(&mut texto)
        .map_err(|e| ErroIntegridade {
            motivo: "manifesto_ilegivel",
            detalhe: format!("falha ao ler {}: {e}", arq.display()),
        })?;
    if texto.len() as u64 > limite {
        return Err(ErroIntegridade {
            motivo: "manifesto_invalido",
            detalhe: "manifesto clis_instaladas.json excede o limite de tamanho".into(),
        });
    }
    let parsed: FormatoManifesto = serde_json::from_str(&texto).map_err(|e| ErroIntegridade {
        motivo: "manifesto_invalido",
        detalhe: format!("manifesto clis_instaladas.json corrompido: {e}"),
    })?;

    let achado = match parsed {
        FormatoManifesto::Mapa(mut mapa) => mapa.remove(cli_id).map(|mut r| {
            if r.cli_id.is_empty() {
                r.cli_id = cli_id.to_owned();
            }
            r
        }),
        FormatoManifesto::Lista(lista) | FormatoManifesto::ObjetoClis { clis: lista } => {
            lista.into_iter().find(|r| r.cli_id == cli_id)
        }
    };
    Ok(achado)
}

/// Verifica a integridade de um executável contra `sha256_esperado` (64 hex)
/// e opcionalmente `caminho_esperado` antes do `spawn`.
pub fn verificar_executavel_pinado(
    exe: &Path,
    sha256_esperado: &str,
    caminho_esperado: Option<&Path>,
) -> Result<(), ErroIntegridade> {
    let esperado = normalizar_sha256(sha256_esperado).ok_or_else(|| ErroIntegridade {
        motivo: "hash_esperado_invalido",
        detalhe: "SHA-256 esperado não possui 64 dígitos hexadecimais".into(),
    })?;

    if let Some(cam) = caminho_esperado
        && exe != cam
    {
        return Err(ErroIntegridade {
            motivo: "caminho_divergente",
            detalhe: format!(
                "executável {} difere do caminho pinado {}",
                exe.display(),
                cam.display()
            ),
        });
    }

    let arquivo = abrir_sem_seguir(exe).map_err(|e| ErroIntegridade {
        motivo: "abertura_recusada",
        detalhe: format!(
            "não foi possível abrir {} com O_NOFOLLOW: {e}",
            exe.display()
        ),
    })?;

    let meta = arquivo.metadata().map_err(|e| ErroIntegridade {
        motivo: "metadados_ilegivel",
        detalhe: format!("falha ao ler metadados de {}: {e}", exe.display()),
    })?;
    if !meta.is_file() {
        return Err(ErroIntegridade {
            motivo: "nao_e_arquivo",
            detalhe: format!("{} não é arquivo regular", exe.display()),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o6000 != 0 {
            return Err(ErroIntegridade {
                motivo: "permissao_insegura",
                detalhe: format!("{} possui bit SUID/SGID (modo {:04o})", exe.display(), mode),
            });
        }
        if mode & 0o222 != 0 {
            return Err(ErroIntegridade {
                motivo: "permissao_insegura",
                detalhe: format!(
                    "{} permite escrita (modo {:04o}; esperado somente leitura, ex. 0555)",
                    exe.display(),
                    mode
                ),
            });
        }
        if mode & 0o111 == 0 {
            return Err(ErroIntegridade {
                motivo: "permissao_insegura",
                detalhe: format!(
                    "{} não possui permissão de execução (modo {:04o})",
                    exe.display(),
                    mode
                ),
            });
        }
    }

    let calculado = calcular_sha256_arquivo(arquivo).map_err(|e| ErroIntegridade {
        motivo: "leitura_falhou",
        detalhe: format!("falha ao ler {} para SHA-256: {e}", exe.display()),
    })?;

    if !igual_tempo_constante(calculado.as_bytes(), esperado.as_bytes()) {
        return Err(ErroIntegridade {
            motivo: "sha256_divergente",
            detalhe: format!(
                "SHA-256 de {} não confere com o registro pinado",
                exe.display()
            ),
        });
    }

    Ok(())
}

/// Verifica integridade consultando primeiro `<dados>/clis_instaladas.json` e,
/// se ausente, um `sha256_tabela` opcional vindo da entrada da tabela.
pub fn verificar_antes_de_subir(
    dados_dir: &Path,
    cli_id: &str,
    exe: &Path,
    sha256_tabela: Option<&str>,
) -> Result<(), ErroIntegridade> {
    if let Some(reg) = buscar_registro_pinado(dados_dir, cli_id)? {
        return verificar_executavel_pinado(exe, &reg.sha256, reg.caminho.as_deref());
    }
    if let Some(hash) = sha256_tabela {
        return verificar_executavel_pinado(exe, hash, None);
    }
    Ok(())
}

/// Calcula o SHA-256 hexadecimal em minúsculas de um arquivo regular (sem seguir symlink).
pub fn sha256_arquivo_hex(caminho: &Path) -> std::io::Result<String> {
    let f = abrir_sem_seguir(caminho)?;
    calcular_sha256_arquivo(f)
}

fn abrir_sem_seguir(caminho: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    opts.open(caminho)
}

fn calcular_sha256_arquivo(arquivo: File) -> std::io::Result<String> {
    let mut leitor = BufReader::new(arquivo);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = leitor.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn normalizar_sha256(s: &str) -> Option<String> {
    let limpo = s.trim();
    if limpo.len() != 64 || !limpo.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(limpo.to_ascii_lowercase())
}

fn igual_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn valida_binario_0555_e_rejeita_adulteracao_permissao_e_symlink() {
        let tmp = std::env::temp_dir().join(format!("mpi-integ-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let bin = tmp.join("cli-falsa");
        std::fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        let hash = sha256_arquivo_hex(&bin).unwrap();
        assert!(verificar_executavel_pinado(&bin, &hash, Some(&bin)).is_ok());

        let outro = tmp.join("cli-outra");
        let err_cam = verificar_executavel_pinado(&bin, &hash, Some(&outro)).unwrap_err();
        assert_eq!(err_cam.motivo, "caminho_divergente");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Permissão frouxa (gravável 0o755) falha antes de qualquer spawn.
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let err = verificar_executavel_pinado(&bin, &hash, None).unwrap_err();
            assert_eq!(err.motivo, "permissao_insegura");

            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Adulterar 1 byte (e voltar para 0o555 no Unix) falha por SHA-256.
        std::fs::write(&bin, b"#!/bin/sh\necho oK\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let err = verificar_executavel_pinado(&bin, &hash, None).unwrap_err();
        assert_eq!(err.motivo, "sha256_divergente");

        #[cfg(unix)]
        {
            // Symlink é recusado por O_NOFOLLOW.
            let link = tmp.join("cli-link");
            std::os::unix::fs::symlink(&bin, &link).unwrap();
            let err = verificar_executavel_pinado(&link, &hash, None).unwrap_err();
            assert_eq!(err.motivo, "abertura_recusada");
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
