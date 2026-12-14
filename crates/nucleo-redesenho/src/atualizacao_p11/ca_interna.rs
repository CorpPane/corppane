//! Política de CA interna Windows (`D7`, `CM-39.4`, `D-25`) e matriz de decisão `SAC`
//! (`VerifiedAndReputablePolicyState`) com parser X.509 isolado atrás de trait puro (`D1-A`).

use std::fs;
use std::path::{Component, Path, PathBuf};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};

use super::eh_hex_exato;

pub const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
pub const OID_EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
pub const OID_EKU_ANY: &str = "2.5.29.37.0";
pub const STORE_RAIZ_WINDOWS_PERMITIDO: &str = r"CurrentUser\Root";

/// Estado do Smart App Control no Windows 11 (`VerifiedAndReputablePolicyState`, `D7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i64)]
pub enum EstadoSacWindows {
    Desligado = 0,
    Avaliacao = 1,
    Ligado = 2,
}

impl EstadoSacWindows {
    pub fn de_codigo_registro(codigo: i64) -> Result<Self, Recusa> {
        match codigo {
            0 => Ok(Self::Desligado),
            1 => Ok(Self::Avaliacao),
            2 => Ok(Self::Ligado),
            _ => Err(Recusa::entrada_invalida(
                "instalacao.sac_estado_invalido: esperado 0, 1 ou 2",
            )),
        }
    }

    pub const fn codigo(self) -> i64 {
        self as i64
    }
}

/// Metadados extraídos de um certificado X.509 de assinatura interna (`D7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosCertificadoX509 {
    pub subject: String,
    pub serial_hex: String,
    pub valido_de_unix_s: i64,
    pub valido_ate_unix_s: i64,
    pub eku_oids: Vec<String>,
    pub eh_ca: bool,
}

/// Trait puro para abstrair `x509-parser` (conectado na promoção `D1-WIRE`).
pub trait ParserCertificadoX509: Send + Sync {
    fn parsear_der(&self, der: &[u8]) -> Result<MetadadosCertificadoX509, Recusa>;
}

/// Valida o certificado de CA interna / folha de assinatura Windows (`D7`):
/// - validade temporal vigente em `agora_s`;
/// - `eku_oids` não vazio contendo **exclusivamente** `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`),
///   recusando expressamente `ServerAuth` (`1.3.6.1.5.5.7.3.1`), `anyExtendedKeyUsage` (`2.5.29.37.0`),
///   EKU ausente ou qualquer OID adicional (`TC8-17`).
pub fn validar_certificado_ca_interna(
    cert: &MetadadosCertificadoX509,
    agora_s: i64,
) -> Result<(), Recusa> {
    if cert.valido_ate_unix_s <= cert.valido_de_unix_s {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: janela temporal do certificado X.509 inválida",
        ));
    }
    if agora_s < cert.valido_de_unix_s || agora_s > cert.valido_ate_unix_s {
        return Err(Recusa::nova(
            422,
            "atualizacao.manifesto_expirado: certificado de assinatura fora da validade",
        ));
    }
    if cert.eku_oids.is_empty() {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: certificado sem EKU explícito (CodeSigning obrigatório)",
        ));
    }
    for oid in &cert.eku_oids {
        let limpo = oid.trim();
        if limpo == OID_EKU_SERVER_AUTH {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: EKU ServerAuth (1.3.6.1.5.5.7.3.1) proibido na CA interna",
            ));
        }
        if limpo == OID_EKU_ANY {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: EKU anyExtendedKeyUsage (2.5.29.37.0) proibido na CA interna",
            ));
        }
        if limpo != OID_EKU_CODE_SIGNING {
            return Err(Recusa::nova(
                422,
                format!(
                    "atualizacao.assinatura_invalida: EKU não permitido na CA interna ({limpo}); somente 1.3.6.1.5.5.7.3.3"
                ),
            ));
        }
    }
    Ok(())
}

/// Valida um certificado DER usando o parser injetado e aplicando integralmente a política `D7`.
pub fn validar_certificado_ca_interna_der(
    der: &[u8],
    agora_s: i64,
    parser: &dyn ParserCertificadoX509,
) -> Result<MetadadosCertificadoX509, Recusa> {
    let meta = parser.parsear_der(der)?;
    validar_certificado_ca_interna(&meta, agora_s)?;
    Ok(meta)
}

fn normalizar_caminho_sem_traversal(bruto: &Path) -> Result<PathBuf, Recusa> {
    let mut saida = PathBuf::new();
    for comp in bruto.components() {
        match comp {
            Component::Prefix(p) => saida.push(p.as_os_str()),
            Component::RootDir => saida.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Recusa::proibido(
                    "instalacao.chave_privada_deve_ser_offline: segmento '..' proibido no caminho da chave",
                ));
            }
            Component::Normal(seg) => saida.push(seg),
        }
    }
    if saida.as_os_str().is_empty() {
        return Err(Recusa::entrada_invalida(
            "instalacao.chave_privada_caminho_invalido",
        ));
    }
    Ok(saida)
}

fn checar_regras_offline_no_caminho(caminho: &Path) -> Result<(), Recusa> {
    let texto = caminho.to_string_lossy();
    let norm = texto.replace('\\', "/").to_ascii_lowercase();

    // Recusa qualquer caminho sob diretórios operacionais da VPS (`/srv`, `/opt`, `/etc`, `/var/lib`),
    // além de qualquer componente `.secrets` ou `.git` (case-insensitive).
    let em_prefixo_vps = norm == "/srv"
        || norm.starts_with("/srv/")
        || norm == "/opt"
        || norm.starts_with("/opt/")
        || norm == "/etc"
        || norm.starts_with("/etc/")
        || norm == "/var/lib"
        || norm.starts_with("/var/lib/");

    let tem_componente_proibido = caminho.components().any(|c| match c {
        Component::Normal(seg) => {
            let s = seg.to_string_lossy().to_ascii_lowercase();
            s == ".secrets" || s == ".git"
        }
        _ => false,
    });

    if em_prefixo_vps || tem_componente_proibido {
        return Err(Recusa::proibido(
            "instalacao.chave_privada_deve_ser_offline: caminho em VPS, repositório ou pasta de segredos proibido",
        ));
    }

    // Verifica todos os ancestrais em busca de marcador `.git` (arquivo de worktree ou diretório).
    let mut cursor = caminho.parent();
    while let Some(dir) = cursor {
        if dir.join(".git").exists() {
            return Err(Recusa::proibido(
                "instalacao.chave_privada_deve_ser_offline: caminho reside dentro de um repositório git",
            ));
        }
        cursor = dir.parent();
    }
    Ok(())
}

/// Garante que a chave privada da CA interna/Minisign seja mantida estritamente offline (`#4`):
/// - resolve caminhos relativos contra `current_dir()`;
/// - rejeita `..`, colapsa `.` e `//`;
/// - rejeita symlinks no próprio caminho ou em qualquer ancestral existente e canonicaliza o ancestral mais profundo;
/// - proíbe caminhos em diretórios de VPS (`/srv`, `/opt`, `/etc`, `/var/lib`), `.secrets/`, `.git/` ou dentro de qualquer repo Git (`C8-06.2`, `C8-09`).
pub fn validar_caminho_chave_privada_offline(caminho: &Path) -> Result<(), Recusa> {
    let texto = caminho.to_string_lossy();
    if texto.is_empty() || texto.contains('\0') {
        return Err(Recusa::entrada_invalida(
            "instalacao.chave_privada_caminho_invalido",
        ));
    }

    // Rejeita `..` antes mesmo da junção com `current_dir()` para não permitir escape.
    if caminho
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(Recusa::proibido(
            "instalacao.chave_privada_deve_ser_offline: segmento '..' proibido no caminho da chave",
        ));
    }

    let absoluto_bruto = if caminho.is_absolute() {
        caminho.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|_| {
            Recusa::proibido(
                "instalacao.chave_privada_deve_ser_offline: não foi possível resolver diretório atual",
            )
        })?;
        cwd.join(caminho)
    };

    let normalizado = normalizar_caminho_sem_traversal(&absoluto_bruto)?;

    // Rejeita se o próprio caminho ou qualquer ancestral existente for symlink.
    let mut prefixo = PathBuf::new();
    for comp in normalizado.components() {
        prefixo.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&prefixo)
            && meta.file_type().is_symlink()
        {
            return Err(Recusa::proibido(
                "instalacao.chave_privada_deve_ser_offline: symlink proibido no caminho ou ancestral da chave",
            ));
        }
    }

    // Canonicaliza o ancestral existente mais profundo e recompõe o sufixo para checagem completa.
    let mut sufixo_inexistente: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor_canon: Option<&Path> = Some(normalizado.as_path());
    let mut resolvido_canon = normalizado.clone();
    while let Some(p) = cursor_canon {
        if let Ok(canon) = fs::canonicalize(p) {
            let mut recomposto = canon;
            for seg in sufixo_inexistente.into_iter().rev() {
                recomposto.push(seg);
            }
            resolvido_canon = recomposto;
            break;
        }
        if let Some(nome) = p.file_name() {
            sufixo_inexistente.push(nome.to_os_string());
        }
        cursor_canon = p.parent();
    }

    checar_regras_offline_no_caminho(&normalizado)?;
    checar_regras_offline_no_caminho(&resolvido_canon)?;
    Ok(())
}

/// Valida que o repositório de confiança da raiz interna no Windows seja exclusivamente `CurrentUser\Root`
/// (jamais `LocalMachine\Root` — `D7`, `CM-39.4`, `D-25`).
pub fn validar_store_raiz_windows(store: &str) -> Result<(), Recusa> {
    if !store
        .trim()
        .eq_ignore_ascii_case(STORE_RAIZ_WINDOWS_PERMITIDO)
    {
        return Err(Recusa::proibido(
            "instalacao.store_raiz_proibido: CA interna permitida exclusivamente em CurrentUser\\Root",
        ));
    }
    Ok(())
}

/// Modo operacional decidido pela matriz `SAC` (`D7`, `C8-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaAssinaturaWindows {
    MinisignObrigatorioComCaInternaOpcional {
        ca_interna_ativa: bool,
        ca_interna_eku_validado: bool,
    },
    MinisignMaisAuthenticodePublicTrustRfc3161 {
        authenticode_thumbprint_sha256: String,
    },
}

/// Decide e valida a exigência de assinatura no Windows conforme `VerifiedAndReputablePolicyState`:
/// - `SAC == 0`: Minisign obrigatório + CA interna opcional (se ativa, exige EKU validado e `CurrentUser\Root`);
/// - `SAC != 0` (`1` ou `2`): exige `authenticode_thumbprint_sha256` (64 hex) Public Trust + carimbo RFC 3161.
pub fn decidir_politica_assinatura_windows(
    sac: EstadoSacWindows,
    ca_interna_ativa: bool,
    ca_interna_cert: Option<&MetadadosCertificadoX509>,
    store_windows: Option<&str>,
    authenticode_thumbprint_sha256: Option<&str>,
    rfc3161_valido: bool,
    agora_s: i64,
) -> Result<PoliticaAssinaturaWindows, Recusa> {
    match sac {
        EstadoSacWindows::Desligado => {
            if ca_interna_ativa {
                let cert = ca_interna_cert.ok_or_else(|| {
                    Recusa::nova(
                        422,
                        "atualizacao.assinatura_invalida: ca_interna_ativa exige certificado X.509 validado",
                    )
                })?;
                validar_certificado_ca_interna(cert, agora_s)?;
                let store = store_windows.ok_or_else(|| {
                    Recusa::proibido(
                        "instalacao.store_raiz_proibido: store Windows obrigatório quando ca_interna_ativa = 1",
                    )
                })?;
                validar_store_raiz_windows(store)?;
                Ok(
                    PoliticaAssinaturaWindows::MinisignObrigatorioComCaInternaOpcional {
                        ca_interna_ativa: true,
                        ca_interna_eku_validado: true,
                    },
                )
            } else {
                Ok(
                    PoliticaAssinaturaWindows::MinisignObrigatorioComCaInternaOpcional {
                        ca_interna_ativa: false,
                        ca_interna_eku_validado: false,
                    },
                )
            }
        }
        EstadoSacWindows::Avaliacao | EstadoSacWindows::Ligado => {
            let thumb = authenticode_thumbprint_sha256.ok_or_else(|| {
                Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: SAC != 0 exige Authenticode Public Trust (authenticode_thumbprint_sha256)",
                )
            })?;
            if !eh_hex_exato(thumb, 64, true) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: authenticode_thumbprint_sha256 inválido",
                ));
            }
            if !rfc3161_valido {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: SAC != 0 exige carimbo de tempo RFC 3161 válido",
                ));
            }
            Ok(
                PoliticaAssinaturaWindows::MinisignMaisAuthenticodePublicTrustRfc3161 {
                    authenticode_thumbprint_sha256: thumb.to_owned(),
                },
            )
        }
    }
}
