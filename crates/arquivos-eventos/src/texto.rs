//! Utilitários puros em `std` para texto UTF-8 seguro, caminhos, percent-encoding e datas em UTC-3.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use nucleo_fundacao::recusa::Recusa;

/// Trunca uma string em no máximo `max_chars` escalares Unicode sem nunca fatiar no meio de um
/// ponto de código UTF-8. Quando trunca e `com_reticencias` é `true`, inclui `'…'` no limite.
pub fn cortar_chars(s: &str, max_chars: usize, com_reticencias: bool) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_owned();
    }
    if com_reticencias && max_chars > 1 {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    } else {
        s.chars().take(max_chars).collect()
    }
}

/// Remove acentos comuns (Latin-1, Latin Extended-A e marcas combinantes U+0300..=U+036F) e
/// converte para minúsculas ASCII/UTF-8 para busca insensível a acento e maiúscula.
pub fn sem_acento_minusculo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if ('\u{0300}'..='\u{036F}').contains(&c) {
            continue;
        }
        let mapped = match c {
            'Á' | 'À' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => {
                'a'
            }
            'É' | 'È' | 'Ê' | 'Ë' | 'é' | 'è' | 'ê' | 'ë' => 'e',
            'Í' | 'Ì' | 'Î' | 'Ï' | 'í' | 'ì' | 'î' | 'ï' => 'i',
            'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'ø' => {
                'o'
            }
            'Ú' | 'Ù' | 'Û' | 'Ü' | 'ú' | 'ù' | 'û' | 'ü' => 'u',
            'Ç' | 'ç' => 'c',
            'Ñ' | 'ñ' => 'n',
            'Ý' | 'Ÿ' | 'ý' | 'ÿ' => 'y',
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
                continue;
            }
        };
        out.push(mapped);
    }
    out
}

/// Detecta marcas combinantes NFD (ex.: nome copiado do macOS) para rejeição na varredura.
pub(crate) fn contem_combinante_nfd(s: &str) -> bool {
    s.chars().any(|c| ('\u{0300}'..='\u{036F}').contains(&c))
}

/// Codificação RFC 5987 (compatível com `encodeURIComponent` + escape de `'()*`).
pub(crate) fn codificar_rfc5987(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        let seguro = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~');
        if seguro {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Nome ASCII sanitizado para o parâmetro `filename="..."` de `Content-Disposition`.
pub(crate) fn nome_ascii_header(nome: &str) -> String {
    nome.chars()
        .map(|c| {
            let cp = c as u32;
            if (0x20..=0x7e).contains(&cp) && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Hexadecimal minúsculo para slices de bytes (ex.: SHA-256 ou bytes aleatórios).
pub fn bytes_para_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Gera `n` bytes aleatórios em hexadecimal minúsculo via entropia do SO (`getrandom`).
pub fn hex_aleatorio(n_bytes: usize) -> Result<String, Recusa> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("falha ao obter entropia do sistema: {e}")))?;
    Ok(bytes_para_hex(&buf))
}

/// Converte um timestamp Unix em ms para `(ano, mes, dia)` no fuso `offset_horas` (ex.: `0` para
/// UTC ou `-3` para `America/Sao_Paulo`), usando algoritmo civil de Howard Hinnant.
pub(crate) fn data_civil_ms(ms: i64, offset_horas: i64) -> (i32, u8, u8) {
    let deslocado = ms.saturating_add(offset_horas * 3_600_000);
    let dias = deslocado.div_euclid(86_400_000);
    let z = dias + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = y + if m <= 2 { 1 } else { 0 };
    (ano as i32, m as u8, d as u8)
}

/// Converte `YYYY-MM-DD` estrito em timestamp Unix UTC (00:00:00Z em ms).
pub(crate) fn parsear_dia_iso_utc_ms(dia: &str) -> Option<i64> {
    let b = dia.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let ano: i64 = dia.get(0..4)?.parse().ok()?;
    let mes: u32 = dia.get(5..7)?.parse().ok()?;
    let d: u32 = dia.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&mes) || !(1..=31).contains(&d) {
        return None;
    }
    let y = ano - if mes <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = mes as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let dias = era * 146_097 + (doe as i64) - 719_468;
    Some(dias * 86_400_000)
}

/// Formata `YYYY-MM-DD` em UTC a partir de `ms`.
pub fn dia_iso_utc(ms: i64) -> String {
    let (a, m, d) = data_civil_ms(ms, 0);
    format!("{a:04}-{m:02}-{d:02}")
}

/// Formata `YYYY-MM-DDTHH:MM:SS.mmmZ` em UTC a partir de `ms` Unix (compatível com `Date.toISOString`).
pub fn iso_utc_ms(ms: i64) -> String {
    let (a, m, d) = data_civil_ms(ms, 0);
    let no_dia = ms.rem_euclid(86_400_000);
    let h = no_dia / 3_600_000;
    let min = (no_dia % 3_600_000) / 60_000;
    let s = (no_dia % 60_000) / 1_000;
    let mili = no_dia % 1_000;
    format!("{a:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{mili:03}Z")
}

/// Formata `YYYYMMDD` em Brasília (`UTC-3`).
pub(crate) fn dia_compacto_br(ms: i64) -> String {
    let (a, m, d) = data_civil_ms(ms, -3);
    format!("{a:04}{m:02}{d:02}")
}

/// Formata `DD/MM/YYYY` em Brasília (`UTC-3`).
pub(crate) fn data_br(ms: i64) -> String {
    let (a, m, d) = data_civil_ms(ms, -3);
    format!("{d:02}/{m:02}/{a:04}")
}

/// Aplica permissão Unix explícita propagando erro (no-op em sistemas não-Unix).
pub fn definir_permissao(caminho: &Path, modo: u32) -> Result<(), Recusa> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(caminho, fs::Permissions::from_mode(modo)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao ajustar permissão {:o} em {}: {e}",
                modo,
                caminho.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (caminho, modo);
    }
    Ok(())
}

/// Valida nome de usuário Linux como segmento único seguro (`^[a-z0-9][a-z0-9._-]{0,63}$`),
/// rejeitando `.`, `..`, nomes começados em `.` (como `.cache-mp3`), `/`, `\`, `\0` e caminhos absolutos.
pub fn usuario_seguro(u: &str) -> bool {
    let b = u.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let primeiro_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    primeiro_ok
        && b[1..].iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// Cria diretório sob uma `raiz` já existente, validando componente a componente sem seguir
/// symlinks intermediários nem `..`, aplicando `modo` (ex.: `0o750`) em cada diretório criado/existente.
pub fn garantir_dir_sob_raiz(raiz: &Path, rel: &Path, modo: u32) -> Result<(), Recusa> {
    let meta_raiz = fs::symlink_metadata(raiz)
        .map_err(|e| Recusa::erro_interno(format!("raiz indisponível {}: {e}", raiz.display())))?;
    if meta_raiz.file_type().is_symlink() || !meta_raiz.is_dir() {
        return Err(Recusa::entrada_invalida(format!(
            "diretório raiz recusado (symlink ou não-diretório): {}",
            raiz.display()
        )));
    }
    let mut cur = raiz.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(Recusa::entrada_invalida(format!(
                                "diretório recusado (symlink ou não-diretório): {}",
                                cur.display()
                            )));
                        }
                        definir_permissao(&cur, modo)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(err) => {
                                return Err(Recusa::erro_interno(format!(
                                    "falha ao criar diretório {}: {err}",
                                    cur.display()
                                )));
                            }
                        }
                        let meta = fs::symlink_metadata(&cur).map_err(|err| {
                            Recusa::erro_interno(format!(
                                "falha ao inspecionar diretório {}: {err}",
                                cur.display()
                            ))
                        })?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(Recusa::entrada_invalida(format!(
                                "diretório recusado após criação: {}",
                                cur.display()
                            )));
                        }
                        definir_permissao(&cur, modo)?;
                    }
                    Err(e) => {
                        return Err(Recusa::erro_interno(format!(
                            "falha ao inspecionar diretório {}: {e}",
                            cur.display()
                        )));
                    }
                }
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(Recusa::entrada_invalida(format!(
                    "caminho relativo inválido para diretório: {}",
                    rel.display()
                )));
            }
        }
    }
    Ok(())
}

/// Cria diretório caminhando componente a componente, recusando qualquer symlink intermediário ou
/// final e `..`, aplicando `modo` (ex.: `0o750`) em cada diretório criado e no alvo final.
pub fn garantir_dir_seguro(dir: &Path, modo: u32) -> Result<(), Recusa> {
    let mut cur = std::path::PathBuf::new();
    for comp in dir.components() {
        match comp {
            std::path::Component::Prefix(p) => cur.push(p.as_os_str()),
            std::path::Component::RootDir => cur.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(Recusa::entrada_invalida(format!(
                    "caminho de diretório não pode conter '..': {}",
                    dir.display()
                )));
            }
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(Recusa::entrada_invalida(format!(
                                "diretório recusado (symlink ou não-diretório): {}",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(err) => {
                                return Err(Recusa::erro_interno(format!(
                                    "falha ao criar diretório {}: {err}",
                                    cur.display()
                                )));
                            }
                        }
                        let meta = fs::symlink_metadata(&cur).map_err(|err| {
                            Recusa::erro_interno(format!(
                                "falha ao inspecionar diretório {}: {err}",
                                cur.display()
                            ))
                        })?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(Recusa::entrada_invalida(format!(
                                "diretório recusado após criação: {}",
                                cur.display()
                            )));
                        }
                        definir_permissao(&cur, modo)?;
                    }
                    Err(e) => {
                        return Err(Recusa::erro_interno(format!(
                            "falha ao inspecionar diretório {}: {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar diretório {}: {e}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::entrada_invalida(format!(
            "diretório recusado (symlink ou não-diretório): {}",
            dir.display()
        )));
    }
    definir_permissao(dir, modo)
}

/// Lê arquivo regular (não symlink) respeitando o teto `max_bytes` via `Read::take(max + 1)`
/// para impedir alocação descontrolada (DoS) mesmo sob crescimento concorrente.
pub fn ler_arquivo_limitado(
    caminho: &Path,
    rotulo: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Recusa> {
    let meta = fs::symlink_metadata(caminho).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Recusa::nao_encontrado(format!("{rotulo} não encontrado."))
        } else {
            Recusa::erro_interno(format!("falha ao inspecionar {rotulo}: {e}"))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (symlink ou não-arquivo)."
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    let file = File::open(caminho)
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir {rotulo}: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| Recusa::erro_interno(format!("falha ao inspecionar {rotulo}: {e}")))?;
    if !fmeta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (não é arquivo regular)."
        )));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    let cap = usize::try_from(fmeta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler {rotulo}: {e}")))?;
    if buf.len() > max_bytes {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    Ok(buf)
}

/// Verifica se `alvo_real` está estritamente dentro de `raiz_real`.
pub fn dentro_de_raiz(alvo_real: &Path, raiz_real: &Path) -> bool {
    alvo_real != raiz_real && alvo_real.starts_with(raiz_real)
}
