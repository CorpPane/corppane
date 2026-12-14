//! Gestão segura de anexos da Caixa, conversas e dúvidas.
//!
//! Portado de `lib/anexos.ts` com:
//! - Upload em streaming via `Read::take((max + 1) as u64)` em `.parcial-*` (`0o600`/`0o640`),
//!   limpeza garantida em falha parcial e publicação anti-TOCTOU (`hard_link` + `remove_file`).
//! - MIME seguro, CSP `sandbox`, `nosniff`, `SAMEORIGIN`, `same-origin` (HTML/SVG/XML/JS/CSS
//!   sempre `attachment` + `application/octet-stream`).
//! - Proteção anti-IDOR explícita (`CADERNO-TELA-N3b` `W-80`): todo anexo pertence ao seu titular
//!   (`dono_sessao`); acessos ou referências de outro usuário retornam `403`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::texto::{
    bytes_para_hex, codificar_rfc5987, cortar_chars, definir_permissao, dentro_de_raiz,
    dia_iso_utc, garantir_dir_seguro, garantir_dir_sob_raiz, hex_aleatorio, nome_ascii_header,
    parsear_dia_iso_utc_ms, usuario_seguro,
};

pub const MAX_ANEXO: usize = 100 * 1024 * 1024;
pub const MAX_ANEXOS: usize = 10;
pub const MAX_ANEXO_DUVIDA: usize = 25 * 1024 * 1024;
pub const MAX_ANEXOS_DUVIDA: usize = 6;
pub const MAX_AUDIO_TRANSCODE: usize = MAX_ANEXO_DUVIDA;
pub const DIAS_ANEXO: i64 = 30;
pub const MAX_PEDIDO: usize = 2_000_000;
pub const CORPO_PEDIDO: usize = MAX_PEDIDO * 6;
/// Tag padrão neutra usada no bloco de anexos injetado em mensagens de sessão.
pub const TAG_BLOCO_ANEXOS: &str = "anexos-sessao";

const CSP_ANEXO: &str = "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'";
const CHUNK_COPIA: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CategoriaAnexo {
    Imagem,
    Audio,
    Video,
    Pdf,
    Texto,
    Arquivo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TitularAnexo {
    pub email: String,
    pub usuario: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anexo {
    pub nome: String,
    pub tamanho: u64,
    pub caminho: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tipo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legenda: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnexoGravado {
    pub id: String,
    pub nome: String,
    pub tamanho: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnexoResumo {
    pub indice: usize,
    pub nome: String,
    pub tamanho: u64,
    pub tipo: String,
    pub categoria: CategoriaAnexo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legenda: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CabecalhosAnexo {
    pub tipo: String,
    pub cabecalhos: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaAnexoDuvida {
    pub id: Option<String>,
    pub caminho: Option<String>,
    pub nome: Option<String>,
    pub legenda: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnexoValidado {
    pub caminho: PathBuf,
    pub nome: String,
    pub tamanho: u64,
    pub tipo: String,
}

fn mime_por_extensao(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "ico" => Some("image/x-icon"),
        "bmp" => Some("image/bmp"),
        "ogg" | "oga" | "opus" => Some("audio/ogg"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "m4a" => Some("audio/mp4"),
        "aac" => Some("audio/aac"),
        "mp4" | "m4v" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        "pdf" => Some("application/pdf"),
        "txt" | "log" | "tsv" | "jsonl" | "yaml" | "yml" | "toml" | "sql" | "ini" | "conf" => {
            Some("text/plain")
        }
        "csv" => Some("text/csv"),
        "md" => Some("text/markdown"),
        "json" => Some("application/json"),
        "html" | "htm" => Some("text/html"),
        "xhtml" => Some("application/xhtml+xml"),
        "xml" => Some("application/xml"),
        "js" | "mjs" => Some("application/javascript"),
        "css" => Some("text/css"),
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "doc" => Some("application/msword"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xls" => Some("application/vnd.ms-excel"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        _ => None,
    }
}

fn eh_na_aba(tipo: &str) -> bool {
    matches!(
        tipo,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "audio/ogg"
            | "audio/mpeg"
            | "audio/mp4"
            | "audio/aac"
            | "audio/wav"
            | "audio/webm"
            | "video/mp4"
            | "video/webm"
            | "application/pdf"
    )
}

fn eh_texto_inline(tipo: &str) -> bool {
    matches!(
        tipo,
        "text/plain" | "text/csv" | "text/markdown" | "application/json"
    )
}

fn eh_ativo(tipo: &str) -> bool {
    matches!(
        tipo,
        "text/html"
            | "application/xhtml+xml"
            | "application/xml"
            | "text/xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "text/css"
    )
}

fn mime_sintaxe_valida(s: &str) -> bool {
    let Some((esq, dir)) = s.split_once('/') else {
        return false;
    };
    let ok_parte = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
            })
    };
    ok_parte(esq) && ok_parte(dir)
}

/// Sanitiza nome de anexo: remove pastas (`/` e `\`), caracteres de controle, pontos iniciais e
/// mantém no máximo os últimos 120 caracteres Unicode (fallback `"arquivo"`).
pub fn nome_anexo(cru: &str) -> String {
    let base = cru.rsplit(['/', '\\']).next().unwrap_or("");
    let sem_ctrl: String = base
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            cp >= 0x20 && cp != 0x7f
        })
        .collect();
    let sem_pontos = sem_ctrl.trim_start_matches('.').trim();
    let chars: Vec<char> = sem_pontos.chars().collect();
    let start = chars.len().saturating_sub(120);
    let final_s: String = chars[start..].iter().collect();
    if final_s.is_empty() {
        "arquivo".to_owned()
    } else {
        final_s
    }
}

/// Formata tamanho de anexo de forma compatível com `anexos.ts`.
pub fn tamanho_legivel(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1_048_576 {
        let kb = ((b as f64) / 1024.0).round() as u64;
        format!("{kb} KB")
    } else {
        let mb = (b as f64) / 1_048_576.0;
        format!("{:.1} MB", mb).replace('.', ",")
    }
}

pub fn tipo_do_anexo(nome: &str, tipo_informado: Option<&str>) -> String {
    let inf = tipo_informado
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if inf == "audio/webm" {
        return "audio/webm".to_owned();
    }
    let ext = nome
        .rfind('.')
        .filter(|&i| i > 0)
        .and_then(|i| nome.get(i + 1..))
        .unwrap_or("")
        .to_lowercase();
    if let Some(m) = mime_por_extensao(&ext) {
        m.to_owned()
    } else if !inf.is_empty() && !eh_ativo(&inf) && mime_sintaxe_valida(&inf) {
        inf
    } else {
        "application/octet-stream".to_owned()
    }
}

pub fn categoria_do_anexo(tipo: &str) -> CategoriaAnexo {
    match tipo {
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" => CategoriaAnexo::Imagem,
        t if t.starts_with("audio/") => CategoriaAnexo::Audio,
        "video/mp4" | "video/webm" | "video/quicktime" => CategoriaAnexo::Video,
        "application/pdf" => CategoriaAnexo::Pdf,
        t if eh_texto_inline(t) => CategoriaAnexo::Texto,
        _ => CategoriaAnexo::Arquivo,
    }
}

pub fn cabecalhos_do_anexo(nome: &str, tipo_cru: &str, baixar: bool) -> CabecalhosAnexo {
    let tipo = tipo_do_anexo(nome, Some(tipo_cru));
    let na_aba = !baixar && eh_na_aba(&tipo);
    let como_texto = !baixar && !na_aba && eh_texto_inline(&tipo) && !eh_ativo(&tipo);
    let ascii = nome_ascii_header(nome);
    let utf8 = codificar_rfc5987(nome);
    let tipo_saida = if na_aba {
        tipo
    } else if como_texto {
        "text/plain; charset=utf-8".to_owned()
    } else {
        "application/octet-stream".to_owned()
    };
    let modo = if na_aba || como_texto {
        "inline"
    } else {
        "attachment"
    };
    let mut cabecalhos = BTreeMap::new();
    cabecalhos.insert(
        "content-disposition".to_owned(),
        format!("{modo}; filename=\"{ascii}\"; filename*=UTF-8''{utf8}"),
    );
    cabecalhos.insert("content-security-policy".to_owned(), CSP_ANEXO.to_owned());
    cabecalhos.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    cabecalhos.insert("x-frame-options".to_owned(), "SAMEORIGIN".to_owned());
    cabecalhos.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    CabecalhosAnexo {
        tipo: tipo_saida,
        cabecalhos,
    }
}

/// Valida o formato de id de anexo: `<YYYY-MM-DD>/<8 hex>-<nome 1..120 sem / \ \0>`.
pub fn id_anexo_valido(id: &str) -> bool {
    let Some((dia, resto)) = id.split_once('/') else {
        return false;
    };
    if parsear_dia_iso_utc_ms(dia).is_none() {
        return false;
    }
    let Some((hex8, nome)) = resto.split_once('-') else {
        return false;
    };
    if hex8.len() != 8
        || !hex8
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let n_chars = nome.chars().count();
    (1..=120).contains(&n_chars)
        && !nome.contains('/')
        && !nome.contains('\\')
        && !nome.contains('\0')
        && nome != "."
        && nome != ".."
}

/// Extrai o nome lógico de um id de anexo válido (`<dia>/<8hex>-<nome>`).
fn nome_de_id_anexo(id: &str) -> Option<&str> {
    let (_, resto) = id.split_once('/')?;
    let (_, nome) = resto.split_once('-')?;
    Some(nome)
}

pub fn bloco_anexos(lista: &[Anexo]) -> String {
    bloco_anexos_com_tag(lista, TAG_BLOCO_ANEXOS)
}

pub fn bloco_anexos_com_tag(lista: &[Anexo], tag: &str) -> String {
    if lista.is_empty() {
        return String::new();
    }
    let itens: Vec<String> = lista
        .iter()
        .map(|a| {
            format!(
                "- {} ({}): {}",
                a.nome,
                tamanho_legivel(a.tamanho),
                a.caminho.display()
            )
        })
        .collect();
    format!(
        "<{tag}>\nArquivos que anexei, já salvos no servidor (lê pelo caminho):\n{}\n</{tag}>",
        itens.join("\n")
    )
}

/// Pasta de anexos do titular: `$DADOS/anexos/<usuario>` (somente quando `usuario_seguro`)
/// ou `$DADOS/anexos/p-<sha256[..12]>`.
pub fn pasta_anexos(dados: &Path, titular: &TitularAnexo) -> PathBuf {
    let sub = match titular.usuario.as_deref().filter(|u| usuario_seguro(u)) {
        Some(u) => u.to_owned(),
        None => {
            let h = bytes_para_hex(&Sha256::digest(titular.email.as_bytes()));
            let curto: String = h.chars().take(12).collect();
            format!("p-{curto}")
        }
    };
    dados.join("anexos").join(sub)
}

/// Grava um anexo em streaming via `Read::take((max + 1) as u64)`, sem carregar o corpo inteiro em
/// memória. Escreve em `.parcial-*` (`0o600`), apaga em caso de erro/excesso/vazio e publica via
/// `hard_link` + `remove_file`.
pub fn gravar_anexo_stream<R: Read>(
    leitor: R,
    pasta_titular: &Path,
    nome_cru: &str,
    agora_ms: i64,
    max_bytes: usize,
) -> Result<AnexoGravado, Recusa> {
    let nome = nome_anexo(nome_cru);
    let dia = dia_iso_utc(agora_ms);
    let dir_dia = pasta_titular.join(&dia);
    garantir_dir_seguro(pasta_titular, 0o750)?;
    garantir_dir_sob_raiz(pasta_titular, Path::new(&dia), 0o750)?;

    let hex8 = hex_aleatorio(4)?;
    let final_nome = format!("{hex8}-{nome}");
    let parcial = dir_dia.join(format!(".parcial-{final_nome}"));
    let destino = dir_dia.join(&final_nome);

    let mut arquivo = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&parcial)
        .map_err(|e| Recusa::erro_interno(format!("falha ao criar parcial do anexo: {e}")))?;
    if let Err(e) = definir_permissao(&parcial, 0o600) {
        drop(arquivo);
        let _ = fs::remove_file(&parcial);
        return Err(e);
    }

    let mut limitado = leitor.take((max_bytes as u64).saturating_add(1));
    let mut buf = vec![0u8; CHUNK_COPIA];
    let mut tamanho: u64 = 0;

    loop {
        let lidos = match limitado.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                drop(arquivo);
                let _ = fs::remove_file(&parcial);
                return Err(Recusa::entrada_invalida(format!(
                    "{nome} não chegou inteiro. Tente de novo."
                )));
            }
        };
        tamanho = tamanho.saturating_add(lidos as u64);
        if tamanho > max_bytes as u64 {
            drop(arquivo);
            let _ = fs::remove_file(&parcial);
            let mb = ((max_bytes as f64) / 1_048_576.0).round() as u64;
            return Err(Recusa::nova(413, format!("{nome} passa de {mb} MB.")));
        }
        if let Err(e) = arquivo.write_all(&buf[..lidos]) {
            drop(arquivo);
            let _ = fs::remove_file(&parcial);
            return Err(Recusa::erro_interno(format!(
                "falha ao gravar anexo {nome}: {e}"
            )));
        }
    }
    drop(arquivo);

    if tamanho == 0 {
        let _ = fs::remove_file(&parcial);
        return Err(Recusa::entrada_invalida(format!("{nome} está vazio.")));
    }

    if let Err(e) = fs::hard_link(&parcial, &destino) {
        let _ = fs::remove_file(&parcial);
        return Err(Recusa::erro_interno(format!(
            "falha ao finalizar anexo {nome}: {e}"
        )));
    }
    let _ = fs::remove_file(&parcial);

    Ok(AnexoGravado {
        id: format!("{dia}/{final_nome}"),
        nome,
        tamanho,
    })
}

/// Localiza anexos exclusivamente dentro da pasta da pessoa (deduplicados, sem symlink/traversal).
pub fn achar_anexos(pasta_titular: &Path, ids: &[String]) -> Result<Vec<Anexo>, Recusa> {
    if ids.len() > MAX_ANEXOS {
        return Err(Recusa::entrada_invalida(format!(
            "Máximo de {MAX_ANEXOS} anexos por pedido."
        )));
    }
    let pasta_real = fs::canonicalize(pasta_titular).ok();
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    for id in ids {
        if !vistos.insert(id.clone()) {
            continue;
        }
        if !id_anexo_valido(id) {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        }
        let caminho = pasta_titular.join(id);
        let st = fs::symlink_metadata(&caminho).map_err(|_| {
            Recusa::nao_encontrado("Um dos anexos não está mais no servidor. Anexe de novo.")
        })?;
        if st.file_type().is_symlink() || !st.is_file() {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        }
        let Some(ref p_real) = pasta_real else {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        };
        let real = fs::canonicalize(&caminho)
            .map_err(|_| Recusa::entrada_invalida("Anexo fora do formato."))?;
        if !dentro_de_raiz(&real, p_real) {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        }
        let nome = nome_de_id_anexo(id)
            .ok_or_else(|| Recusa::entrada_invalida("Anexo fora do formato."))?
            .to_owned();
        saida.push(Anexo {
            nome,
            tamanho: st.len(),
            caminho,
            tipo: None,
            legenda: None,
        });
    }
    Ok(saida)
}

/// Copia arquivo validado em streaming (`Read::take(MAX_ANEXO_DUVIDA + 1)`) com SHA-256 incremental
/// para `<pasta_titular>/<dia>/<sha8>-<nome>`, deduplicando por conteúdo sem carregar tudo em RAM.
fn copiar_para_pasta_anexos(
    origem: &Path,
    pasta_titular: &Path,
    nome_desejado: &str,
    agora_ms: i64,
) -> Result<(PathBuf, u64, String), Recusa> {
    let nome = nome_anexo(nome_desejado);
    let st_orig = fs::symlink_metadata(origem)
        .map_err(|_| Recusa::nao_encontrado(format!("Anexo não encontrado ({nome}).")))?;
    if st_orig.file_type().is_symlink() || !st_orig.is_file() {
        return Err(Recusa::entrada_invalida(
            "Anexo precisa ser um arquivo comum (atalho/pasta não aceitos).",
        ));
    }
    if st_orig.len() == 0 {
        return Err(Recusa::entrada_invalida(format!("{nome} está vazio.")));
    }
    if st_orig.len() > MAX_ANEXO_DUVIDA as u64 {
        let mb = ((MAX_ANEXO_DUVIDA as f64) / 1_048_576.0).round() as u64;
        return Err(Recusa::nova(413, format!("{nome} passa de {mb} MB.")));
    }

    let mtime_ms = st_orig
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(agora_ms);
    let dia = dia_iso_utc(mtime_ms);
    let dir_dia = pasta_titular.join(&dia);
    garantir_dir_seguro(pasta_titular, 0o750)?;
    garantir_dir_seguro(&dir_dia, 0o750)?;

    let sufixo = hex_aleatorio(4)?;
    let parcial = dir_dia.join(format!(".parcial-{sufixo}-{nome}"));
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&parcial)
        .map_err(|e| Recusa::erro_interno(format!("falha ao criar parcial: {e}")))?;
    if let Err(e) = definir_permissao(&parcial, 0o600) {
        drop(dst);
        let _ = fs::remove_file(&parcial);
        return Err(e);
    }

    let src = match File::open(origem) {
        Ok(f) => f,
        Err(e) => {
            drop(dst);
            let _ = fs::remove_file(&parcial);
            return Err(Recusa::erro_interno(format!("falha ao abrir origem: {e}")));
        }
    };
    let mut limitado = src.take((MAX_ANEXO_DUVIDA as u64).saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_COPIA];
    let mut tamanho: u64 = 0;

    loop {
        let lidos = match limitado.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(dst);
                let _ = fs::remove_file(&parcial);
                return Err(Recusa::erro_interno(format!("falha ao ler origem: {e}")));
            }
        };
        tamanho = tamanho.saturating_add(lidos as u64);
        if tamanho > MAX_ANEXO_DUVIDA as u64 {
            drop(dst);
            let _ = fs::remove_file(&parcial);
            let mb = ((MAX_ANEXO_DUVIDA as f64) / 1_048_576.0).round() as u64;
            return Err(Recusa::nova(413, format!("{nome} passa de {mb} MB.")));
        }
        hasher.update(&buf[..lidos]);
        if let Err(e) = dst.write_all(&buf[..lidos]) {
            drop(dst);
            let _ = fs::remove_file(&parcial);
            return Err(Recusa::erro_interno(format!("falha ao copiar anexo: {e}")));
        }
    }
    drop(dst);

    if tamanho == 0 {
        let _ = fs::remove_file(&parcial);
        return Err(Recusa::entrada_invalida(format!("{nome} está vazio.")));
    }

    let sha8: String = bytes_para_hex(&hasher.finalize()).chars().take(8).collect();
    let destino = dir_dia.join(format!("{sha8}-{nome}"));
    if let Ok(st_dest) = fs::symlink_metadata(&destino)
        && st_dest.is_file()
        && !st_dest.file_type().is_symlink()
        && st_dest.len() == tamanho
    {
        let _ = fs::remove_file(&parcial);
        return Ok((destino, tamanho, nome));
    }

    match fs::hard_link(&parcial, &destino) {
        Ok(()) => {
            let _ = fs::remove_file(&parcial);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&parcial);
            let st_dest = fs::symlink_metadata(&destino).map_err(|err| {
                Recusa::erro_interno(format!("falha ao inspecionar anexo existente: {err}"))
            })?;
            if st_dest.file_type().is_symlink() || !st_dest.is_file() || st_dest.len() != tamanho {
                return Err(Recusa::conflito("Conflito ao publicar anexo copiado."));
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&parcial);
            return Err(Recusa::erro_interno(format!(
                "falha ao publicar anexo copiado: {e}"
            )));
        }
    }
    Ok((destino, tamanho, nome))
}

fn caminho_tem_parent_dir(cru: &str) -> bool {
    cru.replace('\\', "/").split('/').any(|seg| seg == "..")
}

/// Resolve anexos informados para dúvidas (da pasta do titular ou do Drive `drive/atual/`),
/// validando confinamento antes de inspecionar tipo/vazio/tamanho (sem oráculo externo) e
/// devolvendo `403` quando aponta para outro titular ou para fora da área permitida.
pub fn resolver_anexos_para_duvida(
    dados: &Path,
    titular: &TitularAnexo,
    entradas: &[EntradaAnexoDuvida],
    ignorar_ausentes: bool,
    agora_ms: i64,
) -> Result<Vec<Anexo>, Recusa> {
    if entradas.is_empty() {
        return Ok(Vec::new());
    }
    let pasta_pessoa = pasta_anexos(dados, titular);
    let pasta_drive = dados.join("drive").join("atual");
    let real_raiz_anexos = fs::canonicalize(dados.join("anexos")).ok();
    let real_anexos = fs::canonicalize(&pasta_pessoa).ok();
    let real_drive = fs::canonicalize(&pasta_drive).ok();

    let mut vistos = HashSet::new();
    let mut saida = Vec::new();

    for ent in entradas.iter().take(MAX_ANEXOS_DUVIDA) {
        let id_raw = ent.id.as_deref().map(str::trim).unwrap_or("");
        let cam_raw = ent.caminho.as_deref().map(str::trim).unwrap_or("");
        let legenda = ent
            .legenda
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| cortar_chars(s, 160, false));
        let nome_forcado = ent
            .nome
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(nome_anexo);

        let resolvido: Result<Option<Anexo>, Recusa> = (|| {
            if !id_raw.is_empty() {
                if !id_anexo_valido(id_raw) {
                    return Err(Recusa::entrada_invalida("Anexo fora do formato."));
                }
                let caminho = pasta_pessoa.join(id_raw);
                let st = fs::symlink_metadata(&caminho).map_err(|_| {
                    Recusa::nao_encontrado("Anexo não encontrado na pasta de anexos.")
                })?;
                if st.file_type().is_symlink() || !st.is_file() {
                    return Err(Recusa::entrada_invalida("Anexo fora do formato."));
                }
                let Some(ref ra) = real_anexos else {
                    return Err(Recusa::entrada_invalida("Anexo fora do formato."));
                };
                let real = fs::canonicalize(&caminho)
                    .map_err(|_| Recusa::entrada_invalida("Anexo fora do formato."))?;
                if !dentro_de_raiz(&real, ra) {
                    return Err(Recusa::entrada_invalida("Anexo fora do formato."));
                }
                if st.len() == 0 {
                    return Err(Recusa::entrada_invalida("Anexo está vazio."));
                }
                if st.len() > MAX_ANEXO_DUVIDA as u64 {
                    let mb = ((MAX_ANEXO_DUVIDA as f64) / 1_048_576.0).round() as u64;
                    return Err(Recusa::nova(413, format!("Anexo passa de {mb} MB.")));
                }
                let nome = nome_forcado
                    .unwrap_or_else(|| nome_de_id_anexo(id_raw).unwrap_or("arquivo").to_owned());
                let tipo = tipo_do_anexo(&nome, None);
                return Ok(Some(Anexo {
                    nome,
                    tamanho: st.len(),
                    caminho,
                    tipo: Some(tipo),
                    legenda,
                }));
            }
            if !cam_raw.is_empty() {
                if cam_raw.contains('\0') {
                    return Err(Recusa::entrada_invalida(
                        "Anexo fora da área permitida do serviço.",
                    ));
                }
                let (candidato, eh_absoluto) = if let Some(rel) = cam_raw.strip_prefix("drive:") {
                    let limpo = rel.trim_start_matches('/');
                    if limpo.is_empty() || caminho_tem_parent_dir(limpo) {
                        return Err(Recusa::proibido("Anexo fora da área permitida do serviço."));
                    }
                    (pasta_drive.join(limpo), false)
                } else if Path::new(cam_raw).is_absolute() {
                    if caminho_tem_parent_dir(cam_raw) {
                        return Err(Recusa::proibido("Anexo fora da área permitida do serviço."));
                    }
                    (PathBuf::from(cam_raw), true)
                } else {
                    let limpo = cam_raw.trim_start_matches('/');
                    if caminho_tem_parent_dir(limpo) {
                        return Err(Recusa::proibido("Anexo fora da área permitida do serviço."));
                    }
                    (pasta_drive.join(limpo), false)
                };

                // Confinamento antes de expor existência, tipo, vazio ou tamanho (sem oráculo)
                let alvo_real = match fs::canonicalize(&candidato) {
                    Ok(real) => real,
                    Err(_) => {
                        if eh_absoluto {
                            let dentro_lexico_proprio = candidato.starts_with(&pasta_pessoa)
                                || candidato.starts_with(&pasta_drive);
                            if !dentro_lexico_proprio {
                                return Err(Recusa::proibido(
                                    "Anexo fora da área permitida do serviço.",
                                ));
                            }
                        }
                        return Err(Recusa::nao_encontrado(format!(
                            "Anexo não encontrado no servidor ({}).",
                            nome_anexo(cam_raw)
                        )));
                    }
                };
                let em_anexos = real_anexos
                    .as_ref()
                    .is_some_and(|ra| dentro_de_raiz(&alvo_real, ra));
                let em_drive = real_drive
                    .as_ref()
                    .is_some_and(|rd| dentro_de_raiz(&alvo_real, rd));
                if !em_anexos && !em_drive {
                    if real_raiz_anexos
                        .as_ref()
                        .is_some_and(|r| dentro_de_raiz(&alvo_real, r))
                    {
                        return Err(Recusa::proibido("Acesso negado ao anexo de outro titular."));
                    }
                    return Err(Recusa::proibido("Anexo fora da área permitida do serviço."));
                }

                // Só após confinamento comprovado inspeciona symlink, tipo, vazio e tamanho
                let st = fs::symlink_metadata(&candidato).map_err(|_| {
                    Recusa::nao_encontrado(format!(
                        "Anexo não encontrado no servidor ({}).",
                        nome_anexo(cam_raw)
                    ))
                })?;
                if st.file_type().is_symlink() || !st.is_file() {
                    return Err(Recusa::entrada_invalida(
                        "Anexo precisa ser um arquivo comum (atalho/pasta não aceitos).",
                    ));
                }
                if st.len() == 0 {
                    return Err(Recusa::entrada_invalida(format!(
                        "{} está vazio.",
                        nome_anexo(cam_raw)
                    )));
                }
                if st.len() > MAX_ANEXO_DUVIDA as u64 {
                    let mb = ((MAX_ANEXO_DUVIDA as f64) / 1_048_576.0).round() as u64;
                    return Err(Recusa::nova(
                        413,
                        format!("{} passa de {mb} MB.", nome_anexo(cam_raw)),
                    ));
                }
                if em_anexos
                    && let Some(ref ra) = real_anexos
                    && let Ok(rel_path) = alvo_real.strip_prefix(ra)
                {
                    let rel = rel_path.to_string_lossy().replace('\\', "/");
                    if id_anexo_valido(&rel) {
                        let nome = nome_forcado.unwrap_or_else(|| {
                            nome_de_id_anexo(&rel).unwrap_or("arquivo").to_owned()
                        });
                        let tipo = tipo_do_anexo(&nome, None);
                        return Ok(Some(Anexo {
                            nome,
                            tamanho: st.len(),
                            caminho: pasta_pessoa.join(&rel),
                            tipo: Some(tipo),
                            legenda,
                        }));
                    }
                }
                let nome_orig = alvo_real
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("arquivo");
                let (dest, tam, nome) = copiar_para_pasta_anexos(
                    &alvo_real,
                    &pasta_pessoa,
                    nome_forcado.as_deref().unwrap_or(nome_orig),
                    agora_ms,
                )?;
                let tipo = tipo_do_anexo(&nome, None);
                return Ok(Some(Anexo {
                    nome,
                    tamanho: tam,
                    caminho: dest,
                    tipo: Some(tipo),
                    legenda,
                }));
            }
            Ok(None)
        })();

        match resolvido {
            Ok(Some(anexo)) => {
                if vistos.insert(anexo.caminho.clone()) {
                    saida.push(anexo);
                }
            }
            Ok(None) => {}
            Err(_) if ignorar_ausentes => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(saida)
}

/// Lê JSON de anexos guardado no banco tolerando formato inválido.
pub fn ler_anexos(json: &str) -> Vec<Anexo> {
    let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut saida = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(nome) = obj.get("nome").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(caminho) = obj.get("caminho").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(tamanho) = obj.get("tamanho").and_then(|v| {
            v.as_u64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f as u64)
            })
        }) else {
            continue;
        };
        let tipo = obj
            .get("tipo")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let legenda = obj
            .get("legenda")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        saida.push(Anexo {
            nome: nome.to_owned(),
            tamanho,
            caminho: PathBuf::from(caminho),
            tipo,
            legenda,
        });
    }
    saida
}

/// Gera resumo seguro para o cliente sem nunca expor o caminho físico do disco.
pub fn resumir_anexos(json: &str, url_prefixo: &str) -> Vec<AnexoResumo> {
    ler_anexos(json)
        .into_iter()
        .enumerate()
        .map(|(indice, a)| {
            let tipo = tipo_do_anexo(&a.nome, a.tipo.as_deref());
            let categoria = categoria_do_anexo(&tipo);
            AnexoResumo {
                indice,
                nome: a.nome,
                tamanho: a.tamanho,
                tipo,
                categoria,
                legenda: a.legenda,
                url: format!("{url_prefixo}/{indice}"),
            }
        })
        .collect()
}

/// Defesa em profundidade antes de servir arquivo via HTTP: arquivo regular sem symlink dentro de `$DADOS/anexos/`.
pub fn validar_anexo_no_disco(dados: &Path, caminho: &Path) -> Result<(PathBuf, u64), Recusa> {
    let raiz = fs::canonicalize(dados.join("anexos"))
        .map_err(|_| Recusa::nao_encontrado("Anexo não encontrado no servidor."))?;
    let st = fs::symlink_metadata(caminho)
        .map_err(|_| Recusa::nao_encontrado("Anexo não está mais disponível no servidor."))?;
    if st.file_type().is_symlink() || !st.is_file() {
        return Err(Recusa::nao_encontrado("Anexo indisponível."));
    }
    let real =
        fs::canonicalize(caminho).map_err(|_| Recusa::proibido("Acesso negado ao anexo."))?;
    if !dentro_de_raiz(&real, &raiz) {
        return Err(Recusa::proibido("Acesso negado ao anexo."));
    }
    Ok((real, st.len()))
}

/// Valida um anexo pelo `id` dentro da pasta do próprio titular.
pub fn validar_anexo_da_pessoa(
    dados: &Path,
    titular: &TitularAnexo,
    id: &str,
) -> Result<AnexoValidado, Recusa> {
    if !id_anexo_valido(id) {
        return Err(Recusa::entrada_invalida("Anexo fora do formato."));
    }
    let pasta = pasta_anexos(dados, titular);
    let caminho = pasta.join(id);
    let (real, tamanho) = validar_anexo_no_disco(dados, &caminho)?;
    let pasta_real =
        fs::canonicalize(&pasta).map_err(|_| Recusa::proibido("Acesso negado ao anexo."))?;
    if !dentro_de_raiz(&real, &pasta_real) {
        return Err(Recusa::proibido("Acesso negado ao anexo."));
    }
    let nome = nome_de_id_anexo(id)
        .ok_or_else(|| Recusa::entrada_invalida("Anexo fora do formato."))?
        .to_owned();
    let tipo = tipo_do_anexo(&nome, None);
    Ok(AnexoValidado {
        caminho: real,
        nome,
        tamanho,
        tipo,
    })
}

/// Proteção anti-IDOR (`CADERNO-TELA-N3b` `W-80`): exige que `solicitante` seja exatamente o
/// titular dono do anexo; qualquer outra pessoa recebe `403` sem vazar existência do arquivo.
pub fn validar_acesso_anexo_titular(
    dados: &Path,
    dono: &TitularAnexo,
    solicitante: &TitularAnexo,
    id: &str,
) -> Result<AnexoValidado, Recusa> {
    if dono.email != solicitante.email {
        return Err(Recusa::proibido("Acesso negado ao anexo de outro titular."));
    }
    validar_anexo_da_pessoa(dados, dono, id)
}

/// Proteção anti-IDOR em lote para `POST /api/v1/sessoes` / `mensagens` (`W-80`):
/// rejeita com `403` se `solicitante != dono_sessao` ou se qualquer id de anexo pertencer a outro
/// titular (ou escapar da pasta do titular).
pub fn validar_lote_anexos_para_sessao(
    dados: &Path,
    dono_sessao: &TitularAnexo,
    solicitante: &TitularAnexo,
    ids: &[String],
) -> Result<Vec<Anexo>, Recusa> {
    if dono_sessao.email != solicitante.email {
        return Err(Recusa::proibido(
            "Anexos pertencem exclusivamente ao titular da sessão.",
        ));
    }
    if ids.len() > MAX_ANEXOS {
        return Err(Recusa::entrada_invalida(format!(
            "Máximo de {MAX_ANEXOS} anexos por pedido."
        )));
    }
    let pasta = pasta_anexos(dados, dono_sessao);
    let pasta_real = fs::canonicalize(&pasta).ok();
    let raiz_anexos = fs::canonicalize(dados.join("anexos")).ok();

    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    for id in ids {
        if !vistos.insert(id.clone()) {
            continue;
        }
        if !id_anexo_valido(id) {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        }
        let caminho = pasta.join(id);
        let st = match fs::symlink_metadata(&caminho) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Se o mesmo id existe na pasta de outro usuário, devolve 403 (anti-IDOR explícito)
                if anexo_existe_em_outro_titular(dados, &pasta, id) {
                    return Err(Recusa::proibido(
                        "Anexo pertence a outro titular e não pode ser usado nesta sessão.",
                    ));
                }
                return Err(Recusa::nao_encontrado(
                    "Um dos anexos não está mais no servidor. Anexe de novo.",
                ));
            }
            Err(_) => return Err(Recusa::entrada_invalida("Anexo indisponível.")),
        };
        if st.file_type().is_symlink() || !st.is_file() {
            return Err(Recusa::entrada_invalida("Anexo fora do formato."));
        }
        let real =
            fs::canonicalize(&caminho).map_err(|_| Recusa::proibido("Acesso negado ao anexo."))?;
        let (Some(pr), Some(ra)) = (pasta_real.as_ref(), raiz_anexos.as_ref()) else {
            return Err(Recusa::proibido("Acesso negado ao anexo."));
        };
        if !dentro_de_raiz(&real, pr) || !dentro_de_raiz(&real, ra) {
            return Err(Recusa::proibido("Acesso negado ao anexo."));
        }
        let nome = nome_de_id_anexo(id)
            .ok_or_else(|| Recusa::entrada_invalida("Anexo fora do formato."))?
            .to_owned();
        let tipo = tipo_do_anexo(&nome, None);
        saida.push(Anexo {
            nome,
            tamanho: st.len(),
            caminho: real,
            tipo: Some(tipo),
            legenda: None,
        });
    }
    Ok(saida)
}

fn anexo_existe_em_outro_titular(dados: &Path, pasta_propria: &Path, id: &str) -> bool {
    let raiz = dados.join("anexos");
    let Ok(entries) = fs::read_dir(&raiz) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p == pasta_propria || p.file_name().and_then(|s| s.to_str()) == Some(".cache-mp3") {
            continue;
        }
        if let Ok(st) = fs::symlink_metadata(p.join(id))
            && st.is_file()
            && !st.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

/// Remove um anexo do próprio titular (validando formato, anti-symlink e anti-IDOR).
pub fn remover_anexo_titular(
    dados: &Path,
    dono: &TitularAnexo,
    solicitante: &TitularAnexo,
    id: &str,
) -> Result<(), Recusa> {
    let validado = validar_acesso_anexo_titular(dados, dono, solicitante, id)?;
    fs::remove_file(&validado.caminho)
        .map_err(|e| Recusa::erro_interno(format!("falha ao remover anexo: {e}")))
}

/// Extrai anexos citados dentro de blocos `<tag>...</tag>` que existam na pasta do titular.
pub fn extrair_anexos_de_texto_com_tag(
    texto: &str,
    dados: &Path,
    titular: &TitularAnexo,
    tag: &str,
) -> Vec<AnexoResumo> {
    let abre = format!("<{tag}>");
    let fecha = format!("</{tag}>");
    if texto.is_empty() || !texto.contains(&abre) {
        return Vec::new();
    }
    let pasta = pasta_anexos(dados, titular);
    let Ok(pasta_real) = fs::canonicalize(&pasta) else {
        return Vec::new();
    };
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    let mut cursor = texto;
    while let Some(ini) = cursor.find(&abre) {
        let apos_abre = &cursor[ini + abre.len()..];
        let Some(fim) = apos_abre.find(&fecha) else {
            break;
        };
        let bloco = &apos_abre[..fim];
        cursor = &apos_abre[fim + fecha.len()..];

        for linha in bloco.lines() {
            let Some(resto) = linha.strip_prefix("- ") else {
                continue;
            };
            let Some((antes_cam, cam_str)) = resto.rsplit_once("): ") else {
                continue;
            };
            let cam_trim = cam_str.trim();
            if !cam_trim.starts_with('/') {
                continue;
            }
            let Some((nome_bruto, _tam)) = antes_cam.rsplit_once(" (") else {
                continue;
            };
            let nome = nome_anexo(nome_bruto);
            let cam_path = Path::new(cam_trim);
            let Ok(st) = fs::symlink_metadata(cam_path) else {
                continue;
            };
            if st.file_type().is_symlink() || !st.is_file() {
                continue;
            }
            let Ok(real) = fs::canonicalize(cam_path) else {
                continue;
            };
            if !dentro_de_raiz(&real, &pasta_real) {
                continue;
            }
            let Ok(rel) = real.strip_prefix(&pasta_real) else {
                continue;
            };
            let id = rel.to_string_lossy().replace('\\', "/");
            if !id_anexo_valido(&id) || !vistos.insert(id.clone()) {
                continue;
            }
            let tipo = tipo_do_anexo(&nome, None);
            let categoria = categoria_do_anexo(&tipo);
            let url_id = id
                .split('/')
                .map(codificar_rfc5987)
                .collect::<Vec<_>>()
                .join("/");
            saida.push(AnexoResumo {
                indice: saida.len(),
                nome,
                tamanho: st.len(),
                tipo,
                categoria,
                legenda: None,
                url: format!("api/anexos/{url_id}"),
            });
        }
    }
    saida
}

pub fn extrair_anexos_de_texto(
    texto: &str,
    dados: &Path,
    titular: &TitularAnexo,
) -> Vec<AnexoResumo> {
    extrair_anexos_de_texto_com_tag(texto, dados, titular, TAG_BLOCO_ANEXOS)
}

/// Remove dias com mais de 30 dias, arquivos `.parcial-*` esquecidos (> 24 h) e `.cache-mp3` vencido,
/// recusando seguir ou remover qualquer symlink ou caminho fora de `$DADOS/anexos`.
pub fn limpar_anexos(dados: &Path, agora_ms: i64) {
    let raiz = dados.join("anexos");
    let Ok(st_raiz) = fs::symlink_metadata(&raiz) else {
        return;
    };
    if st_raiz.file_type().is_symlink() || !st_raiz.is_dir() {
        return;
    }
    let Ok(raiz_real) = fs::canonicalize(&raiz) else {
        return;
    };
    let limite = agora_ms - DIAS_ANEXO * 86_400_000;
    let Ok(pessoas) = fs::read_dir(&raiz) else {
        return;
    };
    for ent_p in pessoas.flatten() {
        let Ok(ft_p) = ent_p.file_type() else {
            continue;
        };
        if ft_p.is_symlink() || !ft_p.is_dir() {
            continue;
        }
        let nome_p = ent_p.file_name();
        let Some(p_str) = nome_p.to_str() else {
            continue;
        };
        let pasta_p = ent_p.path();
        let Ok(pasta_p_real) = fs::canonicalize(&pasta_p) else {
            continue;
        };
        if !dentro_de_raiz(&pasta_p_real, &raiz_real) {
            continue;
        }
        if p_str == ".cache-mp3" {
            if let Ok(arqs) = fs::read_dir(&pasta_p) {
                for ent_a in arqs.flatten() {
                    let Ok(ft_a) = ent_a.file_type() else {
                        continue;
                    };
                    if ft_a.is_symlink() || !ft_a.is_file() {
                        continue;
                    }
                    let arq = ent_a.path();
                    let Ok(st) = fs::symlink_metadata(&arq) else {
                        continue;
                    };
                    if st.file_type().is_symlink() || !st.is_file() {
                        continue;
                    }
                    let mtime_ms = st
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(agora_ms);
                    let expira = if ent_a
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(".tmp-"))
                    {
                        agora_ms - 86_400_000
                    } else {
                        limite
                    };
                    if mtime_ms < expira {
                        let _ = fs::remove_file(&arq);
                    }
                }
            }
            continue;
        }
        let Ok(dias) = fs::read_dir(&pasta_p) else {
            continue;
        };
        for ent_d in dias.flatten() {
            let Ok(ft_d) = ent_d.file_type() else {
                continue;
            };
            if ft_d.is_symlink() || !ft_d.is_dir() {
                continue;
            }
            let nome_d = ent_d.file_name();
            let Some(dia_str) = nome_d.to_str() else {
                continue;
            };
            let Some(dia_ms) = parsear_dia_iso_utc_ms(dia_str) else {
                continue;
            };
            let pasta_dia = ent_d.path();
            let Ok(pasta_dia_real) = fs::canonicalize(&pasta_dia) else {
                continue;
            };
            if !dentro_de_raiz(&pasta_dia_real, &pasta_p_real) {
                continue;
            }
            if dia_ms < limite {
                let _ = fs::remove_dir_all(&pasta_dia);
                continue;
            }
            if let Ok(arqs) = fs::read_dir(&pasta_dia) {
                for ent_a in arqs.flatten() {
                    let Ok(ft_a) = ent_a.file_type() else {
                        continue;
                    };
                    if ft_a.is_symlink() || !ft_a.is_file() {
                        continue;
                    }
                    let Some(na) = ent_a.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if !na.starts_with(".parcial-") {
                        continue;
                    }
                    let arq = ent_a.path();
                    let Ok(st) = fs::symlink_metadata(&arq) else {
                        continue;
                    };
                    if st.file_type().is_symlink() || !st.is_file() {
                        continue;
                    }
                    let mtime_ms = st
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(agora_ms);
                    if agora_ms - mtime_ms > 86_400_000 {
                        let _ = fs::remove_file(&arq);
                    }
                }
            }
        }
    }
}
