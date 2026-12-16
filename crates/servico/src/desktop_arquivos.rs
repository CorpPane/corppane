#![forbid(unsafe_code)]
//! Ponte de arquivos em streaming (VPS <-> Orquestrador Desktop).
//!
//! Mantém compatibilidade de protocolo (URLs, cabeçalhos `x-orq-sha256` / `x-orq-size` /
//! `Range: bytes=...` 206 Partial Content, upload em partes <= 16 MiB com SHA-256) com o
//! `orquestrador-desktop 0.3.80`.
//!
//! Os arquivos são gravados sob `<pasta_dados>/ponte-arquivos/<usuario>/{entradas,saidas,recibos}`,
//! validando estritamente contra path traversal (`..`), symlinks e nomes inválidos.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::Stream;
use nucleo_fundacao::Recusa;
use nucleo_redesenho::desktop::{
    EntradaDownloadReq, FutDesktop, HandleDownloadRegistrado, PortaArquivosPonte,
    ReidratacaoDownload,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const MB: u64 = 1024 * 1024;
pub const CHUNK_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_ARQUIVO_PONTE_BYTES: u64 = 1024 * MB;
pub const DEFAULT_MAX_QUOTA_PONTE_BYTES: u64 = 4096 * MB;
pub const TTL_PONTE_MS: i64 = 24 * 3_600_000;
pub const TTL_UPLOAD_PARCIAL_MS: i64 = 2 * 3_600_000;
pub const TTL_HANDLE_DOWNLOAD_MS: i64 = 6 * 3_600_000;
const MAX_UPLOADS_SIMULTANEOS: usize = 40;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct HandleDownloadPonte {
    no_id: i64,
    #[allow(dead_code)]
    email: String,
    tarefa_id: Option<i64>,
    nome: String,
    #[allow(dead_code)]
    destino_pc: String,
    #[allow(dead_code)]
    extrair: bool,
    caminho_vps: PathBuf,
    tamanho: u64,
    sha256: String,
    #[allow(dead_code)]
    criado_em: i64,
    expira_em: i64,
}

#[derive(Clone)]
struct SessaoUploadPonte {
    #[allow(dead_code)]
    upload_id: String,
    no_id: i64,
    #[allow(dead_code)]
    email: String,
    #[allow(dead_code)]
    usuario_pasta: String,
    tarefa_id: i64,
    nome: String,
    caminho_parcial: PathBuf,
    caminho_final: PathBuf,
    tamanho_esperado: u64,
    sha256_esperado: String,
    recebido: u64,
    hasher: Sha256,
    ocupado: bool,
    #[allow(dead_code)]
    criado_em: i64,
    atualizado_em: i64,
}

#[derive(Default)]
struct EstadoPonte {
    downloads: HashMap<String, HandleDownloadPonte>,
    uploads: HashMap<String, SessaoUploadPonte>,
    ultima_limpeza: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PastasPonteUsuario {
    pub raiz: PathBuf,
    pub entradas: PathBuf,
    pub saidas: PathBuf,
    pub recibos: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArquivoListadoPonte {
    pub nome: String,
    pub caminho: String,
    pub tamanho: u64,
    pub modificado_em: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListagemPonteUsuario {
    pub pasta_entradas: String,
    pub pasta_saidas: String,
    pub entradas: Vec<ArquivoListadoPonte>,
    pub saidas: Vec<ArquivoListadoPonte>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaIniciarUpload {
    pub ok: bool,
    pub upload_id: String,
    pub chunk_max_bytes: usize,
    pub nome: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaParteUpload {
    pub ok: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro: Option<String>,
    pub upload_id: String,
    pub recebido: u64,
    pub restante: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaFecharUpload {
    pub ok: bool,
    pub tarefa_id: i64,
    pub nome: String,
    pub caminho_vps: String,
    pub tamanho: u64,
    pub sha256: String,
}

pub struct ServicoPonteArquivos {
    pasta_dados: PathBuf,
    max_arquivo_bytes: u64,
    max_quota_bytes: u64,
    estado: Mutex<EstadoPonte>,
}

#[derive(Debug, Clone, Copy)]
pub struct PedidoIniciarUpload<'a> {
    pub no_id: i64,
    pub email: &'a str,
    pub usuario: Option<&'a str>,
    pub tarefa_id: i64,
    pub nome_cru: &'a str,
    pub tamanho: u64,
    pub sha256_cru: &'a str,
    pub agora_ms: i64,
}

impl ServicoPonteArquivos {
    pub fn novo(pasta_dados: PathBuf) -> Self {
        let max_arquivo_bytes = std::env::var("ORQ_PONTE_MAX_ARQUIVO_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|mb| mb.saturating_mul(MB).max(16 * MB))
            .unwrap_or(DEFAULT_MAX_ARQUIVO_PONTE_BYTES);
        let max_quota_bytes = std::env::var("ORQ_PONTE_QUOTA_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|mb| mb.saturating_mul(MB).max(64 * MB))
            .unwrap_or(DEFAULT_MAX_QUOTA_PONTE_BYTES);

        Self {
            pasta_dados,
            max_arquivo_bytes,
            max_quota_bytes,
            estado: Mutex::new(EstadoPonte::default()),
        }
    }

    pub fn pastas_usuario(
        &self,
        email: &str,
        usuario: Option<&str>,
    ) -> Result<PastasPonteUsuario, Recusa> {
        pasta_ponte_usuario(&self.pasta_dados, email, usuario)
    }

    pub fn listar_arquivos_usuario(
        &self,
        email: &str,
        usuario: Option<&str>,
    ) -> Result<ListagemPonteUsuario, Recusa> {
        let dirs = pasta_ponte_usuario(&self.pasta_dados, email, usuario)?;
        let entradas = listar_pasta_ponte(&dirs.entradas, 2);
        let saidas = listar_pasta_ponte(&dirs.saidas, 2);
        Ok(ListagemPonteUsuario {
            pasta_entradas: dirs.entradas.to_string_lossy().into_owned(),
            pasta_saidas: dirs.saidas.to_string_lossy().into_owned(),
            entradas,
            saidas,
        })
    }

    pub fn registrar_download_sync(
        &self,
        req: EntradaDownloadReq,
        agora_ms: i64,
    ) -> Result<HandleDownloadRegistrado, Recusa> {
        let (caminho_vps, nome, _) = resolver_origem_vps(
            &self.pasta_dados,
            &req.email,
            req.usuario.as_deref(),
            &req.origem,
            self.max_arquivo_bytes,
        )?;
        let (sha256, tamanho) = sha256_arquivo_stream(&caminho_vps)?;
        let destino_pc = destino_relativo_pc_seguro(req.destino_pc.as_deref(), &nome)?;
        let id = gerar_hex_16()?;
        let handle = HandleDownloadPonte {
            no_id: req.no_id,
            email: req.email,
            tarefa_id: None,
            nome: nome.clone(),
            destino_pc: destino_pc.clone(),
            extrair: req.extrair,
            caminho_vps: caminho_vps.clone(),
            tamanho,
            sha256: sha256.clone(),
            criado_em: agora_ms,
            expira_em: agora_ms + TTL_HANDLE_DOWNLOAD_MS,
        };
        let mut guard = self
            .estado
            .lock()
            .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
        guard.downloads.insert(id.clone(), handle);
        Ok(HandleDownloadRegistrado {
            id,
            nome,
            destino_pc,
            extrair: req.extrair,
            tamanho,
            sha256,
            caminho_vps: caminho_vps.to_string_lossy().into_owned(),
        })
    }

    pub fn servir_download(
        &self,
        id: &str,
        no_id: i64,
        cabecalhos: &HeaderMap,
        apenas_head: bool,
        agora_ms: i64,
    ) -> Result<Response, Recusa> {
        if !id_hex_valido(id) {
            return Err(Recusa::nova(400, "ID de arquivo inválido."));
        }
        let h = {
            let mut guard = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
            let Some(h) = guard.downloads.get(id).cloned() else {
                return Err(Recusa::nova(
                    404,
                    "Arquivo da ponte não encontrado ou não pertence a este computador.",
                ));
            };
            if h.no_id != no_id {
                return Err(Recusa::nova(
                    404,
                    "Arquivo da ponte não encontrado ou não pertence a este computador.",
                ));
            }
            if h.expira_em <= agora_ms {
                guard.downloads.remove(id);
                return Err(Recusa::nova(410, "Link de transferência da ponte expirou."));
            }
            h
        };

        let meta = match fs::symlink_metadata(&h.caminho_vps) {
            Ok(m) => m,
            Err(_) => {
                if let Ok(mut guard) = self.estado.lock() {
                    guard.downloads.remove(id);
                }
                return Err(Recusa::nova(
                    404,
                    "Arquivo não está mais disponível na VPS.",
                ));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(Recusa::nova(400, "Arquivo da ponte inválido."));
        }
        if h.tamanho == 0 {
            return Err(Recusa::nova(400, "Arquivo da ponte está vazio."));
        }

        let range_hdr = cabecalhos
            .get(axum::http::header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");

        let mut ini: u64 = 0;
        let mut fim: u64 = h.tamanho - 1;
        let mut parcial = false;

        if !range_hdr.is_empty() && range_hdr.starts_with("bytes=") {
            match parsear_range(range_hdr, h.tamanho) {
                Some((s, e)) => {
                    ini = s;
                    fim = e;
                    parcial = true;
                }
                None => {
                    let mut resp = Response::new(Body::from(
                        serde_json::json!({ "erro": "Intervalo Range inválido." }).to_string(),
                    ));
                    *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                    if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{}", h.tamanho)) {
                        resp.headers_mut()
                            .insert(axum::http::header::CONTENT_RANGE, hv);
                    }
                    resp.headers_mut().insert(
                        axum::http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json; charset=utf-8"),
                    );
                    return Ok(resp);
                }
            }
        }

        let len = fim - ini + 1;
        let ascii_nome: String = h
            .nome
            .chars()
            .map(|c| {
                if c.is_ascii() && (0x20..=0x7e).contains(&(c as u32)) && c != '"' && c != '\\' {
                    c
                } else {
                    '_'
                }
            })
            .collect();

        let body = if apenas_head {
            Body::empty()
        } else {
            let mut arquivo = File::open(&h.caminho_vps).map_err(|e| {
                Recusa::erro_interno(format!("Falha ao abrir arquivo da ponte: {e}"))
            })?;
            arquivo
                .seek(SeekFrom::Start(ini))
                .map_err(|e| Recusa::erro_interno(format!("Falha ao posicionar leitura: {e}")))?;
            Body::from_stream(FaixaArquivoStream {
                arquivo,
                restante: len,
            })
        };

        let mut resp = Response::new(body);
        *resp.status_mut() = if parcial {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        let hdrs = resp.headers_mut();
        hdrs.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        hdrs.insert(
            axum::http::header::ACCEPT_RANGES,
            HeaderValue::from_static("bytes"),
        );
        hdrs.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        hdrs.insert(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{ascii_nome}\"")) {
            hdrs.insert(axum::http::header::CONTENT_DISPOSITION, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&h.sha256) {
            hdrs.insert(HeaderName::from_static("x-orq-sha256"), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&h.tamanho.to_string()) {
            hdrs.insert(HeaderName::from_static("x-orq-size"), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
            hdrs.insert(axum::http::header::CONTENT_LENGTH, hv);
        }
        if parcial
            && let Ok(hv) = HeaderValue::from_str(&format!("bytes {ini}-{fim}/{}", h.tamanho))
        {
            hdrs.insert(axum::http::header::CONTENT_RANGE, hv);
        }
        Ok(resp)
    }

    pub fn iniciar_upload(
        &self,
        req: PedidoIniciarUpload<'_>,
    ) -> Result<RespostaIniciarUpload, Recusa> {
        let no_id = req.no_id;
        let email = req.email;
        let usuario = req.usuario;
        let tarefa_id = req.tarefa_id;
        let nome = nome_arquivo_ponte(req.nome_cru);
        let tamanho = req.tamanho;
        let sha256_cru = req.sha256_cru;
        let agora_ms = req.agora_ms;
        if tamanho > self.max_arquivo_bytes {
            return Err(Recusa::nova(
                413,
                format!(
                    "Tamanho fora do limite da ponte (máx. {} MB).",
                    self.max_arquivo_bytes / MB
                ),
            ));
        }
        let sha = sha256_cru.trim().to_ascii_lowercase();
        if !sha256_valido(&sha) {
            return Err(Recusa::nova(400, "SHA-256 esperado inválido (64 hex)."));
        }

        {
            let guard = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
            if guard.uploads.len() >= MAX_UPLOADS_SIMULTANEOS {
                return Err(Recusa::nova(
                    429,
                    "Muitos uploads simultâneos na ponte. Aguarde concluir.",
                ));
            }
        }

        let raiz_geral = self.pasta_dados.join("ponte-arquivos");
        let usado = somar_bytes_pasta(&raiz_geral, 4);
        if usado.saturating_add(tamanho) > self.max_quota_bytes {
            self.limpar_expirados_interno(true, &HashSet::new(), agora_ms);
            let usado_depois = somar_bytes_pasta(&raiz_geral, 4);
            if usado_depois.saturating_add(tamanho) > self.max_quota_bytes {
                return Err(Recusa::nova(
                    507,
                    format!(
                        "Cota temporária da ponte de arquivos cheia ({} MB).",
                        self.max_quota_bytes / MB
                    ),
                ));
            }
        }

        let dirs = pasta_ponte_usuario(&self.pasta_dados, email, usuario)?;
        let dir_job = dirs.saidas.join(format!("job-{tarefa_id}"));
        criar_dir_seguro(&dir_job)?;

        let upload_id = gerar_hex_16()?;
        let caminho_parcial = dir_job.join(format!(".parcial-{upload_id}-{nome}"));
        let caminho_final = caminho_unico(&dir_job, &nome);
        let nome_final = caminho_final
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&nome)
            .to_owned();

        criar_arquivo_exclusivo(&caminho_parcial)?;

        let sess = SessaoUploadPonte {
            upload_id: upload_id.clone(),
            no_id,
            email: email.to_owned(),
            usuario_pasta: pasta_usuario_id(email, usuario),
            tarefa_id,
            nome: nome_final.clone(),
            caminho_parcial,
            caminho_final,
            tamanho_esperado: tamanho,
            sha256_esperado: sha,
            recebido: 0,
            hasher: Sha256::new(),
            ocupado: false,
            criado_em: agora_ms,
            atualizado_em: agora_ms,
        };

        let mut guard = self
            .estado
            .lock()
            .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
        guard.uploads.insert(upload_id.clone(), sess);

        Ok(RespostaIniciarUpload {
            ok: true,
            upload_id,
            chunk_max_bytes: CHUNK_MAX_BYTES,
            nome: nome_final,
        })
    }

    pub fn receber_parte(
        &self,
        upload_id: &str,
        no_id: i64,
        offset: u64,
        dados_parte: &[u8],
        agora_ms: i64,
    ) -> Result<RespostaParteUpload, Recusa> {
        if !id_hex_valido(upload_id) {
            return Err(Recusa::nova(400, "ID de upload inválido."));
        }
        if dados_parte.len() > CHUNK_MAX_BYTES {
            return Err(Recusa::nova(
                413,
                format!("Parte excede {} MB.", CHUNK_MAX_BYTES as u64 / MB),
            ));
        }

        let (caminho_parcial, recebido_antes, tamanho_esperado, mut hasher_copia) = {
            let mut guard = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
            let Some(sess) = guard.uploads.get_mut(upload_id) else {
                return Err(Recusa::nova(
                    404,
                    "Sessão de upload da ponte não encontrada.",
                ));
            };
            if sess.no_id != no_id {
                return Err(Recusa::nova(
                    404,
                    "Sessão de upload da ponte não encontrada.",
                ));
            }
            if sess.ocupado {
                return Err(Recusa::nova(
                    409,
                    "Este upload já está gravando outra parte; aguarde em série.",
                ));
            }
            if offset != sess.recebido {
                return Ok(RespostaParteUpload {
                    ok: false,
                    status: 409,
                    erro: Some(format!(
                        "Offset fora de ordem: esperado {}, recebido {}.",
                        sess.recebido, offset
                    )),
                    upload_id: upload_id.to_owned(),
                    recebido: sess.recebido,
                    restante: sess.tamanho_esperado.saturating_sub(sess.recebido),
                });
            }
            if sess.recebido.saturating_add(dados_parte.len() as u64) > sess.tamanho_esperado {
                return Err(Recusa::nova(413, "Upload ultrapassou o tamanho declarado."));
            }
            sess.ocupado = true;
            (
                sess.caminho_parcial.clone(),
                sess.recebido,
                sess.tamanho_esperado,
                sess.hasher.clone(),
            )
        };

        let resultado_io = (|| -> Result<(), String> {
            let mut arq = OpenOptions::new()
                .append(true)
                .open(&caminho_parcial)
                .map_err(|e| format!("Falha ao abrir arquivo parcial: {e}"))?;
            arq.write_all(dados_parte)
                .map_err(|e| format!("Falha ao gravar parte do upload: {e}"))?;
            hasher_copia.update(dados_parte);
            Ok(())
        })();

        let mut guard = self
            .estado
            .lock()
            .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
        if let Some(sess) = guard.uploads.get_mut(upload_id) {
            sess.ocupado = false;
            match resultado_io {
                Ok(()) => {
                    sess.hasher = hasher_copia;
                    sess.recebido = recebido_antes.saturating_add(dados_parte.len() as u64);
                    sess.atualizado_em = agora_ms;
                    return Ok(RespostaParteUpload {
                        ok: true,
                        status: 200,
                        erro: None,
                        upload_id: upload_id.to_owned(),
                        recebido: sess.recebido,
                        restante: tamanho_esperado.saturating_sub(sess.recebido),
                    });
                }
                Err(msg) => {
                    if let Ok(arq) = OpenOptions::new().write(true).open(&sess.caminho_parcial) {
                        let _ = arq.set_len(recebido_antes);
                    }
                    return Err(Recusa::nova(400, msg));
                }
            }
        }
        Err(Recusa::nova(
            404,
            "Sessão de upload da ponte não encontrada.",
        ))
    }

    pub fn fechar_upload(
        &self,
        upload_id: &str,
        no_id: i64,
    ) -> Result<RespostaFecharUpload, Recusa> {
        if !id_hex_valido(upload_id) {
            return Err(Recusa::nova(400, "ID de upload inválido."));
        }
        let sess = {
            let mut guard = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Lock da ponte de arquivos corrompido."))?;
            let Some(sess) = guard.uploads.get(upload_id) else {
                return Err(Recusa::nova(
                    404,
                    "Sessão de upload da ponte não encontrada.",
                ));
            };
            if sess.no_id != no_id {
                return Err(Recusa::nova(
                    404,
                    "Sessão de upload da ponte não encontrada.",
                ));
            }
            if sess.ocupado {
                return Err(Recusa::nova(409, "Upload ainda recebendo dados."));
            }
            guard
                .uploads
                .remove(upload_id)
                .ok_or_else(|| Recusa::nova(404, "Sessão de upload da ponte não encontrada."))?
        };

        if sess.recebido != sess.tamanho_esperado {
            let _ = fs::remove_file(&sess.caminho_parcial);
            return Err(Recusa::nova(
                400,
                format!(
                    "Upload incompleto: recebido {} de {} bytes.",
                    sess.recebido, sess.tamanho_esperado
                ),
            ));
        }

        let sha_real = bytes_para_hex(&sess.hasher.finalize());
        if sha_real != sess.sha256_esperado {
            let _ = fs::remove_file(&sess.caminho_parcial);
            return Err(Recusa::nova(
                422,
                format!(
                    "SHA-256 não confere (esperado {}, recebido {}).",
                    &sess.sha256_esperado[..12.min(sess.sha256_esperado.len())],
                    &sha_real[..12.min(sha_real.len())]
                ),
            ));
        }

        ajustar_permissoes_arquivo(&sess.caminho_parcial);
        fs::rename(&sess.caminho_parcial, &sess.caminho_final).map_err(|e| {
            Recusa::erro_interno(format!("Falha ao finalizar arquivo da ponte: {e}"))
        })?;

        Ok(RespostaFecharUpload {
            ok: true,
            tarefa_id: sess.tarefa_id,
            nome: sess.nome,
            caminho_vps: sess.caminho_final.to_string_lossy().into_owned(),
            tamanho: sess.recebido,
            sha256: sha_real,
        })
    }

    fn limpar_expirados_interno(
        &self,
        forcar: bool,
        protegidos_externos: &HashSet<String>,
        agora_ms: i64,
    ) {
        let mut protegidos = HashSet::<PathBuf>::new();
        {
            let Ok(mut guard) = self.estado.lock() else {
                return;
            };
            if !forcar && agora_ms.saturating_sub(guard.ultima_limpeza) < 5 * 60_000 {
                return;
            }
            guard.ultima_limpeza = agora_ms;
            guard.downloads.retain(|_, h| h.expira_em > agora_ms);

            let mut expirados_upload = Vec::new();
            guard.uploads.retain(|_, u| {
                if agora_ms.saturating_sub(u.atualizado_em) > TTL_UPLOAD_PARCIAL_MS {
                    expirados_upload.push(u.caminho_parcial.clone());
                    false
                } else {
                    true
                }
            });
            for cam in expirados_upload {
                let _ = fs::remove_file(cam);
            }

            for h in guard.downloads.values() {
                proteger_caminho(&mut protegidos, &h.caminho_vps);
            }
            for u in guard.uploads.values() {
                proteger_caminho(&mut protegidos, &u.caminho_parcial);
            }
        }

        for c in protegidos_externos {
            if !c.is_empty() {
                proteger_caminho(&mut protegidos, Path::new(c));
            }
        }

        let raiz_geral = self.pasta_dados.join("ponte-arquivos");
        if raiz_geral.exists() {
            varrer_expirados(&raiz_geral, 4, agora_ms, &protegidos);
        }
    }
}

impl PortaArquivosPonte for ServicoPonteArquivos {
    fn registrar_download<'a>(
        &'a self,
        req: EntradaDownloadReq,
    ) -> FutDesktop<'a, Result<HandleDownloadRegistrado, Recusa>> {
        Box::pin(async move {
            let agora_ms = crate::nucleo::agora_ms();
            self.registrar_download_sync(req, agora_ms)
        })
    }

    fn remover_download(&self, handle_id: &str) {
        if let Ok(mut guard) = self.estado.lock() {
            guard.downloads.remove(handle_id);
        }
    }

    fn vincular_tarefa(&self, handle_id: &str, tarefa_id: i64) {
        if let Ok(mut guard) = self.estado.lock()
            && let Some(h) = guard.downloads.get_mut(handle_id)
        {
            h.tarefa_id = Some(tarefa_id);
        }
    }

    fn reidratar_download(&self, info: ReidratacaoDownload) -> bool {
        if !id_hex_valido(&info.id) {
            return false;
        }
        let sha = info.sha256.trim().to_ascii_lowercase();
        if !sha256_valido(&sha) {
            return false;
        }
        let Ok(dirs) = pasta_ponte_usuario(&self.pasta_dados, &info.email, info.usuario.as_deref())
        else {
            return false;
        };
        let uid = pasta_usuario_id(&info.email, info.usuario.as_deref());
        let pasta_anexos = self.pasta_dados.join("anexos").join(&uid);
        let pasta_drive = self.pasta_dados.join("drive").join("atual");
        let raizes: Vec<PathBuf> = [dirs.raiz, pasta_anexos, pasta_drive]
            .into_iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect();

        let caminho_raw = Path::new(&info.caminho_vps);
        let Ok(meta) = fs::symlink_metadata(caminho_raw) else {
            return false;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() == 0
            || meta.len() > self.max_arquivo_bytes
        {
            return false;
        }
        let Ok(real_alvo) = fs::canonicalize(caminho_raw) else {
            return false;
        };
        if !raizes.iter().any(|r| dentro_de_raiz(&real_alvo, r)) {
            return false;
        }

        let nome = nome_arquivo_ponte(&info.nome);
        let Ok(destino_pc) = destino_relativo_pc_seguro(Some(&info.destino_pc), &nome) else {
            return false;
        };
        let agora_ms = crate::nucleo::agora_ms();
        let handle = HandleDownloadPonte {
            no_id: info.no_id,
            email: info.email,
            tarefa_id: Some(info.tarefa_id),
            nome,
            destino_pc,
            extrair: info.extrair,
            caminho_vps: real_alvo,
            tamanho: meta.len(),
            sha256: sha,
            criado_em: agora_ms,
            expira_em: agora_ms + TTL_HANDLE_DOWNLOAD_MS,
        };
        if let Ok(mut guard) = self.estado.lock() {
            guard.downloads.insert(info.id, handle);
            true
        } else {
            false
        }
    }

    fn limpar_expirados(&self, protegidos: &HashSet<String>) {
        let agora_ms = crate::nucleo::agora_ms();
        self.limpar_expirados_interno(false, protegidos, agora_ms);
    }
}

struct FaixaArquivoStream {
    arquivo: File,
    restante: u64,
}

impl Stream for FaixaArquivoStream {
    type Item = Result<axum::body::Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.restante == 0 {
            return Poll::Ready(None);
        }
        let a_ler = self.restante.min(STREAM_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0u8; a_ler];
        match self.arquivo.read(&mut buf) {
            Ok(0) => {
                self.restante = 0;
                Poll::Ready(None)
            }
            Ok(n) => {
                buf.truncate(n);
                self.restante = self.restante.saturating_sub(n as u64);
                Poll::Ready(Some(Ok(axum::body::Bytes::from(buf))))
            }
            Err(e) => {
                self.restante = 0;
                Poll::Ready(Some(Err(e)))
            }
        }
    }
}

pub fn pasta_usuario_id(email: &str, usuario: Option<&str>) -> String {
    let u = usuario.unwrap_or("").trim();
    if !u.is_empty()
        && u.len() <= 64
        && u != "."
        && u != ".."
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return u.to_owned();
    }
    let mut hasher = Sha256::new();
    hasher.update(email.as_bytes());
    let hex = bytes_para_hex(&hasher.finalize());
    format!("p-{}", &hex[..12])
}

pub fn pasta_ponte_usuario(
    pasta_dados: &Path,
    email: &str,
    usuario: Option<&str>,
) -> Result<PastasPonteUsuario, Recusa> {
    let raiz = pasta_dados
        .join("ponte-arquivos")
        .join(pasta_usuario_id(email, usuario));
    let entradas = raiz.join("entradas");
    let saidas = raiz.join("saidas");
    let recibos = raiz.join("recibos");
    for d in [&raiz, &entradas, &saidas, &recibos] {
        criar_dir_seguro(d)?;
    }
    Ok(PastasPonteUsuario {
        raiz,
        entradas,
        saidas,
        recibos,
    })
}

pub fn nome_arquivo_ponte(cru: &str) -> String {
    let base_raw = cru.rsplit(['/', '\\']).next().unwrap_or("");
    let limpo: String = base_raw
        .chars()
        .map(|c| {
            let code = c as u32;
            if code < 0x20 || code == 0x7f || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let sem_pontos = limpo.trim_start_matches('.').trim();
    let total_chars = sem_pontos.chars().count();
    let recortado: String = if total_chars > 140 {
        sem_pontos.chars().skip(total_chars - 140).collect()
    } else {
        sem_pontos.to_owned()
    };
    if recortado.is_empty() || recortado == "." || recortado == ".." {
        "arquivo.bin".to_owned()
    } else {
        recortado
    }
}

pub fn destino_relativo_pc_seguro(
    cru: Option<&str>,
    nome_fallback: &str,
) -> Result<String, Recusa> {
    let raw = cru
        .unwrap_or("")
        .trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_owned();
    if raw.is_empty() {
        return Ok(nome_arquivo_ponte(nome_fallback));
    }
    if raw == "." || raw == "./" {
        return Ok(".".to_owned());
    }
    let partes: Vec<&str> = raw
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if partes.is_empty() || partes.len() > 12 {
        return Err(Recusa::nova(400, "Destino no PC inválido."));
    }
    for p in &partes {
        let proibido = *p == ".."
            || p.starts_with('.')
            || p.chars().count() > 140
            || p.chars().any(|c| {
                let code = c as u32;
                code < 0x20 || code == 0x7f || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
            });
        if proibido {
            return Err(Recusa::nova(
                400,
                format!("Trecho de destino no PC não permitido: \"{p}\"."),
            ));
        }
    }
    Ok(partes.join("/"))
}

pub fn resolver_origem_vps(
    pasta_dados: &Path,
    email: &str,
    usuario: Option<&str>,
    origem_crua: &str,
    max_arquivo_bytes: u64,
) -> Result<(PathBuf, String, u64), Recusa> {
    let origem = origem_crua.trim();
    if origem.is_empty() {
        return Err(Recusa::nova(
            400,
            "Informe o caminho de origem do arquivo na VPS.",
        ));
    }
    if origem.contains('\0') {
        return Err(Recusa::nova(400, "Caminho de origem inválido."));
    }
    if Path::new(origem)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(Recusa::nova(400, "Caminho de origem não pode conter '..'."));
    }

    let dirs = pasta_ponte_usuario(pasta_dados, email, usuario)?;
    let uid = pasta_usuario_id(email, usuario);
    let pasta_anexos = pasta_dados.join("anexos").join(&uid);
    let pasta_drive = pasta_dados.join("drive").join("atual");
    let raizes_permitidas: Vec<PathBuf> = [&dirs.raiz, &pasta_anexos, &pasta_drive]
        .into_iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();

    let mut candidatos = Vec::new();
    if let Some(rest) = origem.strip_prefix("drive:") {
        let limpo = rest.trim_start_matches('/');
        if Path::new(limpo)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(Recusa::nova(400, "Caminho de origem inválido."));
        }
        candidatos.push(pasta_drive.join(limpo));
    } else if Path::new(origem).is_absolute() {
        candidatos.push(PathBuf::from(origem));
    } else {
        let limpo = origem.trim_start_matches('/');
        candidatos.push(dirs.entradas.join(limpo));
        candidatos.push(dirs.raiz.join(limpo));
        candidatos.push(pasta_anexos.join(limpo));
        candidatos.push(pasta_drive.join(limpo));
    }

    let mut achado: Option<(PathBuf, fs::Metadata)> = None;
    for cand in candidatos {
        if let Ok(meta) = fs::symlink_metadata(&cand) {
            achado = Some((cand, meta));
            break;
        }
    }

    let Some((cand, meta)) = achado else {
        return Err(Recusa::nova(
            404,
            format!(
                "Arquivo \"{origem}\" não encontrado na área de troca da VPS. Copie para {} e informe esse caminho.",
                dirs.entradas.display()
            ),
        ));
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Recusa::nova(
            400,
            format!(
                "A entrada \"{origem}\" precisa ser um arquivo comum (atalho/pasta não aceitos)."
            ),
        ));
    }

    let real_alvo = fs::canonicalize(&cand).map_err(|_| {
        Recusa::nova(
            400,
            format!("Arquivo \"{origem}\" está fora da pasta acessível ao app."),
        )
    })?;
    if !raizes_permitidas
        .iter()
        .any(|r| dentro_de_raiz(&real_alvo, r))
    {
        return Err(Recusa::nova(
            400,
            format!(
                "Arquivo \"{origem}\" está fora da pasta acessível ao app. Copie-o antes para {}.",
                dirs.entradas.display()
            ),
        ));
    }

    if meta.len() == 0 {
        let nome = real_alvo
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("arquivo");
        return Err(Recusa::nova(400, format!("Arquivo \"{nome}\" está vazio.")));
    }
    if meta.len() > max_arquivo_bytes {
        let nome = real_alvo
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("arquivo");
        return Err(Recusa::nova(
            413,
            format!(
                "Arquivo \"{nome}\" passa do limite de {} MB da ponte.",
                max_arquivo_bytes / MB
            ),
        ));
    }

    let nome = nome_arquivo_ponte(
        real_alvo
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("arquivo.bin"),
    );
    Ok((real_alvo, nome, meta.len()))
}

fn dentro_de_raiz(alvo: &Path, raiz: &Path) -> bool {
    alvo == raiz || alvo.starts_with(raiz)
}

fn sha256_arquivo_stream(caminho: &Path) -> Result<(String, u64), Recusa> {
    let mut f = File::open(caminho)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler arquivo da ponte: {e}")))?;
    let mut hasher = Sha256::new();
    let mut tamanho: u64 = 0;
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Recusa::erro_interno(format!("Falha ao calcular SHA-256: {e}")))?;
        if n == 0 {
            break;
        }
        tamanho = tamanho.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((bytes_para_hex(&hasher.finalize()), tamanho))
}

fn parsear_range(range: &str, tamanho: u64) -> Option<(u64, u64)> {
    let spec = range.strip_prefix("bytes=")?;
    let (esq, dir) = spec.split_once('-')?;
    if esq.is_empty() && dir.is_empty() {
        return None;
    }
    if !esq.bytes().all(|b| b.is_ascii_digit()) || !dir.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (ini, fim) = if esq.is_empty() {
        let sufixo = dir.parse::<u64>().ok()?;
        if sufixo == 0 {
            return None;
        }
        (tamanho.saturating_sub(sufixo), tamanho - 1)
    } else if dir.is_empty() {
        let ini = esq.parse::<u64>().ok()?;
        (ini, tamanho - 1)
    } else {
        let ini = esq.parse::<u64>().ok()?;
        let fim = dir.parse::<u64>().ok()?.min(tamanho - 1);
        (ini, fim)
    };
    if ini > fim || ini >= tamanho {
        return None;
    }
    Some((ini, fim))
}

fn listar_pasta_ponte(base: &Path, prof: usize) -> Vec<ArquivoListadoPonte> {
    let mut saida = Vec::new();
    andar_pasta_ponte(base, base, prof, &mut saida);
    saida.sort_by_key(|a| std::cmp::Reverse(a.modificado_em));
    saida
}

fn andar_pasta_ponte(base: &Path, atual: &Path, prof: usize, saida: &mut Vec<ArquivoListadoPonte>) {
    if saida.len() >= 40 {
        return;
    }
    let Ok(ents) = fs::read_dir(atual) else {
        return;
    };
    for ent in ents.flatten() {
        if saida.len() >= 40 {
            break;
        }
        let nome_os = ent.file_name();
        let nome_str = nome_os.to_string_lossy();
        if nome_str.starts_with('.') {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let full = ent.path();
        if ft.is_dir() {
            if prof > 0 {
                andar_pasta_ponte(base, &full, prof - 1, saida);
            }
        } else if ft.is_file()
            && let Ok(meta) = fs::metadata(&full)
        {
            let rel = full
                .strip_prefix(base)
                .unwrap_or(&full)
                .to_string_lossy()
                .into_owned();
            let mod_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            saida.push(ArquivoListadoPonte {
                nome: rel,
                caminho: full.to_string_lossy().into_owned(),
                tamanho: meta.len(),
                modificado_em: mod_ms,
            });
        }
    }
}

fn somar_bytes_pasta(dir: &Path, prof: usize) -> u64 {
    let Ok(ents) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total: u64 = 0;
    for ent in ents.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = ent.path();
        if ft.is_dir() {
            if prof > 0 {
                total = total.saturating_add(somar_bytes_pasta(&p, prof - 1));
            }
        } else if ft.is_file()
            && let Ok(meta) = fs::metadata(&p)
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn caminho_unico(dir: &Path, nome: &str) -> PathBuf {
    let alvo = dir.join(nome);
    if !alvo.exists() {
        return alvo;
    }
    let p = Path::new(nome);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(nome);
    let ext = p.extension().and_then(|s| s.to_str());
    for i in 2..1000 {
        let cand_nome = match ext {
            Some(e) if !e.is_empty() => format!("{stem}-{i}.{e}"),
            _ => format!("{stem}-{i}"),
        };
        let cand = dir.join(cand_nome);
        if !cand.exists() {
            return cand;
        }
    }
    let sufixo = gerar_hex_16().unwrap_or_else(|_| "dup".to_owned());
    dir.join(format!("{}-{nome}", &sufixo[..8.min(sufixo.len())]))
}

fn proteger_caminho(protegidos: &mut HashSet<PathBuf>, cam: &Path) {
    protegidos.insert(cam.to_path_buf());
    if let Ok(real) = fs::canonicalize(cam) {
        protegidos.insert(real);
    }
}

fn varrer_expirados(dir: &Path, prof: usize, agora_ms: i64, protegidos: &HashSet<PathBuf>) {
    let Ok(ents) = fs::read_dir(dir) else {
        return;
    };
    for ent in ents.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = ent.path();
        if ft.is_dir() {
            if prof > 0 {
                varrer_expirados(&p, prof - 1, agora_ms, protegidos);
            }
            if prof < 3 {
                let nome = ent.file_name();
                let ns = nome.to_string_lossy();
                if !matches!(ns.as_ref(), "entradas" | "saidas" | "recibos")
                    && let Ok(mut rd) = fs::read_dir(&p)
                    && rd.next().is_none()
                {
                    let _ = fs::remove_dir(&p);
                }
            }
        } else if ft.is_file() {
            if protegidos.contains(&p) {
                continue;
            }
            if let Ok(real) = fs::canonicalize(&p)
                && protegidos.contains(&real)
            {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p)
                && let Ok(mtime) = meta.modified()
                && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
            {
                let idade = agora_ms.saturating_sub(dur.as_millis() as i64);
                let ttl = if ent.file_name().to_string_lossy().starts_with(".parcial-") {
                    TTL_UPLOAD_PARCIAL_MS
                } else {
                    TTL_PONTE_MS
                };
                if idade > ttl {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

fn id_hex_valido(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_valido(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn gerar_hex_16() -> Result<String, Recusa> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao gerar ID aleatório: {e}")))?;
    Ok(bytes_para_hex(&bytes))
}

fn bytes_para_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn criar_dir_seguro(dir: &Path) -> Result<(), Recusa> {
    fs::create_dir_all(dir)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao criar pasta da ponte: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o770));
    }
    Ok(())
}

fn criar_arquivo_exclusivo(cam: &Path) -> Result<(), Recusa> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o660);
    }
    opts.open(cam)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao criar arquivo parcial: {e}")))?;
    Ok(())
}

fn ajustar_permissoes_arquivo(cam: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(cam, fs::Permissions::from_mode(0o660));
    }
    let _ = cam;
}
