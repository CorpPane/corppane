//! Sessões de upload retomável (`<= 200 MiB`), verificação integral `SHA-256`, limpeza de
//! órfãos expirados, mídias opacas `>= 128 bits` e validador rigoroso de HTTP `Range 206`/`416`
//! com `ETag` forte (`CM-32`, `CM-34`, `CTM-31`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

/// Flag `O_NOFOLLOW` específico da arquitetura em sistemas Unix (100% seguro, sem dependência `libc`).
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "s390x",
    )
))]
const O_NOFOLLOW_UNIX: i32 = 0o400_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc64",
        target_arch = "powerpc",
    )
))]
const O_NOFOLLOW_UNIX: i32 = 0o100_000;

#[cfg(target_os = "macos")]
const O_NOFOLLOW_UNIX: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc64",
                target_arch = "powerpc",
            )
        ),
        target_os = "macos"
    ))
))]
const O_NOFOLLOW_UNIX: i32 = 0;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use super::{
    ErroClienteNativo, eh_hex_sha256, gerar_id_hex_128bits, igual_tempo_constante_str,
    iniciar_tx_imediata, tem_controle_c0_c1,
};

/// Teto padrão de upload de clientes nativos (`200 MiB = 209_715_200 bytes`, `CM-32`).
pub const TETO_UPLOAD_PADRAO_BYTES: u64 = 209_715_200;

/// Teto absoluto suportado pela tabela `uploads_sessoes` para `arquivo_area` (`2 GiB`).
pub const TETO_UPLOAD_AREA_MAX_BYTES: u64 = 2_147_483_648;

/// Teto máximo de um único chunk (`8 MiB`).
pub const TETO_CHUNK_UPLOAD_BYTES: usize = 8 * 1024 * 1024;

/// TTL máximo de uma sessão de upload retomável (`24 h`, alinhado à migração `049`).
pub const TTL_UPLOAD_S: i64 = 86_400;

/// Cota máxima de sessões de upload abertas simultaneamente por pessoa (`CM-32.3`).
pub const MAX_SESSOES_UPLOAD_PESSOA: i64 = 8;

/// Cota máxima de bytes reservados simultaneamente por pessoa (`2 GiB`).
pub const MAX_BYTES_UPLOAD_PESSOA: i64 = 2_147_483_648;

/// Cota máxima global de sessões de upload abertas simultaneamente (`CM-32.3`).
pub const MAX_SESSOES_UPLOAD_GLOBAL: i64 = 64;

/// Destino fechado de upload (`uploads_sessoes.destino` na migração `049`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoUpload {
    Anexo,
    Drive,
    ArquivoArea,
    Ditado,
}

impl DestinoUpload {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Anexo => "anexo",
            Self::Drive => "drive",
            Self::ArquivoArea => "arquivo_area",
            Self::Ditado => "ditado",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "anexo" => Some(Self::Anexo),
            "drive" => Some(Self::Drive),
            "arquivo_area" => Some(Self::ArquivoArea),
            "ditado" => Some(Self::Ditado),
            _ => None,
        }
    }
}

/// Política de conflito de caminho de destino (`uploads_sessoes.politica_conflito`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaConflitoUpload {
    Falhar,
    Substituir,
    ManterAmbos,
    Pular,
}

impl PoliticaConflitoUpload {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Falhar => "falhar",
            Self::Substituir => "substituir",
            Self::ManterAmbos => "manter_ambos",
            Self::Pular => "pular",
        }
    }
}

/// Configuração de cotas e teto de tamanho do gerenciador de uploads.
#[derive(Debug, Clone, Copy)]
pub struct ConfigUpload {
    pub teto_padrao_bytes: u64,
    pub teto_arquivo_area_bytes: u64,
    pub max_sessoes_pessoa: i64,
    pub max_bytes_pessoa: i64,
    pub max_sessoes_global: i64,
    pub ttl_s: i64,
}

impl Default for ConfigUpload {
    fn default() -> Self {
        Self {
            teto_padrao_bytes: TETO_UPLOAD_PADRAO_BYTES,
            teto_arquivo_area_bytes: TETO_UPLOAD_PADRAO_BYTES,
            max_sessoes_pessoa: MAX_SESSOES_UPLOAD_PESSOA,
            max_bytes_pessoa: MAX_BYTES_UPLOAD_PESSOA,
            max_sessoes_global: MAX_SESSOES_UPLOAD_GLOBAL,
            ttl_s: TTL_UPLOAD_S,
        }
    }
}

/// Armazém plugável dos bytes temporários (staging) de upload retomável.
pub trait ArmazemUpload: Send + Sync {
    fn criar_staging(&self, upload_id: &str) -> Result<(), ErroClienteNativo>;
    fn gravar_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        dados: &[u8],
    ) -> Result<(), ErroClienteNativo>;
    /// Reverte o arquivo de staging para `tamanho` bytes quando a transação SQL falha após
    /// `gravar_chunk` (`M1-06`).
    fn truncar_staging(&self, upload_id: &str, tamanho: u64) -> Result<(), ErroClienteNativo>;
    fn calcular_sha256_completo(
        &self,
        upload_id: &str,
        tamanho_esperado: u64,
    ) -> Result<String, ErroClienteNativo>;
    /// Remove o arquivo de staging se existir. Devolve `Ok(true)` quando removeu um arquivo
    /// presente e `Ok(false)` quando já não existia (`NotFound`).
    fn remover_staging(&self, upload_id: &str) -> Result<bool, ErroClienteNativo>;
}

fn validar_upload_id_seguro(upload_id: &str) -> Result<(), ErroClienteNativo> {
    if upload_id.len() != 32
        || !upload_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_id_invalido",
            "identificador de upload inválido",
        ));
    }
    Ok(())
}

fn validar_arquivo_regular_nao_symlink(caminho: &Path) -> Result<(), ErroClienteNativo> {
    let meta = fs::symlink_metadata(caminho).map_err(|e| {
        ErroClienteNativo::erro_interno(
            "upload_staging_meta",
            format!("falha ao inspecionar staging: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ErroClienteNativo::proibido(
            "upload_staging_inseguro",
            "arquivo de staging inválido ou symlink recusado",
        ));
    }
    Ok(())
}

/// Implementação segura em disco para staging de uploads retomáveis (diretório `0o700`,
/// arquivo `0o600` criado atomicamente e abertura com `O_NOFOLLOW` em Unix).
#[derive(Debug, Clone)]
pub struct ArmazemUploadDisco {
    raiz: PathBuf,
}

impl ArmazemUploadDisco {
    pub fn novo(raiz: impl AsRef<Path>) -> Result<Self, ErroClienteNativo> {
        let dir = raiz.as_ref().to_path_buf();
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ErroClienteNativo::proibido(
                        "upload_dir_inseguro",
                        "pasta de staging não pode ser symlink nem arquivo regular",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    builder.mode(0o700);
                }
                builder.create(&dir).map_err(|err| {
                    ErroClienteNativo::erro_interno(
                        "upload_dir_falha",
                        format!("falha ao criar pasta de staging de upload: {err}"),
                    )
                })?;
            }
            Err(e) => {
                return Err(ErroClienteNativo::erro_interno(
                    "upload_dir_falha",
                    format!("falha ao inspecionar pasta de staging de upload: {e}"),
                ));
            }
        }
        #[cfg(unix)]
        {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                ErroClienteNativo::erro_interno(
                    "upload_dir_perm",
                    format!("falha ao restringir permissão 0700 da pasta de staging: {e}"),
                )
            })?;
        }
        Ok(Self { raiz: dir })
    }

    fn verificar_raiz_segura(&self) -> Result<(), ErroClienteNativo> {
        let meta = fs::symlink_metadata(&self.raiz).map_err(|e| {
            ErroClienteNativo::erro_interno(
                "upload_dir_falha",
                format!("pasta de staging indisponível: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ErroClienteNativo::proibido(
                "upload_dir_inseguro",
                "pasta de staging comprometida ou symlink recusado",
            ));
        }
        Ok(())
    }

    fn caminho_part(&self, upload_id: &str) -> Result<PathBuf, ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        self.verificar_raiz_segura()?;
        Ok(self.raiz.join(format!("{upload_id}.part")))
    }

    fn abrir_staging_seguro(
        &self,
        upload_id: &str,
        escrita: bool,
    ) -> Result<fs::File, ErroClienteNativo> {
        let caminho = self.caminho_part(upload_id)?;
        validar_arquivo_regular_nao_symlink(&caminho)?;
        let mut opts = OpenOptions::new();
        if escrita {
            opts.write(true);
        } else {
            opts.read(true);
        }
        #[cfg(unix)]
        {
            opts.custom_flags(O_NOFOLLOW_UNIX);
        }
        let arq = opts.open(&caminho).map_err(|e| {
            ErroClienteNativo::erro_interno(
                "upload_staging_abrir",
                format!("falha ao abrir staging com proteção anti-symlink: {e}"),
            )
        })?;
        let meta = arq
            .metadata()
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_meta", e.to_string()))?;
        if !meta.file_type().is_file() {
            return Err(ErroClienteNativo::proibido(
                "upload_staging_inseguro",
                "staging aberto não é arquivo regular",
            ));
        }
        Ok(arq)
    }
}

impl ArmazemUpload for ArmazemUploadDisco {
    fn criar_staging(&self, upload_id: &str) -> Result<(), ErroClienteNativo> {
        let caminho = self.caminho_part(upload_id)?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(O_NOFOLLOW_UNIX);
        }
        let arq = opts.open(&caminho).map_err(|e| {
            ErroClienteNativo::erro_interno(
                "upload_staging_criar",
                format!("falha ao criar arquivo de staging: {e}"),
            )
        })?;
        #[cfg(unix)]
        {
            arq.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    let _ = fs::remove_file(&caminho);
                    ErroClienteNativo::erro_interno(
                        "upload_staging_perm",
                        format!("falha ao garantir permissão 0600 do staging: {e}"),
                    )
                })?;
        }
        drop(arq);
        Ok(())
    }

    fn gravar_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        dados: &[u8],
    ) -> Result<(), ErroClienteNativo> {
        let mut arq = self.abrir_staging_seguro(upload_id, true)?;
        let tam_atual = arq
            .metadata()
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_meta", e.to_string()))?
            .len();
        if tam_atual != offset {
            return Err(ErroClienteNativo::conflito(
                "upload_offset_conflito",
                format!(
                    "tamanho real do staging ({tam_atual}) diverge do offset esperado ({offset})"
                ),
            ));
        }
        arq.seek(SeekFrom::Start(offset))
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_seek", e.to_string()))?;
        arq.write_all(dados)
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_gravar", e.to_string()))?;
        arq.flush()
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_flush", e.to_string()))?;
        Ok(())
    }

    fn truncar_staging(&self, upload_id: &str, tamanho: u64) -> Result<(), ErroClienteNativo> {
        let mut arq = self.abrir_staging_seguro(upload_id, true)?;
        arq.set_len(tamanho).map_err(|e| {
            ErroClienteNativo::erro_interno("upload_staging_truncar", e.to_string())
        })?;
        arq.flush()
            .map_err(|e| ErroClienteNativo::erro_interno("upload_staging_flush", e.to_string()))?;
        Ok(())
    }

    fn calcular_sha256_completo(
        &self,
        upload_id: &str,
        tamanho_esperado: u64,
    ) -> Result<String, ErroClienteNativo> {
        let mut arq = self.abrir_staging_seguro(upload_id, false)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut lidos_total: u64 = 0;
        loop {
            let n = arq.read(&mut buf).map_err(|e| {
                ErroClienteNativo::erro_interno("upload_staging_ler", e.to_string())
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            lidos_total = lidos_total.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        if lidos_total != tamanho_esperado {
            return Err(ErroClienteNativo::conflito(
                "upload_tamanho_divergente",
                format!(
                    "bytes gravados em staging ({lidos_total}) divergem do tamanho declarado ({tamanho_esperado})"
                ),
            ));
        }
        let digest = hasher.finalize();
        Ok(nucleo_subir::c4::codificar_hex(&digest))
    }

    fn remover_staging(&self, upload_id: &str) -> Result<bool, ErroClienteNativo> {
        let caminho = self.caminho_part(upload_id)?;
        match fs::remove_file(&caminho) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(ErroClienteNativo::erro_interno(
                "upload_staging_remover",
                e.to_string(),
            )),
        }
    }
}

/// Implementação em memória para testes rápidos sem disco.
#[derive(Debug, Default)]
pub struct ArmazemUploadMemoria {
    buffers: Mutex<HashMap<String, Vec<u8>>>,
}

impl ArmazemUploadMemoria {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn contem(&self, upload_id: &str) -> bool {
        self.buffers
            .lock()
            .map(|m| m.contains_key(upload_id))
            .unwrap_or(false)
    }
}

impl ArmazemUpload for ArmazemUploadMemoria {
    fn criar_staging(&self, upload_id: &str) -> Result<(), ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        let mut mapa = self.buffers.lock().map_err(|_| {
            ErroClienteNativo::erro_interno("mutex_envenenado", "trava de memória indisponível")
        })?;
        mapa.insert(upload_id.to_owned(), Vec::new());
        Ok(())
    }

    fn gravar_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        dados: &[u8],
    ) -> Result<(), ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        let mut mapa = self.buffers.lock().map_err(|_| {
            ErroClienteNativo::erro_interno("mutex_envenenado", "trava de memória indisponível")
        })?;
        let Some(buf) = mapa.get_mut(upload_id) else {
            return Err(ErroClienteNativo::nao_encontrado(
                "upload_nao_encontrado",
                "staging de upload inexistente",
            ));
        };
        let off = usize::try_from(offset).map_err(|_| {
            ErroClienteNativo::grande_demais(
                "upload_tamanho_excedido",
                "offset fora da faixa usize",
            )
        })?;
        if off != buf.len() {
            return Err(ErroClienteNativo::conflito(
                "upload_offset_conflito",
                format!("offset esperado {}, recebido {off}", buf.len()),
            ));
        }
        buf.extend_from_slice(dados);
        Ok(())
    }

    fn truncar_staging(&self, upload_id: &str, tamanho: u64) -> Result<(), ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        let mut mapa = self.buffers.lock().map_err(|_| {
            ErroClienteNativo::erro_interno("mutex_envenenado", "trava de memória indisponível")
        })?;
        if let Some(buf) = mapa.get_mut(upload_id) {
            let novo_len = usize::try_from(tamanho).unwrap_or(buf.len());
            buf.truncate(novo_len);
        }
        Ok(())
    }

    fn calcular_sha256_completo(
        &self,
        upload_id: &str,
        tamanho_esperado: u64,
    ) -> Result<String, ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        let mapa = self.buffers.lock().map_err(|_| {
            ErroClienteNativo::erro_interno("mutex_envenenado", "trava de memória indisponível")
        })?;
        let Some(buf) = mapa.get(upload_id) else {
            return Err(ErroClienteNativo::nao_encontrado(
                "upload_nao_encontrado",
                "staging de upload inexistente",
            ));
        };
        if u64::try_from(buf.len()).unwrap_or(0) != tamanho_esperado {
            return Err(ErroClienteNativo::conflito(
                "upload_tamanho_divergente",
                "tamanho em staging difere do esperado",
            ));
        }
        Ok(super::calcular_sha256_hex(buf))
    }

    fn remover_staging(&self, upload_id: &str) -> Result<bool, ErroClienteNativo> {
        validar_upload_id_seguro(upload_id)?;
        let mut mapa = self.buffers.lock().map_err(|_| {
            ErroClienteNativo::erro_interno("mutex_envenenado", "trava de memória indisponível")
        })?;
        Ok(mapa.remove(upload_id).is_some())
    }
}

/// Pedido de criação de sessão de upload retomável.
#[derive(Debug, Clone)]
pub struct PedidoCriarUpload {
    pub pessoa: String,
    pub aparelho_id: Option<String>,
    pub destino: DestinoUpload,
    pub area_id: Option<String>,
    pub caminho_rel: Option<String>,
    pub nome: Option<String>,
    pub mime: String,
    pub tamanho_bytes: u64,
    pub sha256_cliente: Option<String>,
    pub politica_conflito: PoliticaConflitoUpload,
    pub agora_s: i64,
}

/// Sessão de upload criada ou consultada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SessaoUpload {
    pub upload_id: String,
    pub pessoa: String,
    pub destino: DestinoUpload,
    pub mime: String,
    pub tamanho_bytes: u64,
    pub offset_bytes: u64,
    pub estado: String,
    pub criado_em: i64,
    pub expira_em: i64,
}

/// Resultado da conclusão de um upload com SHA-256 verificado e objeto de mídia opaco `>= 128 bits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UploadConcluido {
    pub upload_id: String,
    pub midia_id: String,
    pub sha256: String,
    pub etag_forte: String,
    pub tamanho_bytes: u64,
    pub mime: String,
}

/// Resultado da limpeza de sessões de upload órfãs expiradas ou residuais.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumoLimpezaOrfaos {
    pub expiradas_marcadas: usize,
    pub staging_removidos: Vec<String>,
    pub erros_remocao: Vec<(String, String)>,
}

fn validar_caminho_relativo_upload(caminho: &str) -> Result<(), ErroClienteNativo> {
    if caminho.is_empty()
        || caminho.len() > 512
        || caminho.starts_with('/')
        || caminho.contains('\\')
        || tem_controle_c0_c1(caminho)
        || caminho
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_caminho_invalido",
            "caminho relativo do upload inválido",
        ));
    }
    Ok(())
}

fn validar_nome_upload(nome: &str) -> Result<String, ErroClienteNativo> {
    let limpo = nome.trim();
    if limpo.is_empty()
        || limpo.len() > 255
        || limpo == "."
        || limpo == ".."
        || limpo.contains('/')
        || limpo.contains('\\')
        || limpo.contains('\0')
        || tem_controle_c0_c1(limpo)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_nome_invalido",
            "nome de arquivo do upload inválido",
        ));
    }
    Ok(limpo.to_owned())
}

fn validar_area_id_upload(area: &str) -> Result<(), ErroClienteNativo> {
    if area.is_empty()
        || area.len() > 128
        || area.contains('/')
        || area.contains('\\')
        || area.contains("..")
        || tem_controle_c0_c1(area)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_area_invalida",
            "area_id inválido",
        ));
    }
    Ok(())
}

fn mesmo_dono_upload(
    dono_bd: &str,
    ap_bd: Option<&str>,
    pessoa_req: &str,
    ap_req: Option<&str>,
) -> bool {
    igual_tempo_constante_str(dono_bd, pessoa_req)
        && match (ap_bd, ap_req) {
            (None, None) => true,
            (Some(a), Some(b)) => igual_tempo_constante_str(a, b),
            _ => false,
        }
}

/// Cria uma sessão de upload retomável em `BEGIN IMMEDIATE` respeitando o teto `<= 200 MiB`
/// (por padrão) e cotas por pessoa e global (`429`).
pub async fn criar_sessao_upload(
    pool_nucleo: &SqlitePool,
    armazem: &dyn ArmazemUpload,
    config: &ConfigUpload,
    pedido: PedidoCriarUpload,
) -> Result<SessaoUpload, ErroClienteNativo> {
    let teto_efetivo = match pedido.destino {
        DestinoUpload::ArquivoArea => config
            .teto_arquivo_area_bytes
            .min(TETO_UPLOAD_AREA_MAX_BYTES),
        _ => config.teto_padrao_bytes.min(TETO_UPLOAD_PADRAO_BYTES),
    };
    if pedido.tamanho_bytes == 0 {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_tamanho_invalido",
            "tamanho do upload deve ser >= 1 byte",
        ));
    }
    if pedido.tamanho_bytes > teto_efetivo {
        return Err(ErroClienteNativo::grande_demais(
            "upload_tamanho_excedido",
            format!(
                "tamanho {} excede o teto permitido de {teto_efetivo} bytes",
                pedido.tamanho_bytes
            ),
        ));
    }
    if pedido.mime.trim().len() < 3
        || pedido.mime.len() > 128
        || !pedido.mime.contains('/')
        || tem_controle_c0_c1(&pedido.mime)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_mime_invalido",
            "tipo MIME do upload inválido",
        ));
    }
    if let Some(ref sha) = pedido.sha256_cliente
        && !eh_hex_sha256(sha)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_sha256_invalido",
            "sha256_cliente deve ter exatamente 64 caracteres hexadecimais minúsculos",
        ));
    }
    // M1-06: valida area_id, caminho_rel e nome sempre que fornecidos (em qualquer destino)
    if let Some(ref area) = pedido.area_id {
        validar_area_id_upload(area)?;
    }
    if let Some(ref cam) = pedido.caminho_rel {
        validar_caminho_relativo_upload(cam)?;
    }
    let nome_validado = match pedido.nome.as_deref() {
        Some(n) => Some(validar_nome_upload(n)?),
        None => None,
    };
    if pedido.destino == DestinoUpload::ArquivoArea {
        if pedido.area_id.is_none() {
            return Err(ErroClienteNativo::entrada_invalida(
                "upload_area_obrigatoria",
                "area_id é obrigatório para destino arquivo_area",
            ));
        }
        if pedido.caminho_rel.is_none() {
            return Err(ErroClienteNativo::entrada_invalida(
                "upload_caminho_obrigatorio",
                "caminho_rel é obrigatório para destino arquivo_area",
            ));
        }
    }
    let ttl_s = config.ttl_s.clamp(60, TTL_UPLOAD_S);

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;

    // Cotas de sessões abertas e não expiradas (por pessoa e global)
    let cota_pessoa = sqlx::query(
        "SELECT COUNT(*) AS qtd, COALESCE(SUM(tamanho_bytes), 0) AS bytes_res \
           FROM uploads_sessoes \
          WHERE pessoa = ? AND estado = 'aberta' AND expira_em > ?",
    )
    .bind(&pedido.pessoa)
    .bind(pedido.agora_s)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let qtd_pessoa: i64 = cota_pessoa.try_get("qtd").unwrap_or(0);
    let bytes_pessoa: i64 = cota_pessoa.try_get("bytes_res").unwrap_or(0);
    let tam_i64 = i64::try_from(pedido.tamanho_bytes).map_err(|_| {
        ErroClienteNativo::grande_demais("upload_tamanho_excedido", "tamanho excede i64")
    })?;

    if qtd_pessoa >= config.max_sessoes_pessoa
        || bytes_pessoa.saturating_add(tam_i64) > config.max_bytes_pessoa
    {
        return Err(ErroClienteNativo::muitas_requisicoes(
            "upload_cota_excedida",
            "cota de sessões ou bytes simultâneos de upload da pessoa atingida",
        ));
    }

    let qtd_global: i64 = sqlx::query(
        "SELECT COUNT(*) AS qtd FROM uploads_sessoes WHERE estado = 'aberta' AND expira_em > ?",
    )
    .bind(pedido.agora_s)
    .fetch_one(&mut *tx)
    .await
    .and_then(|r| r.try_get("qtd"))
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    if qtd_global >= config.max_sessoes_global {
        return Err(ErroClienteNativo::muitas_requisicoes(
            "upload_cota_excedida",
            "cota global de sessões de upload simultâneas atingida",
        ));
    }

    let upload_id = gerar_id_hex_128bits()?;
    let expira_em = pedido.agora_s.saturating_add(ttl_s);

    sqlx::query(
        "INSERT INTO uploads_sessoes \
         (upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, nome, mime, \
          tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, criado_em, expira_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'aberta', ?, ?)",
    )
    .bind(&upload_id)
    .bind(&pedido.pessoa)
    .bind(pedido.aparelho_id.as_deref())
    .bind(pedido.destino.como_str())
    .bind(pedido.area_id.as_deref())
    .bind(pedido.caminho_rel.as_deref())
    .bind(nome_validado.as_deref())
    .bind(pedido.mime.trim())
    .bind(tam_i64)
    .bind(pedido.sha256_cliente.as_deref())
    .bind(pedido.politica_conflito.como_str())
    .bind(pedido.agora_s)
    .bind(expira_em)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_upload", e.to_string()))?;

    sqlx::query(
        "INSERT INTO uploads_sessoes_meta (upload_id, ultimo_chunk_em, atualizado_em) \
         VALUES (?, ?, ?)",
    )
    .bind(&upload_id)
    .bind(pedido.agora_s)
    .bind(pedido.agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_upload_meta", e.to_string()))?;

    armazem.criar_staging(&upload_id)?;
    tx.commit().await.map_err(|e| {
        let _ = armazem.remover_staging(&upload_id);
        ErroClienteNativo::erro_interno("sqlite_commit", e.to_string())
    })?;

    Ok(SessaoUpload {
        upload_id,
        pessoa: pedido.pessoa,
        destino: pedido.destino,
        mime: pedido.mime.trim().to_owned(),
        tamanho_bytes: pedido.tamanho_bytes,
        offset_bytes: 0,
        estado: "aberta".to_owned(),
        criado_em: pedido.agora_s,
        expira_em,
    })
}

/// Pedido para gravação de um chunk em sessão de upload retomável.
#[derive(Debug, Clone)]
pub struct PedidoGravarChunkUpload<'a> {
    pub pessoa: &'a str,
    pub aparelho_id: Option<&'a str>,
    pub upload_id: &'a str,
    pub offset_informado: u64,
    pub chunk: &'a [u8],
    pub agora_s: i64,
}

/// Grava um chunk em `offset` exato dentro de `BEGIN IMMEDIATE`.
///
/// - Devolve `404 upload_nao_encontrado` sem oráculo se `upload_id` não existir ou pertencer a
///   outra pessoa/aparelho (`CM-32.4`);
/// - Devolve `409 upload_offset_conflito` com `offset_esperado` se `offset_informado != offset_bytes`.
pub async fn gravar_chunk_upload(
    pool_nucleo: &SqlitePool,
    armazem: &dyn ArmazemUpload,
    pedido: PedidoGravarChunkUpload<'_>,
) -> Result<u64, ErroClienteNativo> {
    let PedidoGravarChunkUpload {
        pessoa,
        aparelho_id,
        upload_id,
        offset_informado,
        chunk,
        agora_s,
    } = pedido;
    if chunk.is_empty() {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_chunk_vazio",
            "chunk de upload não pode ser vazio",
        ));
    }
    if chunk.len() > TETO_CHUNK_UPLOAD_BYTES {
        return Err(ErroClienteNativo::grande_demais(
            "upload_chunk_grande_demais",
            format!("chunk excede teto máximo de {TETO_CHUNK_UPLOAD_BYTES} bytes"),
        ));
    }

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let row = sqlx::query(
        "SELECT pessoa, aparelho_id, tamanho_bytes, offset_bytes, estado, expira_em \
           FROM uploads_sessoes WHERE upload_id = ?",
    )
    .bind(upload_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "upload_nao_encontrado",
            "sessão de upload inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let ap_bd: Option<String> = row
        .try_get("aparelho_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !mesmo_dono_upload(&dono, ap_bd.as_deref(), pessoa, aparelho_id) {
        return Err(ErroClienteNativo::nao_encontrado(
            "upload_nao_encontrado",
            "sessão de upload inexistente",
        ));
    }

    let estado: String = row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = row
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let tamanho_i64: i64 = row
        .try_get("tamanho_bytes")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let offset_i64: i64 = row
        .try_get("offset_bytes")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if estado != "aberta" {
        return Err(ErroClienteNativo::conflito(
            "upload_nao_aberto",
            "sessão de upload não está aberta para gravação",
        ));
    }
    if agora_s > expira_em {
        sqlx::query(
            "UPDATE uploads_sessoes SET estado = 'expirada' \
              WHERE upload_id = ? AND estado = 'aberta'",
        )
        .bind(upload_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        let _ = armazem.remover_staging(upload_id);
        return Err(ErroClienteNativo::expirado(
            "upload_expirado",
            "sessão de upload expirada",
        ));
    }

    let offset_atual = u64::try_from(offset_i64).unwrap_or(0);
    let tamanho_total = u64::try_from(tamanho_i64).unwrap_or(0);

    if offset_informado != offset_atual {
        return Err(ErroClienteNativo::conflito(
            "upload_offset_conflito",
            format!("offset divergente: esperado {offset_atual}, recebido {offset_informado}"),
        )
        .com_detalhes(serde_json::json!({ "offset_esperado": offset_atual })));
    }

    let novo_offset = offset_atual.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
    if novo_offset > tamanho_total {
        return Err(ErroClienteNativo::grande_demais(
            "upload_tamanho_excedido",
            "chunk ultrapassa o tamanho total declarado na sessão de upload",
        ));
    }

    armazem.gravar_chunk(upload_id, offset_atual, chunk)?;

    let novo_offset_i64 = i64::try_from(novo_offset).unwrap_or(i64::MAX);
    let upd = match sqlx::query(
        "UPDATE uploads_sessoes \
            SET offset_bytes = ? \
          WHERE upload_id = ? AND offset_bytes = ? AND estado = 'aberta'",
    )
    .bind(novo_offset_i64)
    .bind(upload_id)
    .bind(offset_i64)
    .execute(&mut *tx)
    .await
    {
        Ok(u) => u,
        Err(e) => {
            let _ = armazem.truncar_staging(upload_id, offset_atual);
            return Err(ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()));
        }
    };

    if upd.rows_affected() != 1 {
        let _ = armazem.truncar_staging(upload_id, offset_atual);
        return Err(ErroClienteNativo::conflito(
            "upload_offset_conflito",
            "offset alterado concorrentemente",
        ));
    }

    if let Err(e) = sqlx::query(
        "UPDATE uploads_sessoes_meta SET ultimo_chunk_em = ?, atualizado_em = ? WHERE upload_id = ?",
    )
    .bind(agora_s)
    .bind(agora_s)
    .bind(upload_id)
    .execute(&mut *tx)
    .await
    {
        let _ = armazem.truncar_staging(upload_id, offset_atual);
        return Err(ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()));
    }

    tx.commit().await.map_err(|e| {
        let _ = armazem.truncar_staging(upload_id, offset_atual);
        ErroClienteNativo::erro_interno("sqlite_commit", e.to_string())
    })?;
    Ok(novo_offset)
}

/// Conclui a sessão de upload validando integralmente `offset_bytes == tamanho_bytes` e o
/// `SHA-256` final em tempo constante, registrando um objeto de mídia com `{id}` opaco `>= 128 bits`
/// e `ETag` forte.
pub async fn concluir_upload(
    pool_nucleo: &SqlitePool,
    armazem: &dyn ArmazemUpload,
    pessoa: &str,
    aparelho_id: Option<&str>,
    upload_id: &str,
    sha256_final_esperado: Option<&str>,
    agora_s: i64,
) -> Result<UploadConcluido, ErroClienteNativo> {
    if let Some(sha) = sha256_final_esperado
        && !eh_hex_sha256(sha)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "upload_sha256_invalido",
            "sha256 esperado deve ter exatamente 64 caracteres hexadecimais minúsculos",
        ));
    }

    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let row = sqlx::query(
        "SELECT pessoa, aparelho_id, destino, area_id, mime, tamanho_bytes, offset_bytes, \
                sha256_cliente, estado, expira_em \
           FROM uploads_sessoes WHERE upload_id = ?",
    )
    .bind(upload_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "upload_nao_encontrado",
            "sessão de upload inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let ap_bd: Option<String> = row
        .try_get("aparelho_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !mesmo_dono_upload(&dono, ap_bd.as_deref(), pessoa, aparelho_id) {
        return Err(ErroClienteNativo::nao_encontrado(
            "upload_nao_encontrado",
            "sessão de upload inexistente",
        ));
    }

    let estado: String = row
        .try_get("estado")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let expira_em: i64 = row
        .try_get("expira_em")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let tamanho_i64: i64 = row
        .try_get("tamanho_bytes")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let offset_i64: i64 = row
        .try_get("offset_bytes")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let sha_cliente_bd: Option<String> = row
        .try_get("sha256_cliente")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let destino_str: String = row
        .try_get("destino")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let area_id: Option<String> = row
        .try_get("area_id")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let mime: String = row
        .try_get("mime")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    if estado != "aberta" {
        return Err(ErroClienteNativo::conflito(
            "upload_nao_aberto",
            "sessão de upload já concluída, cancelada ou expirada",
        ));
    }
    if agora_s > expira_em {
        sqlx::query(
            "UPDATE uploads_sessoes SET estado = 'expirada' \
              WHERE upload_id = ? AND estado = 'aberta'",
        )
        .bind(upload_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        let _ = armazem.remover_staging(upload_id);
        return Err(ErroClienteNativo::expirado(
            "upload_expirado",
            "sessão de upload expirada",
        ));
    }
    if offset_i64 != tamanho_i64 {
        return Err(ErroClienteNativo::conflito(
            "upload_incompleto",
            format!("upload incompleto: {offset_i64}/{tamanho_i64} bytes recebidos"),
        ));
    }

    let tamanho_u64 = u64::try_from(tamanho_i64).unwrap_or(0);
    let sha_calculado = armazem.calcular_sha256_completo(upload_id, tamanho_u64)?;

    // Confere tanto o sha256 declarado na criação quanto o informado na conclusão (se presentes)
    let sha_esperado_efetivo = sha256_final_esperado.or(sha_cliente_bd.as_deref());
    if let (Some(a), Some(b)) = (sha256_final_esperado, sha_cliente_bd.as_deref())
        && !igual_tempo_constante_str(a, b)
    {
        sqlx::query(
            "UPDATE uploads_sessoes SET estado = 'cancelada' WHERE upload_id = ? AND estado = 'aberta'",
        )
        .bind(upload_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        let _ = armazem.remover_staging(upload_id);
        return Err(ErroClienteNativo::conflito(
            "upload_sha256_divergente",
            "sha256 final diverge do sha256 declarado na abertura da sessão",
        ));
    }
    if let Some(esperado) = sha_esperado_efetivo
        && !igual_tempo_constante_str(&sha_calculado, esperado)
    {
        sqlx::query(
            "UPDATE uploads_sessoes SET estado = 'cancelada' WHERE upload_id = ? AND estado = 'aberta'",
        )
        .bind(upload_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;
        let _ = armazem.remover_staging(upload_id);
        return Err(ErroClienteNativo::conflito(
            "upload_sha256_divergente",
            "SHA-256 calculado do arquivo completo não confere com o SHA-256 esperado",
        ));
    }

    let etag_forte = gerar_etag_forte_sha256(&sha_calculado)?;
    // ID opaco >= 128 bits sempre novo, mesmo para dois arquivos de conteúdo idêntico (`CTM-31`)
    let midia_id = gerar_id_hex_128bits()?;

    let upd = sqlx::query(
        "UPDATE uploads_sessoes \
            SET estado = 'concluida', arquivo_local_id = ? \
          WHERE upload_id = ? AND estado = 'aberta' AND offset_bytes = tamanho_bytes",
    )
    .bind(&midia_id)
    .bind(upload_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    if upd.rows_affected() != 1 {
        return Err(ErroClienteNativo::conflito(
            "upload_concorrente",
            "upload concluído ou modificado concorrentemente",
        ));
    }

    sqlx::query(
        "UPDATE uploads_sessoes_meta \
            SET sha256_calculado = ?, atualizado_em = ? \
          WHERE upload_id = ?",
    )
    .bind(&sha_calculado)
    .bind(agora_s)
    .bind(upload_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    sqlx::query(
        "INSERT INTO midias_objetos \
         (id, pessoa, origem_tipo, area_id, mime, tamanho_bytes, sha256, etag_forte, criado_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&midia_id)
    .bind(pessoa)
    .bind(&destino_str)
    .bind(area_id.as_deref())
    .bind(&mime)
    .bind(tamanho_i64)
    .bind(&sha_calculado)
    .bind(&etag_forte)
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_ins_midia", e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    Ok(UploadConcluido {
        upload_id: upload_id.to_owned(),
        midia_id,
        sha256: sha_calculado,
        etag_forte,
        tamanho_bytes: tamanho_u64,
        mime,
    })
}

/// Expira sessões abertas vencidas (`expira_em <= agora_s`) e remove arquivos órfãos do staging,
/// varrendo também sessões já em estado `'expirada'` ou `'cancelada'` com `.part` residual sem
/// abortar o laço no primeiro erro (`M1-06`).
pub async fn limpar_uploads_orfaos_expirados(
    pool_nucleo: &SqlitePool,
    armazem: &dyn ArmazemUpload,
    agora_s: i64,
) -> Result<ResumoLimpezaOrfaos, ErroClienteNativo> {
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let candidatos: Vec<String> = sqlx::query(
        "SELECT upload_id \
           FROM uploads_sessoes \
          WHERE (estado = 'aberta' AND expira_em <= ?) \
             OR estado IN ('expirada', 'cancelada')",
    )
    .bind(agora_s)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?
    .into_iter()
    .filter_map(|r| r.try_get::<String, _>("upload_id").ok())
    .collect();

    let upd = sqlx::query(
        "UPDATE uploads_sessoes SET estado = 'expirada' \
          WHERE estado = 'aberta' AND expira_em <= ?",
    )
    .bind(agora_s)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroClienteNativo::erro_interno("sqlite_upd", e.to_string()))?;

    let expiradas_marcadas = usize::try_from(upd.rows_affected()).unwrap_or(0);

    tx.commit()
        .await
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_commit", e.to_string()))?;

    let mut staging_removidos = Vec::with_capacity(candidatos.len());
    let mut erros_remocao = Vec::new();
    for id in candidatos {
        match armazem.remover_staging(&id) {
            Ok(true) => staging_removidos.push(id),
            Ok(false) => {}
            Err(e) => erros_remocao.push((id, e.mensagem)),
        }
    }

    Ok(ResumoLimpezaOrfaos {
        expiradas_marcadas,
        staging_removidos,
        erros_remocao,
    })
}

// =============================================================================
// Validador rigoroso de ETag forte e HTTP Range 206 / 416 (`CM-34.1`, `CTM-31`)
// =============================================================================

/// Gera um `ETag` forte RFC 9110 (`"<sha256>"`, nunca `W/`).
pub fn gerar_etag_forte_sha256(sha256_hex: &str) -> Result<String, ErroClienteNativo> {
    if !eh_hex_sha256(sha256_hex) {
        return Err(ErroClienteNativo::entrada_invalida(
            "etag_sha256_invalido",
            "SHA-256 inválido para geração de ETag forte",
        ));
    }
    Ok(format!("\"{sha256_hex}\""))
}

/// Valida que o cabeçalho `ETag` é estritamente forte (`"..."`, rejeitando `W/`, aspas internas e controles).
pub fn validar_etag_forte(etag: &str) -> Result<&str, ErroClienteNativo> {
    let limpa = etag.trim();
    if limpa.starts_with("W/")
        || limpa.starts_with("w/")
        || limpa.len() < 3
        || !limpa.starts_with('"')
        || !limpa.ends_with('"')
        || tem_controle_c0_c1(limpa)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "etag_fraco_ou_invalido",
            "ETag deve ser estritamente forte (\"...\", sem prefixo W/)",
        ));
    }
    let miolo = &limpa[1..limpa.len() - 1];
    if miolo.is_empty() || miolo.contains('"') || miolo.contains('\\') {
        return Err(ErroClienteNativo::entrada_invalida(
            "etag_fraco_ou_invalido",
            "conteúdo de ETag forte inválido",
        ));
    }
    Ok(limpa)
}

/// Decisão HTTP rigorosa para requisições `Range` / `If-Range`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoRange {
    Completo200 {
        tamanho_total: u64,
        etag_forte: String,
    },
    Parcial206 {
        inicio: u64,
        fim: u64,
        tamanho_total: u64,
        content_length: u64,
        content_range: String,
        etag_forte: String,
    },
    NaoSatisfazivel416 {
        content_range: String,
    },
}

impl DecisaoRange {
    pub fn status_http(&self) -> u16 {
        match self {
            Self::Completo200 { .. } => 200,
            Self::Parcial206 { .. } => 206,
            Self::NaoSatisfazivel416 { .. } => 416,
        }
    }
}

/// Avalia cabeçalhos `Range` e `If-Range` sobre um recurso de `tamanho_total` bytes e `etag_forte`
/// em paridade estrita com RFC 9110 (`CM-34.1`) e `crates/servico/src/arquivos.rs`:
/// - `bytes=` case-insensitive (`Bytes=0-1` -> `206`);
/// - sintaxe inválida (`items=0-5`, `bytes=`, `bytes=abc`, `bytes=-`, `bytes=+0-+1`, `bytes= 0 - 1`,
///   `bytes=500-100`) ignora `Range` e devolve `200` (RFC 9110 §14.1.2);
/// - multi-range (`bytes=0-1, 4-5`), `ini >= total`, `bytes=-0` ou recurso de `0` bytes com `Range`
///   válido devolvem `416` + `Content-Range: bytes */<N>`;
/// - exige `ETag` forte em `If-Range` (ETag fraco `W/` ou divergente cai para `200`, RFC 9110 §13.1.5).
pub fn avaliar_requisicao_range(
    tamanho_total: u64,
    etag_forte: &str,
    range_header: Option<&str>,
    if_range_header: Option<&str>,
) -> Result<DecisaoRange, ErroClienteNativo> {
    let etag_ok = validar_etag_forte(etag_forte)?;

    let completo_200 = || DecisaoRange::Completo200 {
        tamanho_total,
        etag_forte: etag_ok.to_owned(),
    };
    let insatisfazivel_416 = || DecisaoRange::NaoSatisfazivel416 {
        content_range: format!("bytes */{tamanho_total}"),
    };

    let Some(range_bruto) = range_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(completo_200());
    };

    // RFC 9110 §13.1.5: If-Range só permite 206 com ETag forte exatamente igual; W/ ou divergente -> 200.
    if let Some(ir) = if_range_header.map(str::trim).filter(|s| !s.is_empty())
        && (validar_etag_forte(ir).is_err() || ir != etag_ok)
    {
        return Ok(completo_200());
    }

    if tem_controle_c0_c1(range_bruto)
        || range_bruto.len() < 6
        || !range_bruto.is_char_boundary(6)
        || !range_bruto[..6].eq_ignore_ascii_case("bytes=")
    {
        return Ok(completo_200());
    }

    let spec = range_bruto[6..].trim();
    if spec.is_empty() {
        return Ok(completo_200());
    }
    // Multi-range estritamente proibido (`CM-34.1`, `CTM-31`) -> 416
    if spec.contains(',') {
        return Ok(insatisfazivel_416());
    }

    let Some((ini_s, fim_s)) = spec.split_once('-') else {
        return Ok(completo_200());
    };
    if ini_s.is_empty() && fim_s.is_empty() {
        return Ok(completo_200());
    }
    if !ini_s.bytes().all(|b| b.is_ascii_digit()) || !fim_s.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(completo_200());
    }

    let (inicio, fim) = if ini_s.is_empty() {
        // Sufixo `bytes=-N`
        let Ok(sufixo) = fim_s.parse::<u64>() else {
            return Ok(insatisfazivel_416());
        };
        if sufixo == 0 || tamanho_total == 0 {
            return Ok(insatisfazivel_416());
        }
        let ini = tamanho_total.saturating_sub(sufixo);
        (ini, tamanho_total - 1)
    } else {
        let Ok(ini) = ini_s.parse::<u64>() else {
            return Ok(insatisfazivel_416());
        };
        if fim_s.is_empty() {
            // Aberto `bytes=A-`
            if ini >= tamanho_total || tamanho_total == 0 {
                return Ok(insatisfazivel_416());
            }
            (ini, tamanho_total - 1)
        } else {
            // Fechado `bytes=A-B`
            let Ok(fim_req) = fim_s.parse::<u64>() else {
                return Ok(insatisfazivel_416());
            };
            if ini > fim_req {
                // RFC 9110 §14.1.2: first-pos > last-pos é sintaticamente inválido -> ignora (200)
                return Ok(completo_200());
            }
            if ini >= tamanho_total || tamanho_total == 0 {
                return Ok(insatisfazivel_416());
            }
            (ini, fim_req.min(tamanho_total - 1))
        }
    };

    let content_length = fim.saturating_sub(inicio).saturating_add(1);
    let content_range = format!("bytes {inicio}-{fim}/{tamanho_total}");

    Ok(DecisaoRange::Parcial206 {
        inicio,
        fim,
        tamanho_total,
        content_length,
        content_range,
        etag_forte: etag_ok.to_owned(),
    })
}

/// Avalia leitura de `/api/v1/midias/{id}` com `Range`/`If-Range`, devolvendo `404` sem oráculo
/// quando o objeto não existir ou pertencer a outra pessoa (nunca `206` ou `416`, `CTM-31`).
pub async fn avaliar_leitura_midia_com_range(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    midia_id: &str,
    range_header: Option<&str>,
    if_range_header: Option<&str>,
) -> Result<DecisaoRange, ErroClienteNativo> {
    let row =
        sqlx::query("SELECT pessoa, tamanho_bytes, etag_forte FROM midias_objetos WHERE id = ?")
            .bind(midia_id)
            .fetch_optional(pool_nucleo)
            .await
            .map_err(|e| ErroClienteNativo::erro_interno("sqlite_consulta", e.to_string()))?;

    let Some(row) = row else {
        return Err(ErroClienteNativo::nao_encontrado(
            "midia_nao_encontrada",
            "mídia inexistente",
        ));
    };

    let dono: String = row
        .try_get("pessoa")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    if !igual_tempo_constante_str(&dono, pessoa) {
        return Err(ErroClienteNativo::nao_encontrado(
            "midia_nao_encontrada",
            "mídia inexistente",
        ));
    }

    let tamanho_i64: i64 = row
        .try_get("tamanho_bytes")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;
    let etag_forte: String = row
        .try_get("etag_forte")
        .map_err(|e| ErroClienteNativo::erro_interno("sqlite_col", e.to_string()))?;

    avaliar_requisicao_range(
        u64::try_from(tamanho_i64).unwrap_or(0),
        &etag_forte,
        range_header,
        if_range_header,
    )
}
