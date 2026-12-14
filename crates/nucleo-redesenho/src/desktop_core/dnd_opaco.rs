#![forbid(unsafe_code)]

//! Drag-and-Drop opaco (`CF_HDROP` -> `arquivo_local_id` CSPRNG >= 128 bits), upload em chunks
//! `<= 8 MiB` com sanitização `M-73` e validação canônica para `abrirNoExplorer`
//! (`D-12`, `D-13`, `R1-DSK-06`, `R1-DSK-07`, `TD-5`, `CM-32`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;

use nucleo_agenda::c6::redacao::detectar_sinais_m73;
use nucleo_subir::c4::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::desktop_core::{
    ErroDesktop, eh_id_opaco_128bits, gerar_id_opaco_128bits, tem_controle_c0_c1,
};

/// Teto de arquivos por operação de Drag-and-Drop (`D-12`).
pub const MAX_ARQUIVOS_DND: usize = 10;
/// Tamanho máximo de cada arquivo aceito no Drag-and-Drop (`100 MiB`, `D-12`).
pub const MAX_BYTES_ARQUIVO_DND: u64 = 100 * 1024 * 1024;
/// Teto por fatia de upload resumível (`8 MiB`, `CM-32`, `D-12`).
pub const MAX_CHUNK_UPLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Resultado da sanitização `M-73` sobre o nome de um arquivo (`D-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NomeArquivoSanitizado {
    pub nome_seguro: String,
    pub sinais_m73: Vec<String>,
}

/// Sanitiza o nome de arquivo removendo controles C0/C1/DEL, caracteres bidirecionais (`M-73`),
/// largura zero, separadores de diretório (`/` e `\`) e `..`, reportando os sinais `M-73` encontrados.
pub fn sanitizar_nome_arquivo_m73(nome_bruto: &str) -> NomeArquivoSanitizado {
    let sinais_m73: Vec<String> = detectar_sinais_m73(nome_bruto)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut limpo = String::with_capacity(nome_bruto.len().min(180));

    for c in nome_bruto.chars() {
        let u = c as u32;
        let eh_controle = u <= 0x1f || (0x7f..=0x9f).contains(&u);
        let eh_bidi = matches!(
            u,
            0x061C
                | 0x200E
                | 0x200F
                | 0x202A..=0x202E
                | 0x2066..=0x2069
        );
        let eh_largura_zero = matches!(u, 0x200B..=0x200D | 0x2060 | 0xFEFF);
        if eh_controle || eh_bidi || eh_largura_zero || c == '/' || c == '\\' {
            continue;
        }
        limpo.push(c);
        if limpo.chars().count() >= 180 {
            break;
        }
    }

    let sem_pontos_bordas = limpo.trim().trim_matches('.');
    let nome_seguro =
        if sem_pontos_bordas.is_empty() || sem_pontos_bordas == "." || sem_pontos_bordas == ".." {
            "arquivo".to_string()
        } else {
            sem_pontos_bordas.replace("..", "_")
        };

    NomeArquivoSanitizado {
        nome_seguro,
        sinais_m73,
    }
}

/// Payload enviado ao JavaScript em `desktop:arquivos_soltos` (`D-12`, `R1-DSK-07`).
/// Contém **exclusivamente** o identificador opaco CSPRNG, nome sanitizado, tamanho e alertas `M-73`
/// — **zero caminho absoluto ou relativo do filesystem local**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoSoltoJs {
    pub arquivo_local_id: String,
    pub nome_exibicao: String,
    pub tamanho_bytes: u64,
    pub sinais_m73: Vec<String>,
}

#[derive(Debug)]
struct EntradaDndInterna {
    /// Descritor mantido aberto desde o registro (no Windows sem compartilhamento de escrita/exclusão),
    /// evitando TOCTOU/troca do arquivo no caminho entre o registro e a leitura das fatias.
    arquivo: Mutex<File>,
    nome_exibicao: String,
    tamanho_bytes: u64,
    sinais_m73: Vec<String>,
}

/// Fatia lida sob demanda do arquivo registrado (teto `<= 8 MiB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkUpload {
    pub offset: u64,
    pub dados: Vec<u8>,
    pub sha256_chunk: String,
    pub fim_arquivo: bool,
}

/// Destino fechado do upload resumível (`/api/v1/uploads/*`, `CM-32.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoUpload {
    Anexo,
    Drive,
    ArquivoArea { area: String, caminho: String },
    Ditado,
}

/// Resposta de criação de sessão de upload (`POST /api/v1/uploads`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoUploadCriada {
    pub upload_id: String,
    pub offset: u64,
    pub tamanho_fatia_max: usize,
}

/// Resultado da conclusão do upload resumível (`POST /api/v1/uploads/{id}/concluir`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoUploadArquivo {
    pub upload_id: String,
    pub arquivo_local_id: String,
    pub tamanho_bytes: u64,
    pub sha256_total: String,
    pub chunks_enviados: usize,
}

/// Porta injetável de transporte para `/api/v1/uploads/*` (100% testável sem rede real).
pub trait ClienteUploadDesktop: Send + Sync {
    fn iniciar_upload<'a>(
        &'a self,
        arquivo_local_id: &'a str,
        nome_exibicao: &'a str,
        tamanho_bytes: u64,
        destino: &'a DestinoUpload,
    ) -> Pin<Box<dyn Future<Output = Result<SessaoUploadCriada, ErroDesktop>> + Send + 'a>>;

    fn enviar_fatia<'a>(
        &'a self,
        upload_id: &'a str,
        offset: u64,
        dados: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<u64, ErroDesktop>> + Send + 'a>>;

    fn concluir_upload<'a>(
        &'a self,
        upload_id: &'a str,
        sha256_hex: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErroDesktop>> + Send + 'a>>;
}

/// Registro em memória dos arquivos soltos via `CF_HDROP`, mapeando `arquivo_local_id` opaco
/// (CSPRNG `>= 128 bits`) para o caminho real exclusivamente dentro do core Rust (`D-12`, `R1-DSK-07`).
#[derive(Debug, Default)]
pub struct RegistroDndOpaco {
    entradas: HashMap<String, EntradaDndInterna>,
}

impl RegistroDndOpaco {
    pub fn novo() -> Self {
        Self {
            entradas: HashMap::new(),
        }
    }

    /// Registra um lote de arquivos soltos pelo usuário (`CF_HDROP`), aplicando:
    /// - teto de `10` arquivos por lote (`MAX_ARQUIVOS_DND`);
    /// - recusa de symlinks e diretórios (somente arquivos regulares);
    /// - teto de `100 MiB` por arquivo (`MAX_BYTES_ARQUIVO_DND`);
    /// - sanitização `M-73` no nome exibido;
    /// - emissão de `arquivo_local_id` opaco CSPRNG (`>= 128 bits`) sem expor caminho local ao JS.
    pub fn registrar_lote_hdrop(
        &mut self,
        caminhos: &[PathBuf],
    ) -> Result<Vec<ArquivoSoltoJs>, ErroDesktop> {
        if caminhos.is_empty() {
            return Err(ErroDesktop::entrada_invalida(
                "dnd.lote_vazio",
                "Nenhum arquivo informado no Drag-and-Drop.",
            )
            .com_regra("D-12"));
        }
        if caminhos.len() > MAX_ARQUIVOS_DND {
            return Err(ErroDesktop::payload_grande(
                "dnd.limite_arquivos_excedido",
                format!("No máximo {MAX_ARQUIVOS_DND} arquivos podem ser soltos por vez."),
            )
            .com_regra("D-12"));
        }

        let mut novos_registros = Vec::with_capacity(caminhos.len());
        let mut saida_js = Vec::with_capacity(caminhos.len());

        for caminho in caminhos {
            let meta = fs::symlink_metadata(caminho).map_err(|e| {
                ErroDesktop::nao_encontrado(
                    "dnd.arquivo_inacessivel",
                    format!("Arquivo solto inacessível: {e}"),
                )
                .com_regra("D-12")
            })?;

            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ErroDesktop::proibido(
                    "dnd.tipo_arquivo_proibido",
                    "Apenas arquivos regulares (não symlinks nem pastas) são aceitos no Drag-and-Drop.",
                )
                .com_regra("D-12/R1-DSK-07"));
            }

            let mut opcoes = OpenOptions::new();
            opcoes.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_SHARE_READ (0x1): bloqueia compartilhamento de escrita e exclusão enquanto registrado.
                opcoes.share_mode(1);
            }
            let file = opcoes.open(caminho).map_err(|e| {
                ErroDesktop::nao_encontrado(
                    "dnd.abrir_falhou",
                    format!("Falha ao abrir arquivo solto no registro: {e}"),
                )
                .com_regra("D-12/R1-DSK-07")
            })?;

            let meta_aberto = file.metadata().map_err(|e| {
                ErroDesktop::erro_interno(
                    "dnd.metadata_falhou",
                    format!("Falha ao inspecionar descritor aberto do arquivo: {e}"),
                )
                .com_regra("D-12/R1-DSK-07")
            })?;

            if !meta_aberto.is_file() {
                return Err(ErroDesktop::proibido(
                    "dnd.tipo_arquivo_proibido",
                    "Descritor aberto não corresponde a um arquivo regular.",
                )
                .com_regra("D-12/R1-DSK-07"));
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != meta_aberto.dev() || meta.ino() != meta_aberto.ino() {
                    return Err(ErroDesktop::proibido(
                        "dnd.arquivo_trocado_toctou",
                        "Arquivo foi substituído entre a checagem de symlink e a abertura.",
                    )
                    .com_regra("D-12/R1-DSK-07"));
                }
            }

            let tamanho = meta_aberto.len();
            if tamanho > MAX_BYTES_ARQUIVO_DND {
                return Err(ErroDesktop::payload_grande(
                    "dnd.arquivo_maior_que_100mib",
                    "Arquivo excede o teto de 100 MiB por anexo.",
                )
                .com_regra("D-12"));
            }

            let nome_bruto = caminho
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("arquivo");
            let sanitizado = sanitizar_nome_arquivo_m73(nome_bruto);
            let id = gerar_id_opaco_128bits()?;

            saida_js.push(ArquivoSoltoJs {
                arquivo_local_id: id.clone(),
                nome_exibicao: sanitizado.nome_seguro.clone(),
                tamanho_bytes: tamanho,
                sinais_m73: sanitizado.sinais_m73.clone(),
            });

            novos_registros.push((
                id,
                EntradaDndInterna {
                    arquivo: Mutex::new(file),
                    nome_exibicao: sanitizado.nome_seguro,
                    tamanho_bytes: tamanho,
                    sinais_m73: sanitizado.sinais_m73,
                },
            ));
        }

        for (id, ent) in novos_registros {
            self.entradas.insert(id, ent);
        }

        Ok(saida_js)
    }

    pub fn contem_id(&self, arquivo_local_id: &str) -> bool {
        self.entradas.contains_key(arquivo_local_id)
    }

    pub fn remover(&mut self, arquivo_local_id: &str) -> bool {
        self.entradas.remove(arquivo_local_id).is_some()
    }

    pub fn limpar(&mut self) {
        self.entradas.clear();
    }

    /// Lê uma fatia `<= 8 MiB` a partir de `offset` usando apenas o `arquivo_local_id` opaco.
    pub fn ler_chunk_por_id(
        &self,
        arquivo_local_id: &str,
        offset: u64,
        tamanho_chunk: usize,
    ) -> Result<ChunkUpload, ErroDesktop> {
        if !eh_id_opaco_128bits(arquivo_local_id) {
            return Err(ErroDesktop::nao_encontrado(
                "dnd.id_invalido",
                "Identificador de arquivo local inválido.",
            )
            .com_regra("R1-DSK-07"));
        }
        if tamanho_chunk == 0 || tamanho_chunk > MAX_CHUNK_UPLOAD_BYTES {
            return Err(ErroDesktop::entrada_invalida(
                "dnd.chunk_fora_do_limite",
                format!("Tamanho da fatia deve estar entre 1 e {MAX_CHUNK_UPLOAD_BYTES} bytes."),
            )
            .com_regra("D-12/CM-32"));
        }

        let ent = self.entradas.get(arquivo_local_id).ok_or_else(|| {
            ErroDesktop::nao_encontrado("dnd.id_nao_encontrado", "Arquivo local não registrado.")
                .com_regra("R1-DSK-07")
        })?;

        if offset > ent.tamanho_bytes {
            return Err(ErroDesktop::conflito(
                "dnd.offset_fora_do_arquivo",
                "Offset solicitado excede o tamanho do arquivo registrado.",
            )
            .com_regra("CM-32"));
        }

        let mut file = ent.arquivo.lock().map_err(|_| {
            ErroDesktop::erro_interno(
                "dnd.trava_descritor_falhou",
                "Falha ao obter acesso exclusivo ao descritor do arquivo registrado.",
            )
        })?;

        let meta_atual = file.metadata().map_err(|e| {
            ErroDesktop::erro_interno(
                "dnd.metadata_falhou",
                format!("Falha ao consultar metadados do descritor aberto: {e}"),
            )
        })?;
        if !meta_atual.is_file() || meta_atual.len() != ent.tamanho_bytes {
            return Err(ErroDesktop::conflito(
                "dnd.arquivo_modificado",
                "O arquivo registrado teve seu tamanho alterado após o Drag-and-Drop.",
            )
            .com_regra("D-12/R1-DSK-07"));
        }

        file.seek(SeekFrom::Start(offset)).map_err(|e| {
            ErroDesktop::erro_interno(
                "dnd.seek_falhou",
                format!("Falha ao posicionar leitura do arquivo: {e}"),
            )
        })?;

        let restante = ent.tamanho_bytes.saturating_sub(offset);
        let a_ler = usize::try_from(restante)
            .unwrap_or(tamanho_chunk)
            .min(tamanho_chunk);
        let mut dados = Vec::with_capacity(a_ler);
        file.by_ref()
            .take(a_ler as u64)
            .read_to_end(&mut dados)
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "dnd.leitura_chunk_falhou",
                    format!("Falha ao ler fatia do arquivo: {e}"),
                )
            })?;

        if dados.len() != a_ler {
            return Err(ErroDesktop::conflito(
                "dnd.arquivo_modificado",
                "Leitura retornou menos bytes que o esperado para o arquivo registrado.",
            )
            .com_regra("D-12/R1-DSK-07"));
        }

        let sha256_chunk = sha256_hex(&dados);
        let fim_arquivo = offset.saturating_add(dados.len() as u64) >= ent.tamanho_bytes;
        Ok(ChunkUpload {
            offset,
            dados,
            sha256_chunk,
            fim_arquivo,
        })
    }

    /// Executa o upload resumível streaming (`/api/v1/uploads/*`) em fatias `<= 8 MiB`
    /// calculando `SHA-256` incremental sobre o arquivo inteiro (inclusive prefixo `[0, offset)`
    /// quando o servidor retorna retomada `sessao.offset > 0`), sem carregar o arquivo em memória.
    pub async fn enviar_arquivo_em_chunks<C: ClienteUploadDesktop>(
        &self,
        arquivo_local_id: &str,
        destino: DestinoUpload,
        tamanho_chunk: usize,
        cliente: &C,
    ) -> Result<ResultadoUploadArquivo, ErroDesktop> {
        let ent = self.entradas.get(arquivo_local_id).ok_or_else(|| {
            ErroDesktop::nao_encontrado(
                "dnd.id_nao_encontrado",
                "Arquivo local não encontrado no registro opaco.",
            )
            .com_regra("R1-DSK-07")
        })?;

        let sessao = cliente
            .iniciar_upload(
                arquivo_local_id,
                &ent.nome_exibicao,
                ent.tamanho_bytes,
                &destino,
            )
            .await?;

        let fatia_efetiva = tamanho_chunk
            .min(sessao.tamanho_fatia_max)
            .min(MAX_CHUNK_UPLOAD_BYTES);
        if fatia_efetiva == 0 {
            return Err(ErroDesktop::entrada_invalida(
                "dnd.chunk_zero",
                "Tamanho efetivo de fatia inválido.",
            )
            .com_regra("CM-32"));
        }

        if sessao.offset > ent.tamanho_bytes {
            return Err(ErroDesktop::conflito(
                "dnd.offset_servidor_maior_que_arquivo",
                format!(
                    "Offset de retomada do servidor ({}) excede o tamanho do arquivo ({}).",
                    sessao.offset, ent.tamanho_bytes
                ),
            )
            .com_regra("CM-32"));
        }

        let mut hasher = Sha256::new();

        // Em retomada (`sessao.offset > 0`), alimenta o SHA-256 localmente com `[0, sessao.offset)`
        // sem reenviar as fatias já recebidas pelo servidor, garantindo `sha256_total` exato.
        let mut pos_hash_prefixo = 0u64;
        while pos_hash_prefixo < sessao.offset {
            let restante_prefixo = sessao.offset.saturating_sub(pos_hash_prefixo);
            let a_ler = usize::try_from(restante_prefixo)
                .unwrap_or(fatia_efetiva)
                .min(fatia_efetiva);
            let chunk_prefixo = self.ler_chunk_por_id(arquivo_local_id, pos_hash_prefixo, a_ler)?;
            if chunk_prefixo.dados.is_empty() {
                return Err(ErroDesktop::conflito(
                    "dnd.arquivo_modificado",
                    "EOF prematuro ao calcular hash do prefixo já enviado.",
                )
                .com_regra("CM-32"));
            }
            hasher.update(&chunk_prefixo.dados);
            pos_hash_prefixo = pos_hash_prefixo.saturating_add(chunk_prefixo.dados.len() as u64);
        }

        let mut offset = sessao.offset;
        let mut chunks_enviados = 0usize;

        while offset < ent.tamanho_bytes {
            let chunk = self.ler_chunk_por_id(arquivo_local_id, offset, fatia_efetiva)?;
            if chunk.dados.is_empty() {
                return Err(ErroDesktop::conflito(
                    "dnd.arquivo_modificado",
                    "EOF prematuro durante envio das fatias.",
                )
                .com_regra("CM-32"));
            }
            hasher.update(&chunk.dados);
            let esperado_pos = offset.saturating_add(chunk.dados.len() as u64);
            let novo_offset = cliente
                .enviar_fatia(&sessao.upload_id, offset, chunk.dados)
                .await?;
            if novo_offset != esperado_pos {
                return Err(ErroDesktop::conflito(
                    "dnd.offset_servidor_divergente",
                    format!("Servidor retornou offset {novo_offset}, esperado {esperado_pos}."),
                )
                .com_regra("CM-32"));
            }
            offset = novo_offset;
            chunks_enviados = chunks_enviados.saturating_add(1);
        }

        let sha256_total = nucleo_subir::c4::codificar_hex(&hasher.finalize());
        cliente
            .concluir_upload(&sessao.upload_id, &sha256_total)
            .await?;

        Ok(ResultadoUploadArquivo {
            upload_id: sessao.upload_id,
            arquivo_local_id: arquivo_local_id.to_string(),
            tamanho_bytes: ent.tamanho_bytes,
            sha256_total,
            chunks_enviados,
        })
    }

    pub fn sinais_m73_do_id(&self, arquivo_local_id: &str) -> Option<&[String]> {
        self.entradas
            .get(arquivo_local_id)
            .map(|e| e.sinais_m73.as_slice())
    }
}

/// Caminho canônico validado dentro de `politica.pastas_permitidas` para invocação direta
/// da API nativa do gerenciador de arquivos sem uso de interpretador de comandos (`D-13`, `R1-DSK-06`).
///
/// Nota para `D2-B` (Windows): quando `selecionar_arquivo == true`, usar exclusivamente
/// `SHOpenFolderAndSelectItems` (nunca `ShellExecuteW "open"`, que executaria o arquivo) e
/// considerar o prefixo estendido `\\?\` retornado por `fs::canonicalize` no Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaminhoExplorerAutorizado {
    pub caminho_canonico: PathBuf,
    pub selecionar_arquivo: bool,
}

/// Valida um caminho local para `nativo.desktop.abrirNoExplorer` (`D-13`, `R1-DSK-06`, `TD-5`):
/// - Default-deny se `pastas_permitidas` estiver vazia.
/// - Rejeita controles, sinais `M-73`, symlinks e traversal (`..`).
/// - Canonicaliza destino e raízes permitidas, exigindo pertinência estrita por componente de `Path`.
pub fn validar_caminho_abrir_explorer(
    caminho_solicitado: &Path,
    pastas_permitidas: &[PathBuf],
) -> Result<CaminhoExplorerAutorizado, ErroDesktop> {
    if pastas_permitidas.is_empty() {
        return Err(ErroDesktop::proibido(
            "explorer.sem_pastas_permitidas",
            "Nenhuma pasta autorizada na política para abrir no gerenciador de arquivos.",
        )
        .com_regra("D-13/R1-DSK-06"));
    }

    if let Some(texto) = caminho_solicitado.to_str()
        && (tem_controle_c0_c1(texto) || !detectar_sinais_m73(texto).is_empty())
    {
        return Err(ErroDesktop::entrada_invalida(
            "explorer.caminho_caracteres_proibidos",
            "Caminho contém caracteres de controle ou sinais M-73 proibidos.",
        )
        .com_regra("D-13"));
    }

    if caminho_solicitado
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ErroDesktop::proibido(
            "explorer.traversal_proibido",
            "Caminho com '..' é recusado em abrirNoExplorer.",
        )
        .com_regra("D-13/R1-DSK-06"));
    }

    let meta_orig = fs::symlink_metadata(caminho_solicitado).map_err(|e| {
        ErroDesktop::nao_encontrado(
            "explorer.alvo_nao_encontrado",
            format!("Caminho solicitado não existe: {e}"),
        )
        .com_regra("D-13")
    })?;
    if meta_orig.file_type().is_symlink() {
        return Err(ErroDesktop::proibido(
            "explorer.symlink_proibido",
            "Symlinks não são aceitos em abrirNoExplorer.",
        )
        .com_regra("D-13/R1-DSK-06"));
    }

    let alvo_canonico = fs::canonicalize(caminho_solicitado).map_err(|e| {
        ErroDesktop::nao_encontrado(
            "explorer.canonicalizacao_falhou",
            format!("Falha ao canonicalizar destino: {e}"),
        )
        .com_regra("D-13")
    })?;

    let mut autorizado = false;
    for raiz in pastas_permitidas {
        let Ok(raiz_meta) = fs::symlink_metadata(raiz) else {
            continue;
        };
        if raiz_meta.file_type().is_symlink() || !raiz_meta.is_dir() {
            continue;
        }
        let Ok(raiz_canonica) = fs::canonicalize(raiz) else {
            continue;
        };
        if alvo_canonico == raiz_canonica || alvo_canonico.starts_with(&raiz_canonica) {
            autorizado = true;
            break;
        }
    }

    if !autorizado {
        return Err(ErroDesktop::proibido(
            "explorer.fora_das_pastas_permitidas",
            "Caminho solicitado está fora de politica.pastas_permitidas.",
        )
        .com_regra("D-13/R1-DSK-06"));
    }

    Ok(CaminhoExplorerAutorizado {
        caminho_canonico: alvo_canonico,
        selecionar_arquivo: meta_orig.is_file(),
    })
}
