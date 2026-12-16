//! Orquestrador de alto nível da sincronização em nuvem:
//! - `testar_destino`: testa conectividade/credencial e registra resultado;
//! - `enviar_arquivo`: envia bytes locais para o destino mantendo cópia local (`local_e_nuvem`);
//! - `descarregar_arquivo`: envia, confere integridade no remoto (tamanho/hash), confirma que o
//!   arquivo local não mudou, grava o vínculo como `somente_nuvem` e **só então** remove os bytes
//!   locais;
//! - `trazer_arquivo`: baixa em blocos (`Range`), valida **SHA-256** contra o vínculo, grava de
//!   forma atômica (`tmp` → `rename`) e atualiza para `local_e_nuvem`;
//! - `ler_faixa_remota`: proxy `Range 206`/`416` para vídeo, áudio, foto e texto sem gravar no
//!   disco da VPS;
//! - `indexar_remoto`: cria vínculos `somente_nuvem` para objetos que já existem no R2, Google
//!   Drive ou GitHub sem baixar nem reenviar nada;
//! - `apagar_no_remoto`: remove no provedor apenas sob ordem explícita (bloqueia se `somente_leitura`).

use std::collections::HashMap;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};

use nucleo_fundacao::Recusa;
use nucleo_fundacao::confinado::openat2_confinado;
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RenameFlags, ResolveFlags, fchmod, mkdirat, openat,
    renameat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

use crate::dominio::{
    ConfigDestino, DestinoNuvem, EstadoLocalVinculo, ModoPolitica, OrigemVinculo, PoliticaNuvem,
    TETO_FAIXA_NUVEM_BYTES, VinculoNuvem, caminho_execucao_automatica_para_nuvem,
    caminho_sensivel_para_nuvem, gerar_id_opaco, montar_chave_remota_vinculo,
    retirar_prefixo_e_namespace_area, sha256_eh_sentinela, validar_caminho_relativo,
    validar_tamanho_para_destino,
};
use crate::github::{ClienteGithub, CredenciaisGithub};
use crate::google_drive::{ClienteGoogleDrive, CredenciaisGoogleDrive};
use crate::http_ssrf::TransporteNuvem;
use crate::r2::{ClienteR2, CredenciaisR2};
use crate::repositorio::{EntradaVinculoNuvem, RepositorioNuvem};

/// Credencial já aberta do Cofre, pronta para uso no adaptador correspondente.
#[derive(Debug, Clone)]
pub enum CredencialProvedor {
    R2(CredenciaisR2),
    GoogleDrive(CredenciaisGoogleDrive),
    Github(CredenciaisGithub),
}

impl CredencialProvedor {
    /// Decodifica o JSON guardado no Cofre conforme o provedor do destino.
    pub fn de_cofre_json(cfg: &ConfigDestino, segredo_json: &str) -> Result<Self, Recusa> {
        match cfg {
            ConfigDestino::R2(_) => serde_json::from_str::<CredenciaisR2>(segredo_json)
                .map(Self::R2)
                .map_err(|_| Recusa::entrada_invalida("Segredo R2 no Cofre com formato inválido.")),
            ConfigDestino::GoogleDrive(_) => {
                serde_json::from_str::<CredenciaisGoogleDrive>(segredo_json)
                    .map(Self::GoogleDrive)
                    .map_err(|_| {
                        Recusa::entrada_invalida(
                            "Segredo Google Drive no Cofre com formato inválido.",
                        )
                    })
            }
            ConfigDestino::Github(_) => {
                if let Ok(c) = serde_json::from_str::<CredenciaisGithub>(segredo_json) {
                    Ok(Self::Github(c))
                } else {
                    let tok = segredo_json.trim();
                    if tok.is_empty() {
                        return Err(Recusa::entrada_invalida("Token GitHub vazio no Cofre."));
                    }
                    Ok(Self::Github(CredenciaisGithub {
                        token: tok.to_owned(),
                    }))
                }
            }
        }
    }
}

/// Resposta unificada de proxy `Range` vinda de qualquer um dos 3 provedores.
#[derive(Debug, Clone)]
pub struct FaixaProxyNuvem {
    pub status: u16,
    pub bytes: Vec<u8>,
    pub content_range: Option<String>,
    pub tamanho_total: u64,
    pub etag: Option<String>,
}

/// Confere `etag_remoto` gravado no vínculo contra o `ETag` retornado pelo provedor quando ambos
/// estão disponíveis.
pub fn validar_etag_remoto(esperado: Option<&str>, recebido: Option<&str>) -> Result<(), Recusa> {
    if let (Some(esp), Some(rec)) = (esperado, recebido) {
        let a = esp.trim().trim_matches('"');
        let b = rec.trim().trim_matches('"');
        if !a.is_empty() && !b.is_empty() && a != b {
            return Err(Recusa::conflito(
                "ETag do objeto remoto divergiu do vínculo registrado.",
            ));
        }
    }
    Ok(())
}

/// Confere o hash SHA-256 calculado (em hex) contra o `vinculo.sha256` quando não for a sentinela
/// de 64 zeros.
pub fn validar_sha256_calculado(
    sha256_esperado: &str,
    sha256_real_hex: &str,
) -> Result<(), Recusa> {
    if !sha256_eh_sentinela(sha256_esperado)
        && !sha256_real_hex.eq_ignore_ascii_case(sha256_esperado)
    {
        return Err(Recusa::conflito(
            "Integridade SHA-256 dos bytes remotos divergiu do vínculo registrado.",
        ));
    }
    Ok(())
}

/// Confere SHA-256 dos bytes completos de um objeto remoto contra `vinculo.sha256` (quando não é
/// a sentinela de zeros).
pub fn validar_integridade_bytes_completos(
    sha256_esperado: &str,
    bytes: &[u8],
) -> Result<(), Recusa> {
    if sha256_eh_sentinela(sha256_esperado) {
        return Ok(());
    }
    let sha_real = hex::encode(Sha256::digest(bytes));
    validar_sha256_calculado(sha256_esperado, &sha_real)
}

/// Resumo de uma operação de indexação de pasta remota já existente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoIndexacao {
    pub destino_id: String,
    pub total_encontrados: usize,
    pub vinculados: usize,
    pub ignorados_ja_locais: usize,
    pub ignorados_invalidos: usize,
}

/// Parâmetros de envio/descarregamento de um arquivo local.
#[derive(Debug, Clone)]
pub struct PedidoEnvioLocal<'a> {
    pub origem: OrigemVinculo,
    pub area_id: &'a str,
    pub caminho_rel: &'a str,
    /// Diretório raiz onde `caminho_rel` está confinado (pasta da área ou raiz do Drive).
    pub raiz_confinamento: &'a Path,
    pub drive_arquivo_id: Option<i64>,
    pub drive_versao: Option<i64>,
    pub mime_seguro: &'a str,
    pub miniatura_chave: Option<String>,
    pub liberar_local: bool,
    pub agora_ms: i64,
}

/// Lê até `max_bytes` do começo de um arquivo regular confinado sob `raiz_confinamento` via
/// `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), sem seguir
/// symlinks nem carregar o arquivo inteiro em RAM.
pub fn ler_prefixo_confinado(
    raiz_confinamento: &Path,
    caminho_rel: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Recusa> {
    let cam = validar_caminho_relativo(caminho_rel, false)?;
    let raiz_fd = abrir_raiz_fd(raiz_confinamento)?;
    let (mut arq, _meta) = abrir_arquivo_leitura_confinado(&raiz_fd, &cam)?;
    let mut buf = vec![0u8; max_bytes];
    let n = arq
        .read(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("ler prefixo de arquivo local: {e}")))?;
    buf.truncate(n);
    Ok(buf)
}

fn abrir_raiz_fd(raiz: &Path) -> Result<rustix::fd::OwnedFd, Recusa> {
    openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR => {
            Recusa::nao_encontrado("Pasta raiz de confinamento não encontrada.")
        }
        _ => Recusa::erro_interno(format!("abrir raiz de confinamento: {e}")),
    })
}

fn mapear_errno_confinado(e: Errno, contexto: &str) -> Recusa {
    match e {
        Errno::LOOP => {
            Recusa::proibido("Links simbólicos não são seguidos na sincronização em nuvem (PS-A3).")
        }
        Errno::XDEV => Recusa::proibido("Caminho fora dos limites da pasta autorizada (PS-A3)."),
        Errno::NOENT | Errno::NOTDIR | Errno::ISDIR => {
            Recusa::nao_encontrado("Arquivo ou pasta local não encontrado.")
        }
        Errno::ACCESS | Errno::PERM | Errno::ROFS => {
            Recusa::proibido("Sem permissão do sistema operacional no caminho local.")
        }
        _ => Recusa::erro_interno(format!("{contexto}: {e}")),
    }
}

fn abrir_arquivo_leitura_confinado(
    raiz_fd: &rustix::fd::OwnedFd,
    caminho_rel: &str,
) -> Result<(std::fs::File, std::fs::Metadata), Recusa> {
    let fd = openat2_confinado(
        raiz_fd,
        caminho_rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_confinado(e, "openat2 leitura"))?;
    let arq = std::fs::File::from(fd);
    let meta = arq
        .metadata()
        .map_err(|e| Recusa::erro_interno(format!("fstat arquivo local: {e}")))?;
    if !meta.is_file() {
        return Err(Recusa::entrada_invalida(
            "Apenas arquivos regulares podem ser enviados.",
        ));
    }
    Ok((arq, meta))
}

fn garantir_pasta_pai_confinada(
    raiz_fd: &rustix::fd::OwnedFd,
    caminho_rel: &str,
) -> Result<(rustix::fd::OwnedFd, String), Recusa> {
    let mut partes: Vec<&str> = caminho_rel.split('/').collect();
    let Some(nome) = partes.pop() else {
        return Err(Recusa::entrada_invalida("Caminho relativo vazio."));
    };
    let mut dir_atual = openat2_confinado(
        raiz_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_confinado(e, "abrir raiz para escrita"))?;

    for seg in partes {
        if seg.is_empty() {
            continue;
        }
        match mkdirat(&dir_atual, seg, Mode::from_raw_mode(0o770)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(mapear_errno_confinado(e, "mkdirat confinado")),
        }
        dir_atual = openat2_confinado(
            &dir_atual,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CONFINADO,
        )
        .map_err(|e| mapear_errno_confinado(e, "abrir subpasta confinada"))?;
    }
    Ok((dir_atual, nome.to_owned()))
}

fn arquivo_regular_confinado_existe(raiz: &Path, caminho_rel: &str) -> bool {
    let Ok(raiz_fd) = abrir_raiz_fd(raiz) else {
        return false;
    };
    abrir_arquivo_leitura_confinado(&raiz_fd, caminho_rel).is_ok()
}

fn mtime_ms_de_meta(meta: &std::fs::Metadata, fallback: i64) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(fallback, |d| {
            i64::try_from(d.as_millis()).unwrap_or(fallback)
        })
}

type MapaTravasEnvio = HashMap<(String, String), Weak<tokio::sync::Mutex<()>>>;
static TRAVAS_ENVIO: OnceLock<std::sync::Mutex<MapaTravasEnvio>> = OnceLock::new();

async fn adquirir_trava_envio(
    area_id: &str,
    caminho_rel: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    let mapa = TRAVAS_ENVIO.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mutex = {
        let mut g = mapa
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() > 64 {
            g.retain(|_, w| w.strong_count() > 0);
        }
        let chave = (area_id.to_owned(), caminho_rel.to_owned());
        if let Some(m) = g.get(&chave).and_then(Weak::upgrade) {
            m
        } else {
            let novo = Arc::new(tokio::sync::Mutex::new(()));
            g.insert(chave, Arc::downgrade(&novo));
            novo
        }
    };
    mutex.lock_owned().await
}

fn renameat_sem_sobrescrever(
    pai_fd: &rustix::fd::OwnedFd,
    orig: &str,
    dest: &str,
) -> rustix::io::Result<()> {
    match renameat_with(pai_fd, orig, pai_fd, dest, RenameFlags::NOREPLACE) {
        Err(Errno::NOSYS) => {
            if statat(pai_fd, dest, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                return Err(Errno::EXIST);
            }
            renameat(pai_fd, orig, pai_fd, dest)
        }
        outro => outro,
    }
}

/// Testa conexão do destino e persiste o resultado (`ultimo_teste_em` / `ultimo_erro`).
pub async fn testar_destino(
    repo: &RepositorioNuvem,
    destino: &DestinoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    agora_ms: i64,
) -> Result<(), Recusa> {
    let cfg = destino.config_tipada()?;
    let res = match (&cfg, cred) {
        (ConfigDestino::R2(c), CredencialProvedor::R2(k)) => {
            ClienteR2::novo(c, k, transporte).testar_conexao().await
        }
        (ConfigDestino::GoogleDrive(c), CredencialProvedor::GoogleDrive(k)) => {
            ClienteGoogleDrive::novo(c, k, transporte)
                .testar_conexao()
                .await
        }
        (ConfigDestino::Github(c), CredencialProvedor::Github(k)) => {
            ClienteGithub::novo(c, k, transporte).testar_conexao().await
        }
        _ => Err(Recusa::entrada_invalida(
            "Tipo de credencial do Cofre não corresponde ao provedor do destino.",
        )),
    };
    match &res {
        Ok(()) => {
            repo.marcar_teste_destino(&destino.id, agora_ms, None)
                .await?
        }
        Err(e) => {
            let _ = repo
                .marcar_teste_destino(&destino.id, agora_ms, Some(&e.mensagem))
                .await;
        }
    }
    res
}

/// Envia um arquivo local para o destino e cria/atualiza o vínculo.
/// Quando `pedido.liberar_local == true`, só remove o arquivo local **após** confirmar integridade
/// no remoto, checar que o arquivo local não mudou durante o upload e gravar `somente_nuvem`.
pub async fn enviar_ou_descarregar(
    repo: &RepositorioNuvem,
    destino: &DestinoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    pedido: &PedidoEnvioLocal<'_>,
) -> Result<VinculoNuvem, Recusa> {
    if !destino.ativo {
        return Err(Recusa::conflito("Destino de nuvem está desativado."));
    }
    if destino.somente_leitura {
        return Err(Recusa::proibido(
            "Destino de nuvem está em modo somente leitura.",
        ));
    }
    let caminho_rel = validar_caminho_relativo(pedido.caminho_rel, false)?;
    if caminho_sensivel_para_nuvem(&caminho_rel) {
        return Err(Recusa::proibido(
            "Arquivo sensível (.git, .secrets, .env, chave privada) não pode ser enviado à nuvem.",
        ));
    }

    let _trava_envio = adquirir_trava_envio(pedido.area_id, &caminho_rel).await;

    let cfg = destino.config_tipada()?;
    let raiz_fd = abrir_raiz_fd(pedido.raiz_confinamento)?;
    let (arq_std, meta_antes) = abrir_arquivo_leitura_confinado(&raiz_fd, &caminho_rel)?;
    let tamanho = meta_antes.len();
    let ino_antes = meta_antes.ino();
    let dev_antes = meta_antes.dev();
    let mtime_s_antes = meta_antes.mtime();
    let mtime_ns_antes = meta_antes.mtime_nsec();
    let mtime_ms = mtime_ms_de_meta(&meta_antes, pedido.agora_ms);

    validar_tamanho_para_destino(&cfg, tamanho, pedido.mime_seguro)?;

    // Calcula SHA-256 em fluxo (blocos de 64 KiB) sem carregar o arquivo inteiro em RAM.
    let mut arq = fs::File::from_std(arq_std);
    let mut hasher = Sha256::new();
    let mut total_lido = 0u64;
    let mut buf_hash = vec![0u8; 64 * 1024];
    loop {
        let n = arq
            .read(&mut buf_hash)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler arquivo local para hash: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf_hash[..n]);
        total_lido = total_lido.saturating_add(n as u64);
    }
    if total_lido != tamanho {
        return Err(Recusa::conflito(
            "Arquivo local mudou durante a leitura; envio abortado sem alterar nada.",
        ));
    }
    let sha256 = hex::encode(hasher.finalize());
    arq.seek(std::io::SeekFrom::Start(0))
        .await
        .map_err(|e| Recusa::erro_interno(format!("reposicionar arquivo local: {e}")))?;

    let vinculo_prev = match pedido.origem {
        OrigemVinculo::Area => {
            repo.obter_vinculo_area(pedido.area_id, &caminho_rel)
                .await?
        }
        OrigemVinculo::Drive => match pedido.drive_arquivo_id {
            Some(did) => repo.obter_vinculo_drive(did, pedido.drive_versao).await?,
            None => {
                return Err(Recusa::entrada_invalida(
                    "drive_arquivo_id obrigatório para origem drive.",
                ));
            }
        },
    };
    let vinculo_mesmo_dest = vinculo_prev
        .as_ref()
        .filter(|v| v.destino_id == destino.id && v.area_id == pedido.area_id);
    // Se já existe vínculo neste mesmo destino e área (incluindo legado sem namespace),
    // preserva a `chave_remota` gravada para não perder acesso nem criar órfão no remoto.
    let chave_remota = match vinculo_mesmo_dest {
        Some(prev) => prev.chave_remota.clone(),
        None => montar_chave_remota_vinculo(
            cfg.prefixo(),
            pedido.origem,
            pedido.area_id,
            pedido.drive_arquivo_id,
            pedido.drive_versao,
            &caminho_rel,
        )?,
    };

    repo.validar_posse_chave_remota(
        &destino.id,
        &chave_remota,
        pedido.origem,
        pedido.area_id,
        &caminho_rel,
        pedido.drive_arquivo_id,
        pedido.drive_versao,
        vinculo_prev.as_ref().map(|v| v.id.as_str()),
    )
    .await?;

    let (id_remoto, etag_remoto, md5_remoto, verificado_ok) = match (&cfg, cred) {
        (ConfigDestino::R2(c), CredencialProvedor::R2(k)) => {
            let cli = ClienteR2::novo(c, k, transporte);
            let enviado = cli
                .enviar_arquivo(
                    &chave_remota,
                    &mut arq,
                    tamanho,
                    pedido.mime_seguro,
                    &sha256,
                )
                .await?;
            // Conferência obrigatória pós-upload (HeadObject) antes de qualquer offload!
            let head = cli.head_objeto(&chave_remota).await?.ok_or_else(|| {
                Recusa::indisponivel("R2 não confirmou objeto no HeadObject pós-envio.")
            })?;
            let ok = head.tamanho == tamanho
                && head
                    .sha256_remoto
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case(&sha256));
            (None, head.etag.or(enviado.etag), None, ok)
        }
        (ConfigDestino::GoogleDrive(c), CredencialProvedor::GoogleDrive(k)) => {
            let cli = ClienteGoogleDrive::novo(c, k, transporte);
            // Só reaproveita id_remoto se pertencer à MESMA origem e ao MESMO destino Google Drive.
            let existente = vinculo_mesmo_dest.and_then(|v| v.id_remoto.as_deref());
            let enviado = cli
                .enviar_arquivo(
                    &chave_remota,
                    &mut arq,
                    tamanho,
                    pedido.mime_seguro,
                    existente,
                )
                .await?;
            let ok = enviado.tamanho == tamanho
                && enviado
                    .sha256
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case(&sha256));
            (Some(enviado.id_remoto), None, enviado.md5, ok)
        }
        (ConfigDestino::Github(c), CredencialProvedor::Github(k)) => {
            // ReleaseAssets transmite em fluxo O(1) RAM (até 2 GiB); Contents API até 100 MiB.
            let cli = ClienteGithub::novo(c, k, transporte);
            let msg = format!("nuvem: enviar {caminho_rel}");
            let enviado = cli
                .enviar_arquivo(&chave_remota, &mut arq, tamanho, pedido.mime_seguro, &msg)
                .await?;
            let ok = enviado.tamanho == tamanho;
            (enviado.id_remoto, enviado.sha_git, None, ok)
        }
        _ => {
            return Err(Recusa::entrada_invalida(
                "Tipo de credencial incompatível com o destino.",
            ));
        }
    };
    drop(arq);

    if !verificado_ok {
        return Err(Recusa::conflito(
            "Conferência pós-envio divergiu do tamanho/hash local; arquivo local preservado.",
        ));
    }

    let entrada_vinculo = EntradaVinculoNuvem {
        origem: pedido.origem,
        area_id: pedido.area_id.to_owned(),
        caminho_rel: caminho_rel.clone(),
        drive_arquivo_id: pedido.drive_arquivo_id,
        drive_versao: pedido.drive_versao,
        destino_id: destino.id.clone(),
        chave_remota,
        id_remoto,
        etag_remoto,
        sha256,
        md5: md5_remoto,
        tamanho_bytes: tamanho,
        mime_seguro: pedido.mime_seguro.to_owned(),
        mtime_ms,
        estado_local: if pedido.liberar_local {
            EstadoLocalVinculo::SomenteNuvem
        } else {
            EstadoLocalVinculo::LocalENuvem
        },
        miniatura_chave: pedido.miniatura_chave.clone(),
    };

    // Em `liberar_local = true`, isola o alvo com `renameat` atômico para nome temporário
    // exclusivo antes do `await salvar_vinculo`, valida `dev/ino/len/mtime` no temporário via
    // `openat2`, salva o vínculo e só então remove o temporário exclusivo com `unlinkat`.
    if pedido.liberar_local {
        let (pai_rel, nome_arq) = match caminho_rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => (".", caminho_rel.as_str()),
        };
        let pai_fd = openat2_confinado(
            &raiz_fd,
            pai_rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CONFINADO,
        )
        .map_err(|e| mapear_errno_confinado(e, "abrir pasta pai para liberar disco"))?;

        let st_antes_ren = statat(&pai_fd, nome_arq, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| {
            Recusa::conflito("Arquivo local desapareceu ou mudou antes da liberação.")
        })?;
        let ft = FileType::from_raw_mode(st_antes_ren.st_mode);
        if ft == FileType::Symlink {
            return Err(Recusa::proibido(
                "Destino local tornou-se link simbólico; liberação abortada (PS-A3).",
            ));
        }
        if ft != FileType::RegularFile
            || st_antes_ren.st_dev != dev_antes
            || st_antes_ren.st_ino != ino_antes
            || u64::try_from(st_antes_ren.st_size).ok() != Some(tamanho)
            || st_antes_ren.st_mtime != mtime_s_antes
            || i64::try_from(st_antes_ren.st_mtime_nsec).ok() != Some(mtime_ns_antes)
        {
            return Err(Recusa::conflito(
                "Arquivo local foi modificado durante o envio; preservado localmente sem apagar.",
            ));
        }

        let tmp_nome = format!(".{}.tmp", gerar_id_opaco("orq-offload")?);
        renameat_sem_sobrescrever(&pai_fd, nome_arq, &tmp_nome).map_err(|e| {
            mapear_errno_confinado(e, "renameat ao isolar cópia para liberar disco")
        })?;

        let meta_ok = abrir_arquivo_leitura_confinado(&pai_fd, &tmp_nome)
            .ok()
            .is_some_and(|(_arq_tmp, meta_tmp)| {
                let mtime_tmp = mtime_ms_de_meta(&meta_tmp, 0);
                meta_tmp.dev() == dev_antes
                    && meta_tmp.ino() == ino_antes
                    && meta_tmp.len() == tamanho
                    && meta_tmp.mtime() == mtime_s_antes
                    && meta_tmp.mtime_nsec() == mtime_ns_antes
                    && mtime_tmp == mtime_ms
            });
        if !meta_ok {
            let _ = renameat_sem_sobrescrever(&pai_fd, &tmp_nome, nome_arq);
            return Err(Recusa::conflito(
                "Arquivo local foi modificado durante o envio; preservado localmente sem apagar.",
            ));
        }

        let vinculo = match repo.salvar_vinculo(&entrada_vinculo, pedido.agora_ms).await {
            Ok(v) => v,
            Err(e) => {
                let _ = renameat_sem_sobrescrever(&pai_fd, &tmp_nome, nome_arq);
                return Err(e);
            }
        };

        if let Err(e) = unlinkat(&pai_fd, &tmp_nome, AtFlags::empty()) {
            let err_msg = mapear_errno_confinado(e, "unlinkat ao liberar disco").mensagem;
            let _ = renameat_sem_sobrescrever(&pai_fd, &tmp_nome, nome_arq);
            let _ = repo
                .atualizar_estado_vinculo(
                    &vinculo.id,
                    EstadoLocalVinculo::LocalENuvem,
                    None,
                    Some(&format!("falha ao liberar disco local: {err_msg}")),
                    pedido.agora_ms,
                )
                .await;
            return Err(Recusa::erro_interno(format!(
                "Arquivo enviado e conferido na nuvem, mas falhou ao remover cópia local: {err_msg}"
            )));
        }
        Ok(vinculo)
    } else {
        repo.salvar_vinculo(&entrada_vinculo, pedido.agora_ms).await
    }
}

/// Proxy `Range` sob demanda para visualização (vídeo/áudio/texto/imagem) sem gravar no disco.
pub async fn ler_faixa_remota(
    destino: &DestinoNuvem,
    vinculo: &VinculoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    inicio: u64,
    fim_inclusivo: u64,
) -> Result<FaixaProxyNuvem, Recusa> {
    let cfg = destino.config_tipada()?;
    match (&cfg, cred) {
        (ConfigDestino::R2(c), CredencialProvedor::R2(k)) => {
            let f = ClienteR2::novo(c, k, transporte)
                .ler_faixa(&vinculo.chave_remota, inicio, fim_inclusivo)
                .await?;
            Ok(FaixaProxyNuvem {
                status: f.status,
                bytes: f.bytes,
                content_range: f.content_range,
                tamanho_total: f.tamanho_total.unwrap_or(vinculo.tamanho_bytes),
                etag: f.etag,
            })
        }
        (ConfigDestino::GoogleDrive(c), CredencialProvedor::GoogleDrive(k)) => {
            let fid = vinculo.id_remoto.as_deref().ok_or_else(|| {
                Recusa::conflito("Vínculo do Google Drive sem id_remoto gravado.")
            })?;
            let f = ClienteGoogleDrive::novo(c, k, transporte)
                .ler_faixa(fid, inicio, fim_inclusivo)
                .await?;
            Ok(FaixaProxyNuvem {
                status: f.status,
                bytes: f.bytes,
                content_range: f.content_range,
                tamanho_total: f.tamanho_total.unwrap_or(vinculo.tamanho_bytes),
                etag: None,
            })
        }
        (ConfigDestino::Github(c), CredencialProvedor::Github(k)) => {
            let f = ClienteGithub::novo(c, k, transporte)
                .ler_faixa(
                    &vinculo.chave_remota,
                    vinculo.id_remoto.as_deref(),
                    inicio,
                    fim_inclusivo,
                )
                .await?;
            Ok(FaixaProxyNuvem {
                status: f.status,
                bytes: f.bytes,
                content_range: f.content_range,
                tamanho_total: f.tamanho_total.unwrap_or(vinculo.tamanho_bytes),
                etag: None,
            })
        }
        _ => Err(Recusa::entrada_invalida(
            "Credencial incompatível com o destino do vínculo.",
        )),
    }
}

/// Hidrata (traz de volta para o disco local) um arquivo `somente_nuvem` em blocos `Range`,
/// confinado pelo kernel (`openat2` + `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), conferindo
/// **SHA-256** antes de renomear atomicamente (`renameat`) para o destino final.
pub async fn trazer_para_disco(
    repo: &RepositorioNuvem,
    destino: &DestinoNuvem,
    vinculo: &VinculoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    raiz_confinamento: &Path,
    agora_ms: i64,
) -> Result<VinculoNuvem, Recusa> {
    if !destino.ativo {
        return Err(Recusa::conflito("Destino de nuvem está desativado."));
    }
    let caminho_rel = validar_caminho_relativo(&vinculo.caminho_rel, false)?;
    if caminho_sensivel_para_nuvem(&caminho_rel) {
        return Err(Recusa::proibido(
            "Caminho sensível/trancado não pode ser hidratado via nuvem (PS-A6).",
        ));
    }
    let raiz_fd = abrir_raiz_fd(raiz_confinamento)?;
    let (pai_fd, nome_final) = garantir_pasta_pai_confinada(&raiz_fd, &caminho_rel)?;

    // Recusa sobrescrever link simbólico ou diretório já existente no destino.
    if let Ok(st) = statat(&pai_fd, &nome_final, AtFlags::SYMLINK_NOFOLLOW) {
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink {
            return Err(Recusa::proibido(
                "Destino local é um link simbólico; hidratação recusada (PS-A3).",
            ));
        }
        if ft == FileType::Directory {
            return Err(Recusa::conflito(
                "Destino local é uma pasta; hidratação recusada.",
            ));
        }
    }

    let tmp_nome = format!(".{}.{}", nome_final, gerar_id_opaco("tmp")?);
    let tmp_fd = openat2_confinado(
        &pai_fd,
        &tmp_nome,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        RESOLVE_CONFINADO,
    )
    .map_err(|e| mapear_errno_confinado(e, "criar temporário confinado"))?;

    let res = async {
        let mut arq = fs::File::from_std(std::fs::File::from(tmp_fd));
        let mut hasher = Sha256::new();
        let total = vinculo.tamanho_bytes;
        let mut offset = 0u64;
        while offset < total {
            let fim = offset
                .saturating_add(TETO_FAIXA_NUVEM_BYTES - 1)
                .min(total - 1);
            let faixa = ler_faixa_remota(destino, vinculo, cred, transporte, offset, fim).await?;
            if faixa.bytes.is_empty() {
                return Err(Recusa::indisponivel(
                    "Download remoto interrompido antes do tamanho esperado.",
                ));
            }
            arq.write_all(&faixa.bytes)
                .await
                .map_err(|e| Recusa::erro_interno(format!("escrever temporário: {e}")))?;
            hasher.update(&faixa.bytes);
            offset = offset.saturating_add(faixa.bytes.len() as u64);
        }
        arq.flush()
            .await
            .map_err(|e| Recusa::erro_interno(format!("flush temporário: {e}")))?;
        arq.sync_data()
            .await
            .map_err(|e| Recusa::erro_interno(format!("sync temporário: {e}")))?;
        let std_arq = arq.into_std().await;
        let _ = fchmod(&std_arq, Mode::from_raw_mode(0o660));
        drop(std_arq);

        let sha_real = hex::encode(hasher.finalize());
        // Vínculos indexados de bucket R2 existente podem ter sha256 sentinela zerado (00..00) até a
        // primeira leitura; se o sha256 gravado for real, a conferência é obrigatória!
        let sha_sentinela = vinculo.sha256.bytes().all(|b| b == b'0');
        if !sha_sentinela && sha_real != vinculo.sha256 {
            return Err(Recusa::conflito(
                "Integridade SHA-256 falhou ao trazer arquivo da nuvem; temporário descartado.",
            ));
        }

        // Reconfere antes do renameat que ninguém colocou um symlink no alvo.
        if let Ok(st) = statat(&pai_fd, &nome_final, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
        {
            return Err(Recusa::proibido(
                "Destino local tornou-se link simbólico; hidratação abortada (PS-A3).",
            ));
        }
        renameat(&pai_fd, &tmp_nome, &pai_fd, &nome_final)
            .map_err(|e| mapear_errno_confinado(e, "renameat arquivo hidratado"))?;
        Ok::<String, Recusa>(sha_real)
    }
    .await;

    let sha_final = match res {
        Ok(s) => s,
        Err(e) => {
            let _ = unlinkat(&pai_fd, &tmp_nome, AtFlags::empty());
            return Err(e);
        }
    };

    // Atualiza vínculo para local_e_nuvem (e fixa o sha256 real caso fosse indexado).
    repo.salvar_vinculo(
        &EntradaVinculoNuvem {
            origem: vinculo.origem,
            area_id: vinculo.area_id.clone(),
            caminho_rel: vinculo.caminho_rel.clone(),
            drive_arquivo_id: vinculo.drive_arquivo_id,
            drive_versao: vinculo.drive_versao,
            destino_id: vinculo.destino_id.clone(),
            chave_remota: vinculo.chave_remota.clone(),
            id_remoto: vinculo.id_remoto.clone(),
            etag_remoto: vinculo.etag_remoto.clone(),
            sha256: sha_final,
            md5: vinculo.md5.clone(),
            tamanho_bytes: vinculo.tamanho_bytes,
            mime_seguro: vinculo.mime_seguro.clone(),
            mtime_ms: vinculo.mtime_ms,
            estado_local: EstadoLocalVinculo::LocalENuvem,
            miniatura_chave: vinculo.miniatura_chave.clone(),
        },
        agora_ms,
    )
    .await
}

/// Indexa arquivos já existentes num prefixo do R2, pasta do Google Drive ou repo do GitHub,
/// criando vínculos `somente_nuvem` (ou `local_e_nuvem` se já existir localmente) sem copiar bytes.
#[allow(clippy::too_many_arguments)]
pub async fn indexar_remoto(
    repo: &RepositorioNuvem,
    destino: &DestinoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    area_id: &str,
    raiz_area: Option<&Path>,
    subprefixo: &str,
    limite: usize,
    agora_ms: i64,
) -> Result<ResumoIndexacao, Recusa> {
    if !destino.ativo {
        return Err(Recusa::conflito("Destino de nuvem está desativado."));
    }
    let cfg = destino.config_tipada()?;
    let mut resumo = ResumoIndexacao {
        destino_id: destino.id.clone(),
        total_encontrados: 0,
        vinculados: 0,
        ignorados_ja_locais: 0,
        ignorados_invalidos: 0,
    };
    let sha_zero = "0".repeat(64);
    let prefixo_busca = if subprefixo.trim().is_empty() {
        cfg.prefixo().to_owned()
    } else if cfg.prefixo().is_empty() {
        subprefixo.trim().trim_matches('/').to_owned()
    } else {
        format!(
            "{}/{}",
            cfg.prefixo().trim_matches('/'),
            subprefixo.trim().trim_matches('/')
        )
    };

    match (&cfg, cred) {
        (ConfigDestino::R2(c), CredencialProvedor::R2(k)) => {
            let objs = ClienteR2::novo(c, k, transporte)
                .listar_objetos(&prefixo_busca, limite)
                .await?;
            resumo.total_encontrados = objs.len();
            for obj in objs {
                let Some(cam_rel) =
                    retirar_prefixo_e_namespace_area(&c.prefixo, area_id, &obj.chave)
                else {
                    resumo.ignorados_invalidos += 1;
                    continue;
                };
                if caminho_sensivel_para_nuvem(&cam_rel)
                    || caminho_execucao_automatica_para_nuvem(&cam_rel)
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                if repo
                    .validar_posse_chave_remota(
                        &destino.id,
                        &obj.chave,
                        OrigemVinculo::Area,
                        area_id,
                        &cam_rel,
                        None,
                        None,
                        None,
                    )
                    .await
                    .is_err()
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                let existe_local =
                    raiz_area.is_some_and(|r| arquivo_regular_confinado_existe(r, &cam_rel));
                let estado = if existe_local {
                    resumo.ignorados_ja_locais += 1;
                    EstadoLocalVinculo::LocalENuvem
                } else {
                    EstadoLocalVinculo::SomenteNuvem
                };
                let (sha_final, md5_final) = preservar_hashes_existentes(
                    repo,
                    area_id,
                    &cam_rel,
                    &destino.id,
                    &obj.chave,
                    obj.tamanho,
                    obj.etag.as_deref(),
                    obj.sha256_remoto,
                    None,
                    &sha_zero,
                )
                .await?;
                let mime = inferir_mime_por_extensao(&cam_rel);
                repo.salvar_vinculo(
                    &EntradaVinculoNuvem {
                        origem: OrigemVinculo::Area,
                        area_id: area_id.to_owned(),
                        caminho_rel: cam_rel,
                        drive_arquivo_id: None,
                        drive_versao: None,
                        destino_id: destino.id.clone(),
                        chave_remota: obj.chave,
                        id_remoto: None,
                        etag_remoto: obj.etag,
                        sha256: sha_final,
                        md5: md5_final,
                        tamanho_bytes: obj.tamanho,
                        mime_seguro: mime.to_owned(),
                        mtime_ms: if obj.mtime_ms > 0 {
                            obj.mtime_ms
                        } else {
                            agora_ms
                        },
                        estado_local: estado,
                        miniatura_chave: None,
                    },
                    agora_ms,
                )
                .await?;
                resumo.vinculados += 1;
            }
        }
        (ConfigDestino::GoogleDrive(c), CredencialProvedor::GoogleDrive(k)) => {
            let arqs = ClienteGoogleDrive::novo(c, k, transporte)
                .listar_arquivos_recursivo_com_prefixo(&prefixo_busca, limite)
                .await?;
            let prefixo_busca_barra = if prefixo_busca.is_empty() {
                String::new()
            } else {
                format!("{prefixo_busca}/")
            };
            for arq in arqs {
                let Ok(chave_norm) = validar_caminho_relativo(&arq.caminho_rel, false) else {
                    resumo.total_encontrados += 1;
                    resumo.ignorados_invalidos += 1;
                    continue;
                };
                if !prefixo_busca.is_empty()
                    && chave_norm != prefixo_busca
                    && !chave_norm.starts_with(&prefixo_busca_barra)
                {
                    continue;
                }
                resumo.total_encontrados += 1;
                let Some(cam_rel) =
                    retirar_prefixo_e_namespace_area(&c.prefixo, area_id, &chave_norm)
                else {
                    resumo.ignorados_invalidos += 1;
                    continue;
                };
                if caminho_sensivel_para_nuvem(&cam_rel)
                    || caminho_execucao_automatica_para_nuvem(&cam_rel)
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                if repo
                    .validar_posse_chave_remota(
                        &destino.id,
                        &chave_norm,
                        OrigemVinculo::Area,
                        area_id,
                        &cam_rel,
                        None,
                        None,
                        None,
                    )
                    .await
                    .is_err()
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                let existe_local =
                    raiz_area.is_some_and(|r| arquivo_regular_confinado_existe(r, &cam_rel));
                let estado = if existe_local {
                    resumo.ignorados_ja_locais += 1;
                    EstadoLocalVinculo::LocalENuvem
                } else {
                    EstadoLocalVinculo::SomenteNuvem
                };
                let (sha_final, md5_final) = preservar_hashes_existentes(
                    repo,
                    area_id,
                    &cam_rel,
                    &destino.id,
                    &chave_norm,
                    arq.tamanho,
                    None,
                    arq.sha256,
                    arq.md5,
                    &sha_zero,
                )
                .await?;
                let mime = inferir_mime_por_extensao(&cam_rel);
                repo.salvar_vinculo(
                    &EntradaVinculoNuvem {
                        origem: OrigemVinculo::Area,
                        area_id: area_id.to_owned(),
                        caminho_rel: cam_rel,
                        drive_arquivo_id: None,
                        drive_versao: None,
                        destino_id: destino.id.clone(),
                        chave_remota: chave_norm,
                        id_remoto: Some(arq.id_remoto),
                        etag_remoto: None,
                        sha256: sha_final,
                        md5: md5_final,
                        tamanho_bytes: arq.tamanho,
                        mime_seguro: mime.to_owned(),
                        mtime_ms: if arq.mtime_ms > 0 {
                            arq.mtime_ms
                        } else {
                            agora_ms
                        },
                        estado_local: estado,
                        miniatura_chave: None,
                    },
                    agora_ms,
                )
                .await?;
                resumo.vinculados += 1;
            }
        }
        (ConfigDestino::Github(c), CredencialProvedor::Github(k)) => {
            let objs = ClienteGithub::novo(c, k, transporte)
                .listar_objetos(&prefixo_busca, limite)
                .await?;
            resumo.total_encontrados = objs.len();
            for obj in objs {
                let Some(cam_rel) =
                    retirar_prefixo_e_namespace_area(&c.prefixo, area_id, &obj.chave)
                else {
                    resumo.ignorados_invalidos += 1;
                    continue;
                };
                if caminho_sensivel_para_nuvem(&cam_rel)
                    || caminho_execucao_automatica_para_nuvem(&cam_rel)
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                if repo
                    .validar_posse_chave_remota(
                        &destino.id,
                        &obj.chave,
                        OrigemVinculo::Area,
                        area_id,
                        &cam_rel,
                        None,
                        None,
                        None,
                    )
                    .await
                    .is_err()
                {
                    resumo.ignorados_invalidos += 1;
                    continue;
                }
                let existe_local =
                    raiz_area.is_some_and(|r| arquivo_regular_confinado_existe(r, &cam_rel));
                let estado = if existe_local {
                    resumo.ignorados_ja_locais += 1;
                    EstadoLocalVinculo::LocalENuvem
                } else {
                    EstadoLocalVinculo::SomenteNuvem
                };
                let (sha_final, md5_final) = preservar_hashes_existentes(
                    repo,
                    area_id,
                    &cam_rel,
                    &destino.id,
                    &obj.chave,
                    obj.tamanho,
                    obj.sha_git.as_deref(),
                    None,
                    None,
                    &sha_zero,
                )
                .await?;
                let mime = inferir_mime_por_extensao(&cam_rel);
                repo.salvar_vinculo(
                    &EntradaVinculoNuvem {
                        origem: OrigemVinculo::Area,
                        area_id: area_id.to_owned(),
                        caminho_rel: cam_rel,
                        drive_arquivo_id: None,
                        drive_versao: None,
                        destino_id: destino.id.clone(),
                        chave_remota: obj.chave,
                        id_remoto: obj.id_remoto,
                        etag_remoto: obj.sha_git,
                        sha256: sha_final,
                        md5: md5_final,
                        tamanho_bytes: obj.tamanho,
                        mime_seguro: mime.to_owned(),
                        mtime_ms: agora_ms,
                        estado_local: estado,
                        miniatura_chave: None,
                    },
                    agora_ms,
                )
                .await?;
                resumo.vinculados += 1;
            }
        }
        _ => {
            return Err(Recusa::entrada_invalida(
                "Credencial incompatível com o destino.",
            ));
        }
    }

    Ok(resumo)
}

/// Apaga o objeto remoto (ou envia à lixeira no Google Drive) e remove o vínculo local.
pub async fn apagar_no_remoto(
    repo: &RepositorioNuvem,
    destino: &DestinoNuvem,
    vinculo: &VinculoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
) -> Result<(), Recusa> {
    if !destino.ativo {
        return Err(Recusa::conflito("Destino de nuvem está desativado."));
    }
    if destino.somente_leitura {
        return Err(Recusa::proibido(
            "Destino está em modo somente leitura; remoção remota recusada.",
        ));
    }
    let atual = repo
        .obter_vinculo(&vinculo.id)
        .await?
        .ok_or_else(|| Recusa::nao_encontrado("Vínculo de nuvem não encontrado."))?;
    if atual.area_id != vinculo.area_id
        || atual.origem != vinculo.origem
        || atual.destino_id != vinculo.destino_id
        || atual.chave_remota != vinculo.chave_remota
    {
        return Err(Recusa::conflito(
            "Vínculo divergente do registro atual no repositório; remoção remota recusada.",
        ));
    }
    repo.validar_posse_chave_remota(
        &vinculo.destino_id,
        &vinculo.chave_remota,
        vinculo.origem,
        &vinculo.area_id,
        &vinculo.caminho_rel,
        vinculo.drive_arquivo_id,
        vinculo.drive_versao,
        Some(&vinculo.id),
    )
    .await?;
    let cfg = destino.config_tipada()?;
    match (&cfg, cred) {
        (ConfigDestino::R2(c), CredencialProvedor::R2(k)) => {
            ClienteR2::novo(c, k, transporte)
                .apagar_objeto(&vinculo.chave_remota)
                .await?;
        }
        (ConfigDestino::GoogleDrive(c), CredencialProvedor::GoogleDrive(k)) => {
            if let Some(ref fid) = vinculo.id_remoto {
                ClienteGoogleDrive::novo(c, k, transporte)
                    .enviar_para_lixeira(fid)
                    .await?;
            }
        }
        (ConfigDestino::Github(c), CredencialProvedor::Github(k)) => {
            ClienteGithub::novo(c, k, transporte)
                .apagar_remoto(&vinculo.chave_remota, vinculo.id_remoto.as_deref())
                .await?;
        }
        _ => {
            return Err(Recusa::entrada_invalida(
                "Credencial incompatível com o destino.",
            ));
        }
    }
    repo.remover_vinculo(&vinculo.id).await
}

#[allow(clippy::too_many_arguments)]
async fn preservar_hashes_existentes(
    repo: &RepositorioNuvem,
    area_id: &str,
    caminho_rel: &str,
    destino_id: &str,
    chave_remota: &str,
    tamanho_bytes: u64,
    etag_remoto: Option<&str>,
    sha_novo: Option<String>,
    md5_novo: Option<String>,
    sha_zero: &str,
) -> Result<(String, Option<String>), Recusa> {
    let sha_real_novo = sha_novo.filter(|s| s.len() == 64 && !s.bytes().all(|b| b == b'0'));
    if let Some(s) = sha_real_novo {
        return Ok((s, md5_novo));
    }
    if let Some(ex) = repo.obter_vinculo_area(area_id, caminho_rel).await? {
        let etag_compativel = match (etag_remoto, ex.etag_remoto.as_deref()) {
            (Some(a), Some(b)) => a.trim_matches('"') == b.trim_matches('"'),
            (None, _) | (_, None) => true,
        };
        let ex_sha_real = ex.sha256.len() == 64 && !ex.sha256.bytes().all(|b| b == b'0');
        if ex_sha_real
            && ex.destino_id == destino_id
            && ex.chave_remota == chave_remota
            && ex.tamanho_bytes == tamanho_bytes
            && etag_compativel
        {
            return Ok((ex.sha256, md5_novo.or(ex.md5)));
        }
    }
    Ok((sha_zero.to_owned(), md5_novo))
}

/// Janela mínima de estabilidade antes de política automática mover/copiar arquivo (2 min).
pub const JANELA_ESTABILIDADE_POLITICA_MS: i64 = 120_000;

/// Resumo de uma rodada de avaliação de política automática (F4, opt-in).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoPolitica {
    pub analisados: u64,
    pub processados: u64,
    pub pulados: u64,
    pub erros: u64,
}

/// Avalia e executa (com orçamento máximo por rodada) uma política automática opt-in de uma área.
/// Nunca toca arquivos em caminhos sensíveis, links simbólicos ou arquivos modificados há menos de
/// 2 minutos; só remove bytes locais no modo `Descarregar` após verificação de integridade.
#[allow(clippy::too_many_arguments)]
pub async fn avaliar_politica_area(
    repo: &RepositorioNuvem,
    politica: &PoliticaNuvem,
    destino: &DestinoNuvem,
    cred: &CredencialProvedor,
    transporte: &dyn TransporteNuvem,
    raiz_area: &Path,
    max_por_rodada: usize,
    agora_ms: i64,
) -> Result<ResumoPolitica, Recusa> {
    if !politica.habilitada || politica.pausada || !destino.ativo || destino.somente_leitura {
        return Ok(ResumoPolitica::default());
    }
    if politica.origem != OrigemVinculo::Area {
        return Ok(ResumoPolitica::default());
    }
    let prefixo = politica.prefixo_caminho.trim().trim_matches('/');
    let raiz_fd = match abrir_raiz_fd(raiz_area) {
        Ok(fd) => fd,
        Err(e) if e.status == 404 => return Ok(ResumoPolitica::default()),
        Err(e) => return Err(e),
    };
    let base = if prefixo.is_empty() {
        raiz_area.to_path_buf()
    } else {
        let norm = validar_caminho_relativo(prefixo, true)?;
        // Confina a abertura do prefixo com openat2 (RESOLVE_BENEATH | NO_SYMLINKS) para nunca
        // caminhar fora da raiz da área caso o prefixo contenha um link simbólico.
        match openat2_confinado(
            &raiz_fd,
            &norm,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CONFINADO,
        ) {
            Ok(_) => raiz_area.join(&norm),
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(ResumoPolitica::default()),
            Err(e) => return Err(mapear_errno_confinado(e, "abrir prefixo de política")),
        }
    };

    let limite = max_por_rodada.clamp(1, 100);
    let min_idade_ms = politica
        .dias_inativo
        .max(0)
        .saturating_mul(86_400_000)
        .max(JANELA_ESTABILIDADE_POLITICA_MS);
    let liberar_local = politica.modo == ModoPolitica::Descarregar;

    let mut resumo = ResumoPolitica::default();
    let mut pilha = vec![(base, prefixo.to_owned())];

    while let Some((dir_atual, rel_atual)) = pilha.pop() {
        if resumo.processados as usize >= limite {
            break;
        }
        let mut rd = match fs::read_dir(&dir_atual).await {
            Ok(r) => r,
            Err(_) => continue,
        };
        while let Ok(Some(ent)) = rd.next_entry().await {
            if resumo.processados as usize >= limite {
                break;
            }
            let nome = ent.file_name().to_string_lossy().to_string();
            if nome.is_empty() || nome == "." || nome == ".." {
                continue;
            }
            let rel = if rel_atual.is_empty() {
                nome.clone()
            } else {
                format!("{rel_atual}/{nome}")
            };
            let caminho_fs = ent.path();
            let meta = match fs::symlink_metadata(&caminho_fs).await {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                resumo.pulados += 1;
                continue;
            }
            if meta.is_dir() {
                if caminho_sensivel_para_nuvem(&rel)
                    || caminho_execucao_automatica_para_nuvem(&rel)
                    || matches!(
                        nome.as_str(),
                        ".git" | ".secrets" | "node_modules" | "target"
                    )
                {
                    resumo.pulados += 1;
                    continue;
                }
                pilha.push((caminho_fs, rel));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            resumo.analisados += 1;
            if caminho_sensivel_para_nuvem(&rel)
                || caminho_execucao_automatica_para_nuvem(&rel)
                || meta.len() < politica.tamanho_min_bytes
            {
                resumo.pulados += 1;
                continue;
            }
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_millis()).ok())
                .unwrap_or(agora_ms);
            if agora_ms.saturating_sub(mtime_ms) < min_idade_ms {
                resumo.pulados += 1;
                continue;
            }
            if let Ok(Some(v_ex)) = repo.obter_vinculo_area(&politica.area_id, &rel).await {
                if v_ex.estado_local == EstadoLocalVinculo::SomenteNuvem {
                    resumo.pulados += 1;
                    continue;
                }
                if !liberar_local && v_ex.tamanho_bytes == meta.len() && v_ex.mtime_ms == mtime_ms {
                    resumo.pulados += 1;
                    continue;
                }
            }
            let mime = inferir_mime_por_extensao(&rel);
            let res = enviar_ou_descarregar(
                repo,
                destino,
                cred,
                transporte,
                &PedidoEnvioLocal {
                    origem: OrigemVinculo::Area,
                    area_id: &politica.area_id,
                    caminho_rel: &rel,
                    raiz_confinamento: raiz_area,
                    drive_arquivo_id: None,
                    drive_versao: None,
                    mime_seguro: mime,
                    miniatura_chave: None,
                    liberar_local,
                    agora_ms,
                },
            )
            .await;
            match res {
                Ok(_) => resumo.processados += 1,
                Err(_) => resumo.erros += 1,
            }
        }
    }

    Ok(resumo)
}

/// Lista fechada de MIME seguro por extensão para metadados de indexação remota (na entrega HTTP o
/// servidor ainda confere assinatura do 1º KiB).
pub fn inferir_mime_por_extensao(caminho: &str) -> &'static str {
    let ext = caminho
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/mp4",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "pdf" => "application/pdf",
        "md" | "mdx" | "markdown" => "text/markdown",
        "txt" | "log" | "csv" | "tsv" | "json" | "yaml" | "yml" | "toml" | "rs" | "js" | "mjs"
        | "ts" | "tsx" | "py" | "go" | "sh" | "sql" | "css" => "text/plain",
        _ => "application/octet-stream",
    }
}
