//! Domínio puro de Backup e Restauração Cifrada Unificada em R2 e Diário Pré-Rollback `A5`
//! (`CADERNO-3` §6 `C3-34..C3-39`, `R2`, `R12`, `R13`, `CM-15.2`, `P9`).
//!
//! Usa as primitivas auditadas do workspace (`aes_gcm::Aes256Gcm`, `hkdf::Hkdf<Sha256>`,
//! `sha2::Sha256`, `zeroize::Zeroizing`) em `#![forbid(unsafe_code)]`, com derivação de chave
//! exclusiva por artefato (`k_artefato`), `nonce_base_b64` único por artefato e pipeline
//! streaming real `1 MiB`/chunk (`Read` -> `Write`), integrados a `nucleo_fundacao::{cofre, ssrf}`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::io::{self, Cursor, Read, Write};

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::ssrf::{EsquemaHttp, validar_url_sintaxe};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::c3::autenticacao_2fa::{
    SegredoBytes, SegredoTexto, codificar_base64_url_sem_pad, codificar_hex_minusculo,
    contem_caracteres_controle_ou_m73, decifrar_segredo_totp, decodificar_base64_url_sem_pad,
    erro_credenciais_invalidas, hmac_sha256, igualdade_tempo_constante, ler_entropia_csprng,
    validar_hash_argon2id_phc, verificar_totp_com_anti_replay,
};
use crate::c3::{ErroC3, EscopoAcesso, EstadoConta, PapelContaS4, eh_hex_64};

// =========================================================================
// Constantes normativas (`C3-34..C3-39`)
// =========================================================================

/// Versão canônica do formato do manifesto de backup (`C3-35.4`).
pub const VERSAO_FORMATO_BACKUP: u32 = 1;
/// Tamanho máximo de cada chunk cifrado em streaming (`1 MiB`, `C3-35.3`).
pub const TAMANHO_CHUNK_BACKUP_BYTES: usize = 1024 * 1024;
/// Limite explícito de chunks por artefato (impede qualquer wrap de contador em `C3-35.3`).
pub const MAX_CHUNKS_POR_ARTEFATO: u64 = u32::MAX as u64;
/// Limite normativo NIST SP 800-38D por invocação AES-GCM (`2^36 - 32` bytes).
pub const MAX_BYTES_GCM_POR_MENSAGEM: u64 = (1u64 << 36) - 32;
/// Prefixo de domínio HKDF-SHA256 para derivação de chave exclusiva por artefato (`C3-35.2`).
pub const PREFIXO_INFO_CHAVE_ARTEFATO: &[u8] = b"nucleo-backup-v1|artefato|";
/// Tamanho do sal aleatório por execução de backup (`32 B`, `C3-35.2`).
pub const SAL_BACKUP_BYTES: usize = 32;
/// Tamanho do nonce base de AES-256-GCM (`96 bits` = `12 B`, `C3-35.3`).
pub const NONCE_BASE_BACKUP_BYTES: usize = 12;
/// Tamanho da tag de autenticação AES-256-GCM (`128 bits` = `16 B`).
pub const TAG_GCM_BYTES: usize = 16;
/// Tamanho fixo do cabeçalho binário de cada chunk no stream (`8 B indice + 1 B eh_ultimo + 4 B ct_len`).
const CABECALHO_CHUNK_STREAM_BYTES: usize = 13;
/// Tamanho mínimo da chave mestra de backup (`256 bits` = `32 B`, `C3-35.1`).
pub const CHAVE_BACKUP_MESTRA_MIN_BYTES: usize = 32;
/// Tamanho mínimo da chave HMAC do diário pré-rollback `A5` (`256 bits` = `32 B`).
pub const CHAVE_DIARIO_A5_MIN_BYTES: usize = 32;

/// Retenção padrão de snapshots diários no R2 (`14`, `1..=90`, `C3-36.3`).
pub const RETENCAO_DIARIOS_PADRAO: u32 = 14;
/// Retenção padrão de snapshots semanais no R2 (`8`, `0..=52`, `C3-36.3`).
pub const RETENCAO_SEMANAIS_PADRAO: u32 = 8;
/// Retenção padrão de snapshots mensais no R2 (`6`, `0..=36`, `C3-36.3`).
pub const RETENCAO_MENSAIS_PADRAO: u32 = 6;
/// Limiar de uso de disco em porcentagem que pausa o retrato local horário (`>= 85%`, `C3-36.3`).
pub const LIMITE_DISCO_RETRATO_LOCAL_PCT: u8 = 85;
/// Retenção do retrato local horário (`14 dias`, `C3-36.3`).
pub const RETENCAO_RETRATO_LOCAL_DIAS: u32 = 14;
/// Meta máxima de tempo de restauração completa `< 5 min` (`300 s`, `C3-37.2` / `P9`).
pub const META_RESTAURACAO_MAX_S: u64 = 300;
/// Permissão POSIX estrita do diretório de staging (`0700`, `C3-34.3`, `C3-37.1`).
pub const MODO_DIR_STAGING_OBRIGATORIO: u32 = 0o700;

/// HMAC gênese (64 zeros) usado como `hmac_anterior` para `seq == 1` no diário `A5` (`C3-38.1`).
pub const HMAC_GENESE_A5: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// =========================================================================
// AES-256-GCM auditado (`aes_gcm::Aes256Gcm`, NIST SP 800-38D, zero S-Box manual)
// =========================================================================

fn instanciar_cifra_aes256_gcm(chave: &[u8; 32]) -> Result<Aes256Gcm, ErroC3> {
    Aes256Gcm::new_from_slice(chave).map_err(|_| {
        ErroC3::invalido(
            "backup.chave_cifra_invalida",
            "Falha ao inicializar cifra AES-256-GCM.",
        )
        .com_regra("C3-35.3")
    })
}

fn validar_limite_tamanho_gcm(tamanho: usize) -> Result<(), ErroC3> {
    if (tamanho as u64) > MAX_BYTES_GCM_POR_MENSAGEM {
        return Err(ErroC3::invalido(
            "backup.tamanho_gcm_excedido",
            "Tamanho do bloco excede o limite seguro do contador AES-256-GCM (NIST SP 800-38D).",
        )
        .com_regra("C3-35.3"));
    }
    Ok(())
}

/// Cifra com AES-256-GCM via `aes_gcm::Aes256Gcm` (nonce `96 bits`, tag `128 bits`).
pub fn aes256_gcm_cifrar(
    chave: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    texto_claro: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_GCM_BYTES]), ErroC3> {
    validar_limite_tamanho_gcm(texto_claro.len())?;
    let cipher = instanciar_cifra_aes256_gcm(chave)?;
    let mut buffer = texto_claro.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buffer)
        .map_err(|_| {
            ErroC3::invalido(
                "backup.cifragem_gcm_falhou",
                "Falha ao cifrar bloco com AES-256-GCM.",
            )
            .com_regra("C3-35.3")
        })?;
    let mut tag_arr = [0u8; TAG_GCM_BYTES];
    tag_arr.copy_from_slice(tag.as_slice());
    Ok((buffer, tag_arr))
}

/// Decifra com AES-256-GCM via `aes_gcm::Aes256Gcm`, verificando a tag antes de devolver o texto claro.
pub fn aes256_gcm_decifrar(
    chave: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag_recebida: &[u8; TAG_GCM_BYTES],
) -> Result<Vec<u8>, ErroC3> {
    validar_limite_tamanho_gcm(ciphertext.len())?;
    let cipher = instanciar_cifra_aes256_gcm(chave)?;
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            &mut buffer,
            Tag::from_slice(tag_recebida),
        )
        .map_err(|_| {
            ErroC3::improprio(
                "backup.integridade_chunk_invalida",
                "Falha na verificação criptográfica AES-256-GCM do chunk.",
            )
            .com_regra("C3-35.3")
        })?;
    Ok(buffer)
}

// =========================================================================
// Chaves com `Debug` `[REDACTED]`, `PartialEq` constante e `Zeroizing` integral
// =========================================================================

/// Chave mestra de backup (`>= 256 bits`, nunca incluída no bucket R2, `C3-35.1`).
#[derive(Clone)]
pub struct ChaveBackupMestra(SegredoBytes);

impl ChaveBackupMestra {
    pub fn nova(bytes: Vec<u8>) -> Result<Self, ErroC3> {
        let segredo = SegredoBytes::novo(bytes);
        if segredo.len() < CHAVE_BACKUP_MESTRA_MIN_BYTES {
            return Err(ErroC3::invalido(
                "backup.chave_mestra_curta",
                "Chave mestra de backup deve ter ao menos 256 bits (32 bytes).",
            )
            .com_regra("C3-35.1"));
        }
        Ok(Self(segredo))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl PartialEq for ChaveBackupMestra {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for ChaveBackupMestra {}

impl fmt::Debug for ChaveBackupMestra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaveBackupMestra([REDACTED])")
    }
}

/// Chave HMAC-SHA256 exclusiva do diário pré-rollback `A5` (`>= 256 bits`, `C3-38.1`).
#[derive(Clone)]
pub struct ChaveDiarioA5(SegredoBytes);

impl ChaveDiarioA5 {
    pub fn nova(bytes: Vec<u8>) -> Result<Self, ErroC3> {
        let segredo = SegredoBytes::novo(bytes);
        if segredo.len() < CHAVE_DIARIO_A5_MIN_BYTES {
            return Err(ErroC3::invalido(
                "diario_a5.chave_curta",
                "Chave HMAC do diário A5 deve ter ao menos 256 bits (32 bytes).",
            )
            .com_regra("C3-38.1"));
        }
        Ok(Self(segredo))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl PartialEq for ChaveDiarioA5 {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for ChaveDiarioA5 {}

impl fmt::Debug for ChaveDiarioA5 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaveDiarioA5([REDACTED])")
    }
}

/// Subchaves derivadas por snapshot via `hkdf::Hkdf<Sha256>` com zeragem automática (`C3-35.2`).
#[derive(Clone)]
pub struct ChavesSnapshotBackup {
    k_cifra: Zeroizing<[u8; 32]>,
    k_manifesto: Zeroizing<[u8; 32]>,
}

impl ChavesSnapshotBackup {
    pub fn k_cifra(&self) -> &[u8; 32] {
        &self.k_cifra
    }

    pub fn k_manifesto(&self) -> &[u8; 32] {
        &self.k_manifesto
    }
}

impl fmt::Debug for ChavesSnapshotBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChavesSnapshotBackup")
            .field("k_cifra", &"[REDACTED]")
            .field("k_manifesto", &"[REDACTED]")
            .finish()
    }
}

// =========================================================================
// C3-34 — Escopo Unificado e Validação Pré-Empacotamento
// =========================================================================

/// Tipo de artefato coberto pelo pipeline unificado de backup (`C3-34.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoArtefatoBackup {
    BancoNucleo,
    BancoEventos,
    BancoApp,
    ConfigCifrada,
    ConteudoIncremental,
}

/// Método de extração de banco SQLite (`C3-34.2`): cópia crua de arquivo aberto é proibida.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetodoExtracaoSqlite {
    VacuumInto,
    OnlineBackupApi,
    CopiaCruaArquivo,
}

/// Faixas conhecidas e suportadas de `PRAGMA user_version` (`C3-34.3`, `C3-37.1.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersoesEsquemaSuportadas {
    pub nucleo_min: i64,
    pub nucleo_max: i64,
    pub eventos_min: i64,
    pub eventos_max: i64,
    pub app_max: i64,
}

impl VersoesEsquemaSuportadas {
    pub fn eh_suportada(&self, tipo: TipoArtefatoBackup, user_version: i64) -> bool {
        match tipo {
            TipoArtefatoBackup::BancoNucleo => {
                user_version >= self.nucleo_min && user_version <= self.nucleo_max
            }
            TipoArtefatoBackup::BancoEventos => {
                user_version >= self.eventos_min && user_version <= self.eventos_max
            }
            TipoArtefatoBackup::BancoApp => user_version >= 0 && user_version <= self.app_max,
            TipoArtefatoBackup::ConfigCifrada | TipoArtefatoBackup::ConteudoIncremental => true,
        }
    }
}

/// Relatório de integridade pré-empacotamento ou pós-decifragem de um banco SQLite (`C3-34.3`, `C3-37.1.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelatorioIntegridadeSqlite {
    pub nome_artefato: String,
    pub metodo_extracao: MetodoExtracaoSqlite,
    pub integrity_check: String,
    pub foreign_key_violacoes: usize,
    pub user_version: i64,
    pub contagens_tabelas: BTreeMap<String, u64>,
}

/// Artefato candidato a integrar um snapshot de backup (`C3-34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtefatoCandidatoBackup {
    pub nome: String,
    pub tipo: TipoArtefatoBackup,
    pub caminho_rel: String,
    #[serde(default)]
    pub contem_chave_backup_mestra: bool,
    #[serde(default)]
    pub integridade_sqlite: Option<RelatorioIntegridadeSqlite>,
    #[serde(default)]
    pub sha256_conteudo: Option<String>,
}

/// Verifica se o nome/caminho corresponde a `busca.db` (FTS5 reconstruível, excluído do backup, `C3-34.1`).
pub fn eh_artefato_busca_db(nome_ou_caminho: &str) -> bool {
    let limpo = nome_ou_caminho.trim().to_ascii_lowercase();
    let base = limpo.rsplit(['/', '\\']).next().unwrap_or(&limpo);
    matches!(base, "busca.db" | "busca.db-wal" | "busca.db-shm")
}

fn nome_sugere_chave_backup_mestra(nome_ou_caminho: &str) -> bool {
    let limpo = nome_ou_caminho.trim().to_ascii_lowercase();
    limpo.contains("chave_backup_mestra")
        || limpo.contains("chave-backup-mestra")
        || limpo.contains("backup_master_key")
        || limpo.contains("backup-master-key")
}

fn validar_nome_artefato_backup(nome: &str) -> Result<(), ErroC3> {
    let n = nome.trim();
    if n.is_empty()
        || n != nome
        || n.len() > 160
        || n.contains(':')
        || n.contains('|')
        || n.contains("..")
        || n.starts_with('/')
        || n.contains('\\')
        || contem_caracteres_controle_ou_m73(n)
    {
        return Err(ErroC3::invalido(
            "backup.nome_artefato_invalido",
            "Nome de artefato de backup inválido ou inseguro.",
        )
        .com_regra("C3-34"));
    }
    Ok(())
}

/// Valida o escopo completo de artefatos antes de empacotar e cifrar (`C3-34`):
/// - exige `nucleo.db` e `eventos.db`;
/// - proíbe `busca.db` e `chave_backup_mestra`;
/// - proíbe cópia crua de banco aberto (`CopiaCruaArquivo`);
/// - exige `integrity_check == "ok"`, `foreign_key_violacoes == 0`, `user_version` suportado e
///   `contagens_tabelas` preenchido para bancos SQLite;
/// - exige `sha256` content-addressed para `ConteudoIncremental`.
pub fn validar_escopo_pre_empacotamento(
    artefatos: &[ArtefatoCandidatoBackup],
    versoes_suportadas: &VersoesEsquemaSuportadas,
) -> Result<Vec<ArtefatoCandidatoBackup>, ErroC3> {
    let mut tem_nucleo = false;
    let mut tem_eventos = false;
    let mut nomes_vistos = HashSet::new();

    for art in artefatos {
        validar_nome_artefato_backup(&art.nome)?;
        if !nomes_vistos.insert(art.nome.clone()) {
            return Err(ErroC3::invalido(
                "backup.artefato_duplicado",
                "Artefato duplicado no escopo de backup.",
            )
            .com_regra("C3-34"));
        }
        if eh_artefato_busca_db(&art.nome) || eh_artefato_busca_db(&art.caminho_rel) {
            return Err(ErroC3::invalido(
                "backup.busca_db_excluido",
                "busca.db é índice FTS5 reconstruível e não deve entrar no artefato de backup.",
            )
            .com_regra("C3-34.1"));
        }
        if art.contem_chave_backup_mestra
            || nome_sugere_chave_backup_mestra(&art.nome)
            || nome_sugere_chave_backup_mestra(&art.caminho_rel)
        {
            return Err(ErroC3::proibido(
                "backup.chave_mestra_proibida_no_artefato",
                "A chave mestra de backup nunca pode ser incluída no artefato enviado ao R2.",
            )
            .com_regra("C3-34.1"));
        }

        match art.tipo {
            TipoArtefatoBackup::BancoNucleo
            | TipoArtefatoBackup::BancoEventos
            | TipoArtefatoBackup::BancoApp => {
                if art.tipo == TipoArtefatoBackup::BancoNucleo {
                    tem_nucleo = true;
                }
                if art.tipo == TipoArtefatoBackup::BancoEventos {
                    tem_eventos = true;
                }
                let Some(ref rel) = art.integridade_sqlite else {
                    return Err(ErroC3::improprio(
                        "backup.integridade_ausente",
                        "Relatório de integridade SQLite obrigatório antes de empacotar.",
                    )
                    .com_regra("C3-34.3"));
                };
                if rel.metodo_extracao == MetodoExtracaoSqlite::CopiaCruaArquivo {
                    return Err(ErroC3::invalido(
                        "backup.copia_crua_proibida",
                        "Cópia crua de arquivo SQLite aberto é proibida; use VACUUM INTO ou Online Backup API.",
                    )
                    .com_regra("C3-34.2"));
                }
                if rel.integrity_check != "ok" {
                    return Err(ErroC3::improprio(
                        "backup.integrity_check_falhou",
                        "PRAGMA integrity_check falhou antes do empacotamento.",
                    )
                    .com_regra("C3-34.3"));
                }
                if rel.foreign_key_violacoes > 0 {
                    return Err(ErroC3::improprio(
                        "backup.foreign_key_check_falhou",
                        "PRAGMA foreign_key_check encontrou violações antes do empacotamento.",
                    )
                    .com_regra("C3-34.3"));
                }
                if !versoes_suportadas.eh_suportada(art.tipo, rel.user_version) {
                    return Err(ErroC3::improprio(
                        "backup.user_version_desconhecido",
                        "PRAGMA user_version fora da faixa suportada.",
                    )
                    .com_regra("C3-34.3"));
                }
                if matches!(
                    art.tipo,
                    TipoArtefatoBackup::BancoNucleo | TipoArtefatoBackup::BancoEventos
                ) && rel.contagens_tabelas.is_empty()
                {
                    return Err(ErroC3::improprio(
                        "backup.contagens_tabelas_ausentes",
                        "Contagem de linhas por tabela é obrigatória no manifesto para bancos do núcleo.",
                    )
                    .com_regra("C3-34.3"));
                }
            }
            TipoArtefatoBackup::ConteudoIncremental => {
                let sha_ok = art.sha256_conteudo.as_deref().is_some_and(eh_hex_64);
                if !sha_ok {
                    return Err(ErroC3::invalido(
                        "backup.conteudo_sem_sha256",
                        "Conteúdo incremental deve ser endereçado por SHA-256 (64 hex).",
                    )
                    .com_regra("C3-34.1"));
                }
            }
            TipoArtefatoBackup::ConfigCifrada => {}
        }
    }

    if !tem_nucleo || !tem_eventos {
        return Err(ErroC3::invalido(
            "backup.bancos_nucleo_ausentes",
            "Escopo de backup exige obrigatoriamente nucleo.db e eventos.db.",
        )
        .com_regra("C3-34.1"));
    }

    let mut ordenados = artefatos.to_vec();
    ordenados.sort_by(|a, b| a.nome.cmp(&b.nome));
    Ok(ordenados)
}

/// Filtra conteúdo incremental content-addressed (`SHA-256`) retornando somente objetos ausentes do bucket (`C3-34.1`).
pub fn filtrar_conteudo_incremental_novo(
    objetos_locais: &[(String, String)],
    sha256_existentes_bucket: &HashSet<String>,
) -> Vec<(String, String)> {
    let mut vistos_neste_lote = HashSet::new();
    let mut novos = Vec::new();
    for (caminho, sha) in objetos_locais {
        let sha_norm = sha.trim().to_ascii_lowercase();
        if !eh_hex_64(&sha_norm) {
            continue;
        }
        if !sha256_existentes_bucket.contains(&sha_norm)
            && vistos_neste_lote.insert(sha_norm.clone())
        {
            novos.push((caminho.clone(), sha_norm));
        }
    }
    novos
}

// =========================================================================
// C3-35 — HKDF-SHA256, Chunks de `1 MiB` com AAD Obrigatório e Manifesto Autenticado
// =========================================================================

/// Valida `backup_id` (`12..=64` chars `[A-Za-z0-9_-]`, sem `:` para framing inequívoco de AAD).
pub fn validar_backup_id(backup_id: &str) -> Result<(), ErroC3> {
    let bytes = backup_id.as_bytes();
    if !(12..=64).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(ErroC3::invalido(
            "backup.id_invalido",
            "backup_id deve ter entre 12 e 64 caracteres [A-Za-z0-9_-].",
        )
        .com_regra("C3-35"));
    }
    Ok(())
}

/// Deriva `k_cifra` e `k_manifesto` por snapshot via `hkdf::Hkdf<Sha256>` (`C3-35.2` / `R13`).
pub fn derivar_chaves_snapshot(
    chave_mestra: &ChaveBackupMestra,
    sal_backup: &[u8; SAL_BACKUP_BYTES],
    backup_id: &str,
) -> Result<ChavesSnapshotBackup, ErroC3> {
    validar_backup_id(backup_id)?;
    let info_cifra = format!("nucleo-backup:v1:cifra:{backup_id}");
    let info_manifesto = format!("nucleo-backup:v1:manifesto:{backup_id}");

    let hk = Hkdf::<Sha256>::new(Some(sal_backup), chave_mestra.as_bytes());
    let mut k_cifra = Zeroizing::new([0u8; 32]);
    let mut k_manifesto = Zeroizing::new([0u8; 32]);
    hk.expand(info_cifra.as_bytes(), &mut *k_cifra)
        .map_err(|_| {
            ErroC3::invalido(
                "backup.hkdf_expansao_falhou",
                "Falha ao derivar k_cifra via HKDF-SHA256.",
            )
            .com_regra("C3-35.2")
        })?;
    hk.expand(info_manifesto.as_bytes(), &mut *k_manifesto)
        .map_err(|_| {
            ErroC3::invalido(
                "backup.hkdf_expansao_falhou",
                "Falha ao derivar k_manifesto via HKDF-SHA256.",
            )
            .com_regra("C3-35.2")
        })?;

    Ok(ChavesSnapshotBackup {
        k_cifra,
        k_manifesto,
    })
}

/// Deriva subchave exclusiva `k_artefato` via `hkdf::Hkdf<Sha256>` a partir de `k_cifra`,
/// vinculando o `nome_artefato` canônico (`b"nucleo-backup-v1|artefato|" || nome_artefato`, `C3-35.2`).
pub fn derivar_chave_artefato(
    chaves: &ChavesSnapshotBackup,
    nome_artefato: &str,
) -> Result<Zeroizing<[u8; 32]>, ErroC3> {
    validar_nome_artefato_backup(nome_artefato)?;
    let hk = Hkdf::<Sha256>::from_prk(chaves.k_cifra()).map_err(|_| {
        ErroC3::invalido(
            "backup.hkdf_prk_invalido",
            "PRK de snapshot inválido para derivação de chave por artefato.",
        )
        .com_regra("C3-35.2")
    })?;
    let mut info = Vec::with_capacity(PREFIXO_INFO_CHAVE_ARTEFATO.len() + nome_artefato.len());
    info.extend_from_slice(PREFIXO_INFO_CHAVE_ARTEFATO);
    info.extend_from_slice(nome_artefato.as_bytes());
    let mut k_artefato = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *k_artefato).map_err(|_| {
        ErroC3::invalido(
            "backup.hkdf_expansao_falhou",
            "Falha ao derivar k_artefato via HKDF-SHA256.",
        )
        .com_regra("C3-35.2")
    })?;
    Ok(k_artefato)
}

/// Gera `nonce_base` CSPRNG de `96 bits` (`12 B`) exclusivo para um artefato (`C3-35.3`).
pub fn gerar_nonce_base_artefato_csprng() -> Result<[u8; NONCE_BASE_BACKUP_BYTES], ErroC3> {
    let mut nonce = [0u8; NONCE_BASE_BACKUP_BYTES];
    ler_entropia_csprng(&mut nonce)?;
    Ok(nonce)
}

fn decodificar_nonce_base_12b(
    nonce_base_b64: &str,
) -> Result<[u8; NONCE_BASE_BACKUP_BYTES], ErroC3> {
    let vec = decodificar_base64_url_sem_pad(nonce_base_b64).map_err(|_| {
        ErroC3::improprio(
            "backup.nonce_invalido",
            "nonce_base_b64 inválido no artefato ou manifesto.",
        )
        .com_regra("C3-35.3")
    })?;
    vec.try_into().map_err(|_| {
        ErroC3::improprio(
            "backup.nonce_invalido",
            "nonce_base_b64 deve decodificar para exatamente 12 bytes.",
        )
        .com_regra("C3-35.3")
    })
}

/// Deriva nonce determinístico de `96 bits` por chunk: `nonce_base_96b XOR indice_chunk_u64_be` (`C3-35.3`).
pub fn derivar_nonce_chunk(
    nonce_base: &[u8; NONCE_BASE_BACKUP_BYTES],
    indice_chunk: u64,
) -> [u8; NONCE_BASE_BACKUP_BYTES] {
    let mut nonce = *nonce_base;
    let idx_be = indice_chunk.to_be_bytes();
    for (n, &b) in nonce[4..].iter_mut().zip(idx_be.iter()) {
        *n ^= b;
    }
    nonce
}

/// Constrói o AAD obrigatório de cada chunk: `"v1:" || backup_id || ":" || nome_artefato || ":" || indice_chunk || ":" || eh_ultimo_chunk` (`C3-35.3`).
pub fn construir_aad_chunk(
    backup_id: &str,
    nome_artefato: &str,
    indice_chunk: u64,
    eh_ultimo_chunk: bool,
) -> Result<String, ErroC3> {
    validar_backup_id(backup_id)?;
    validar_nome_artefato_backup(nome_artefato)?;
    let ult = u8::from(eh_ultimo_chunk);
    Ok(format!(
        "v1:{backup_id}:{nome_artefato}:{indice_chunk}:{ult}"
    ))
}

/// Metadados canônicos de um artefato a cifrar em streaming (`C3-35.2`, `C3-35.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadadosArtefatoCifragem<'a> {
    pub backup_id: &'a str,
    pub nome_artefato: &'a str,
    pub tipo: TipoArtefatoBackup,
    pub nonce_base_artefato: &'a [u8; NONCE_BASE_BACKUP_BYTES],
    pub tamanho_chunk: usize,
}

/// Um chunk cifrado individual com AES-256-GCM + tag `128 bits` (`C3-35.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkCifrado {
    pub indice: u64,
    pub eh_ultimo: bool,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_GCM_BYTES],
}

/// Artefato cifrado em chunks + entrada correspondente pronta para o `ManifestoBackup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefatoCifradoEmChunks {
    pub entrada_manifesto: EntradaArtefatoManifesto,
    pub chunks: Vec<ChunkCifrado>,
}

fn codificar_cabecalho_chunk(
    indice: u64,
    eh_ultimo: bool,
    ct_len: u32,
) -> [u8; CABECALHO_CHUNK_STREAM_BYTES] {
    let mut hdr = [0u8; CABECALHO_CHUNK_STREAM_BYTES];
    hdr[0..8].copy_from_slice(&indice.to_be_bytes());
    hdr[8] = u8::from(eh_ultimo);
    hdr[9..13].copy_from_slice(&ct_len.to_be_bytes());
    hdr
}

fn ler_ate_preencher_ou_eof<R: Read>(leitor: &mut R, destino: &mut [u8]) -> Result<usize, ErroC3> {
    let mut total = 0usize;
    while total < destino.len() {
        match leitor.read(&mut destino[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(ErroC3::improprio(
                    "backup.leitura_stream_falhou",
                    "Falha de leitura I/O durante o streaming do artefato de backup.",
                )
                .com_regra("C3-35.3"));
            }
        }
    }
    Ok(total)
}

fn escrever_tudo_stream<W: Write>(escritor: &mut W, bytes: &[u8]) -> Result<(), ErroC3> {
    escritor.write_all(bytes).map_err(|_| {
        ErroC3::improprio(
            "backup.escrita_stream_falhou",
            "Falha de escrita I/O durante o streaming do artefato de backup.",
        )
        .com_regra("C3-35.3")
    })
}

/// Cifra um artefato em **streaming real** (`<= 1 MiB`/chunk, reutilizando um único buffer de
/// `tamanho_chunk` bytes e `Sha256::update` incremental, sem acumular o artefato inteiro em RAM).
///
/// Usa `k_artefato = HKDF-SHA256(k_cifra, "nucleo-backup-v1|artefato|" || nome_artefato)`,
/// `nonce = nonce_base_artefato XOR indice_chunk_u64_be` e AAD vinculando `backup_id`,
/// `nome_artefato`, `indice_chunk` e `eh_ultimo_chunk` (`C3-35.2`, `C3-35.3`).
pub fn cifrar_artefato_streaming<R: Read, W: Write>(
    chaves: &ChavesSnapshotBackup,
    meta: &MetadadosArtefatoCifragem<'_>,
    mut leitor_claro: R,
    mut escritor_cifrado: W,
) -> Result<EntradaArtefatoManifesto, ErroC3> {
    validar_backup_id(meta.backup_id)?;
    validar_nome_artefato_backup(meta.nome_artefato)?;
    if meta.tamanho_chunk == 0 || meta.tamanho_chunk > TAMANHO_CHUNK_BACKUP_BYTES {
        return Err(ErroC3::invalido(
            "backup.tamanho_chunk_invalido",
            "Tamanho de chunk deve estar entre 1 byte e 1 MiB.",
        )
        .com_regra("C3-35.3"));
    }

    let k_artefato = derivar_chave_artefato(chaves, meta.nome_artefato)?;
    let cipher = instanciar_cifra_aes256_gcm(&k_artefato)?;

    let mut hasher_claro = Sha256::new();
    let mut hasher_cifrado = Sha256::new();
    let mut tamanho_claro: u64 = 0;
    let mut tamanho_cifrado: u64 = 0;
    let mut chunks_qtd: u64 = 0;

    let mut primeiro = [0u8; 1];
    let lido_inicial = ler_ate_preencher_ou_eof(&mut leitor_claro, &mut primeiro)?;

    if lido_inicial == 0 {
        let nonce = derivar_nonce_chunk(meta.nonce_base_artefato, 0);
        let aad = construir_aad_chunk(meta.backup_id, meta.nome_artefato, 0, true)?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), &mut [])
            .map_err(|_| {
                ErroC3::invalido(
                    "backup.cifragem_gcm_falhou",
                    "Falha ao cifrar chunk vazio AES-256-GCM.",
                )
                .com_regra("C3-35.3")
            })?;
        let hdr = codificar_cabecalho_chunk(0, true, 0);
        escrever_tudo_stream(&mut escritor_cifrado, &hdr)?;
        escrever_tudo_stream(&mut escritor_cifrado, tag.as_slice())?;
        hasher_cifrado.update(hdr);
        hasher_cifrado.update(tag.as_slice());
        tamanho_cifrado = (CABECALHO_CHUNK_STREAM_BYTES + TAG_GCM_BYTES) as u64;
        chunks_qtd = 1;
    } else {
        // Um único buffer reutilizável de até 1 MiB para todo o streaming (`TC3-38`).
        let mut buf = Zeroizing::new(vec![0u8; meta.tamanho_chunk]);
        let mut prox_byte: Option<u8> = Some(primeiro[0]);
        let mut indice: u64 = 0;

        while let Some(b0) = prox_byte.take() {
            if indice >= MAX_CHUNKS_POR_ARTEFATO {
                return Err(ErroC3::improprio(
                    "backup.limite_chunks_excedido",
                    "Artefato excede o limite seguro de chunks por artefato.",
                )
                .com_regra("C3-35.3"));
            }

            buf[0] = b0;
            let extra = if meta.tamanho_chunk > 1 {
                ler_ate_preencher_ou_eof(&mut leitor_claro, &mut buf[1..meta.tamanho_chunk])?
            } else {
                0
            };
            let lidos = 1 + extra;

            let mut peek = [0u8; 1];
            let p = ler_ate_preencher_ou_eof(&mut leitor_claro, &mut peek)?;
            let eh_ultimo = p == 0;
            if p == 1 {
                prox_byte = Some(peek[0]);
            }

            let fatia = &mut buf[..lidos];
            hasher_claro.update(&*fatia);
            tamanho_claro = tamanho_claro.checked_add(lidos as u64).ok_or_else(|| {
                ErroC3::improprio(
                    "backup.tamanho_overflow",
                    "Estouro de tamanho claro durante cifragem em streaming.",
                )
                .com_regra("C3-35.3")
            })?;

            let nonce = derivar_nonce_chunk(meta.nonce_base_artefato, indice);
            let aad = construir_aad_chunk(meta.backup_id, meta.nome_artefato, indice, eh_ultimo)?;
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), fatia)
                .map_err(|_| {
                    ErroC3::invalido(
                        "backup.cifragem_gcm_falhou",
                        "Falha ao cifrar chunk AES-256-GCM em streaming.",
                    )
                    .com_regra("C3-35.3")
                })?;

            let ct_len_u32 = u32::try_from(lidos).map_err(|_| {
                ErroC3::invalido(
                    "backup.tamanho_chunk_invalido",
                    "Chunk cifrado excede 32 bits.",
                )
                .com_regra("C3-35.3")
            })?;
            let hdr = codificar_cabecalho_chunk(indice, eh_ultimo, ct_len_u32);
            escrever_tudo_stream(&mut escritor_cifrado, &hdr)?;
            escrever_tudo_stream(&mut escritor_cifrado, &*fatia)?;
            escrever_tudo_stream(&mut escritor_cifrado, tag.as_slice())?;

            hasher_cifrado.update(hdr);
            hasher_cifrado.update(&*fatia);
            hasher_cifrado.update(tag.as_slice());

            let bytes_chunk = (CABECALHO_CHUNK_STREAM_BYTES + lidos + TAG_GCM_BYTES) as u64;
            tamanho_cifrado = tamanho_cifrado.checked_add(bytes_chunk).ok_or_else(|| {
                ErroC3::improprio(
                    "backup.tamanho_overflow",
                    "Estouro de tamanho cifrado durante cifragem em streaming.",
                )
                .com_regra("C3-35.3")
            })?;
            chunks_qtd = chunks_qtd.checked_add(1).ok_or_else(|| {
                ErroC3::improprio(
                    "backup.limite_chunks_excedido",
                    "Estouro na contagem de chunks cifrados.",
                )
                .com_regra("C3-35.3")
            })?;

            if eh_ultimo {
                break;
            }
            indice = indice.checked_add(1).ok_or_else(|| {
                ErroC3::improprio(
                    "backup.limite_chunks_excedido",
                    "Estouro de índice de chunk.",
                )
                .com_regra("C3-35.3")
            })?;
        }
    }

    escritor_cifrado.flush().map_err(|_| {
        ErroC3::improprio(
            "backup.escrita_stream_falhou",
            "Falha ao finalizar escrita do stream cifrado.",
        )
        .com_regra("C3-35.3")
    })?;

    Ok(EntradaArtefatoManifesto {
        nome: meta.nome_artefato.to_owned(),
        tipo: meta.tipo,
        nonce_base_b64: codificar_base64_url_sem_pad(meta.nonce_base_artefato),
        user_version: None,
        tamanho_claro,
        sha256_claro: codificar_hex_minusculo(hasher_claro.finalize().as_slice()),
        tamanho_cifrado,
        sha256_cifrado: codificar_hex_minusculo(hasher_cifrado.finalize().as_slice()),
        chunks_qtd,
        contagens_tabelas: None,
    })
}

/// Decifra um artefato em **streaming real** (`<= 1 MiB`/chunk, reutilizando um único buffer de
/// até `1 MiB` e `Sha256::update` incremental) verificando `k_artefato`, `nonce_base_b64` do
/// artefato, contagem de chunks, ordenação, anti-duplicação, `eh_ultimo_chunk == 1` exclusivo no
/// último bloco, tags AES-256-GCM + AAD, ausência de bytes excedentes, `sha256_cifrado` e
/// `sha256_claro` (`C3-35.3`, `C3-37.1.3`).
pub fn decifrar_artefato_streaming<R: Read, W: Write>(
    chaves: &ChavesSnapshotBackup,
    backup_id: &str,
    entrada: &EntradaArtefatoManifesto,
    mut leitor_cifrado: R,
    mut escritor_claro: W,
) -> Result<(), ErroC3> {
    validar_backup_id(backup_id)?;
    validar_nome_artefato_backup(&entrada.nome)?;
    if entrada.chunks_qtd == 0 || entrada.chunks_qtd > MAX_CHUNKS_POR_ARTEFATO {
        return Err(ErroC3::improprio(
            "backup.chunks_truncados_ou_excedentes",
            "Quantidade declarada de chunks no manifesto é inválida.",
        )
        .com_regra("C3-35.3"));
    }

    let nonce_base = decodificar_nonce_base_12b(&entrada.nonce_base_b64)?;
    let k_artefato = derivar_chave_artefato(chaves, &entrada.nome)?;
    let cipher = instanciar_cifra_aes256_gcm(&k_artefato)?;

    let cap_buf = if entrada.chunks_qtd == 1 {
        usize::try_from(entrada.tamanho_claro.min(TAMANHO_CHUNK_BACKUP_BYTES as u64))
            .unwrap_or(TAMANHO_CHUNK_BACKUP_BYTES)
    } else {
        TAMANHO_CHUNK_BACKUP_BYTES
    };
    let mut buf = Zeroizing::new(vec![0u8; cap_buf]);
    let mut hasher_cifrado = Sha256::new();
    let mut hasher_claro = Sha256::new();
    let mut tamanho_cifrado_lido: u64 = 0;
    let mut tamanho_claro_lido: u64 = 0;

    for idx_esperado in 0..entrada.chunks_qtd {
        let mut hdr = [0u8; CABECALHO_CHUNK_STREAM_BYTES];
        let lidos_hdr = ler_ate_preencher_ou_eof(&mut leitor_cifrado, &mut hdr)?;
        if lidos_hdr != CABECALHO_CHUNK_STREAM_BYTES {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Stream cifrado truncado antes do número de chunks declarado no manifesto.",
            )
            .com_regra("C3-35.3"));
        }

        let indice = u64::from_be_bytes([
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
        ]);
        let eh_ultimo_byte = hdr[8];
        let ct_len = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;

        if eh_ultimo_byte > 1 {
            return Err(ErroC3::improprio(
                "backup.marcador_ultimo_chunk_invalido",
                "Byte eh_ultimo_chunk inválido no cabeçalho do stream.",
            )
            .com_regra("C3-35.3"));
        }
        if ct_len > TAMANHO_CHUNK_BACKUP_BYTES {
            return Err(ErroC3::improprio(
                "backup.tamanho_chunk_invalido",
                "Chunk cifrado excede o teto normativo de 1 MiB.",
            )
            .com_regra("C3-35.3"));
        }
        if indice != idx_esperado {
            return Err(ErroC3::improprio(
                "backup.chunks_fora_de_ordem",
                "Índice de chunk fora de ordem ou duplicado.",
            )
            .com_regra("C3-35.3"));
        }
        let eh_ultimo_esperado = idx_esperado + 1 == entrada.chunks_qtd;
        if (eh_ultimo_byte == 1) != eh_ultimo_esperado {
            return Err(ErroC3::improprio(
                "backup.marcador_ultimo_chunk_invalido",
                "Marcador eh_ultimo_chunk inconsistente (possível truncamento).",
            )
            .com_regra("C3-35.3"));
        }

        if buf.len() < ct_len {
            buf.resize(ct_len, 0);
        }
        let fatia = &mut buf[..ct_len];
        let lidos_ct = ler_ate_preencher_ou_eof(&mut leitor_cifrado, fatia)?;
        if lidos_ct != ct_len {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Corpo do chunk truncado antes do tamanho declarado.",
            )
            .com_regra("C3-35.3"));
        }

        let mut tag = [0u8; TAG_GCM_BYTES];
        let lidos_tag = ler_ate_preencher_ou_eof(&mut leitor_cifrado, &mut tag)?;
        if lidos_tag != TAG_GCM_BYTES {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Tag AES-256-GCM truncada no stream.",
            )
            .com_regra("C3-35.3"));
        }

        hasher_cifrado.update(hdr);
        hasher_cifrado.update(&*fatia);
        hasher_cifrado.update(tag);
        let bytes_chunk = (CABECALHO_CHUNK_STREAM_BYTES + ct_len + TAG_GCM_BYTES) as u64;
        tamanho_cifrado_lido = tamanho_cifrado_lido
            .checked_add(bytes_chunk)
            .ok_or_else(|| {
                ErroC3::improprio(
                    "backup.tamanho_overflow",
                    "Estouro de tamanho cifrado durante decifragem.",
                )
                .com_regra("C3-35.3")
            })?;

        let nonce = derivar_nonce_chunk(&nonce_base, idx_esperado);
        let aad = construir_aad_chunk(backup_id, &entrada.nome, idx_esperado, eh_ultimo_esperado)?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                aad.as_bytes(),
                fatia,
                Tag::from_slice(&tag),
            )
            .map_err(|_| {
                ErroC3::improprio(
                    "backup.integridade_chunk_invalida",
                    "Falha na verificação criptográfica AES-256-GCM do chunk.",
                )
                .com_regra("C3-35.3")
            })?;

        hasher_claro.update(&*fatia);
        tamanho_claro_lido = tamanho_claro_lido
            .checked_add(ct_len as u64)
            .ok_or_else(|| {
                ErroC3::improprio(
                    "backup.tamanho_overflow",
                    "Estouro de tamanho claro durante decifragem.",
                )
                .com_regra("C3-37.1.3")
            })?;
        escrever_tudo_stream(&mut escritor_claro, &*fatia)?;
    }

    // Recusa qualquer byte sobrando após o último chunk esperado (chunks excedentes/duplicados).
    let mut sobra = [0u8; 1];
    if ler_ate_preencher_ou_eof(&mut leitor_cifrado, &mut sobra)? > 0 {
        return Err(ErroC3::improprio(
            "backup.chunks_truncados_ou_excedentes",
            "Bytes excedentes encontrados após o último chunk declarado no manifesto.",
        )
        .com_regra("C3-35.3"));
    }

    escritor_claro.flush().map_err(|_| {
        ErroC3::improprio(
            "backup.escrita_stream_falhou",
            "Falha ao finalizar escrita do artefato decifrado.",
        )
        .com_regra("C3-37.1.3")
    })?;

    let sha_cif = codificar_hex_minusculo(hasher_cifrado.finalize().as_slice());
    if tamanho_cifrado_lido != entrada.tamanho_cifrado
        || !igualdade_tempo_constante(sha_cif.as_bytes(), entrada.sha256_cifrado.as_bytes())
    {
        return Err(ErroC3::improprio(
            "backup.sha256_cifrado_invalido",
            "Checksum sha256_cifrado do artefato diverge do manifesto.",
        )
        .com_regra("C3-37.1.3"));
    }

    if tamanho_claro_lido != entrada.tamanho_claro {
        return Err(ErroC3::improprio(
            "backup.tamanho_claro_divergente",
            "Tamanho decifrado diverge do declarado no manifesto.",
        )
        .com_regra("C3-37.1.3"));
    }
    let sha_claro = codificar_hex_minusculo(hasher_claro.finalize().as_slice());
    if !igualdade_tempo_constante(sha_claro.as_bytes(), entrada.sha256_claro.as_bytes()) {
        return Err(ErroC3::improprio(
            "backup.sha256_claro_invalido",
            "Checksum sha256_claro após decifragem diverge do manifesto.",
        )
        .com_regra("C3-37.1.3"));
    }
    Ok(())
}

/// Adaptador de leitura streaming zero-copy sobre um slice de [`ChunkCifrado`].
pub struct LeitorChunksSlice<'a> {
    chunks: &'a [ChunkCifrado],
    idx: usize,
    fase: u8,
    offset: usize,
    hdr: [u8; CABECALHO_CHUNK_STREAM_BYTES],
}

impl<'a> LeitorChunksSlice<'a> {
    pub fn novo(chunks: &'a [ChunkCifrado]) -> Self {
        Self {
            chunks,
            idx: 0,
            fase: 0,
            offset: 0,
            hdr: [0u8; CABECALHO_CHUNK_STREAM_BYTES],
        }
    }
}

impl Read for LeitorChunksSlice<'_> {
    fn read(&mut self, destino: &mut [u8]) -> io::Result<usize> {
        if destino.is_empty() {
            return Ok(0);
        }
        while self.idx < self.chunks.len() {
            let chunk = &self.chunks[self.idx];
            match self.fase {
                0 => {
                    if self.offset == 0 {
                        let ct_len = u32::try_from(chunk.ciphertext.len()).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "chunk > u32::MAX")
                        })?;
                        self.hdr = codificar_cabecalho_chunk(chunk.indice, chunk.eh_ultimo, ct_len);
                    }
                    let restante = &self.hdr[self.offset..];
                    let copiar = restante.len().min(destino.len());
                    destino[..copiar].copy_from_slice(&restante[..copiar]);
                    self.offset += copiar;
                    if self.offset == CABECALHO_CHUNK_STREAM_BYTES {
                        self.fase = 1;
                        self.offset = 0;
                    }
                    return Ok(copiar);
                }
                1 => {
                    if self.offset >= chunk.ciphertext.len() {
                        self.fase = 2;
                        self.offset = 0;
                        continue;
                    }
                    let restante = &chunk.ciphertext[self.offset..];
                    let copiar = restante.len().min(destino.len());
                    destino[..copiar].copy_from_slice(&restante[..copiar]);
                    self.offset += copiar;
                    if self.offset == chunk.ciphertext.len() {
                        self.fase = 2;
                        self.offset = 0;
                    }
                    return Ok(copiar);
                }
                _ => {
                    let restante = &chunk.tag[self.offset..];
                    let copiar = restante.len().min(destino.len());
                    destino[..copiar].copy_from_slice(&restante[..copiar]);
                    self.offset += copiar;
                    if self.offset == TAG_GCM_BYTES {
                        self.idx += 1;
                        self.fase = 0;
                        self.offset = 0;
                    }
                    return Ok(copiar);
                }
            }
        }
        Ok(0)
    }
}

/// Decodifica um stream binário cifrado em `Vec<ChunkCifrado>` (helper para testes pequenos).
pub fn ler_chunks_de_stream<R: Read>(mut leitor: R) -> Result<Vec<ChunkCifrado>, ErroC3> {
    let mut chunks = Vec::new();
    loop {
        let mut hdr = [0u8; CABECALHO_CHUNK_STREAM_BYTES];
        let lidos = ler_ate_preencher_ou_eof(&mut leitor, &mut hdr)?;
        if lidos == 0 {
            break;
        }
        if lidos != CABECALHO_CHUNK_STREAM_BYTES {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Cabeçalho de chunk truncado no stream.",
            )
            .com_regra("C3-35.3"));
        }
        let indice = u64::from_be_bytes([
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
        ]);
        let eh_ultimo = hdr[8] == 1;
        let ct_len = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
        if ct_len > TAMANHO_CHUNK_BACKUP_BYTES {
            return Err(ErroC3::improprio(
                "backup.tamanho_chunk_invalido",
                "Chunk excede o limite de 1 MiB.",
            )
            .com_regra("C3-35.3"));
        }
        let mut ciphertext = vec![0u8; ct_len];
        if ler_ate_preencher_ou_eof(&mut leitor, &mut ciphertext)? != ct_len {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Corpo de chunk truncado no stream.",
            )
            .com_regra("C3-35.3"));
        }
        let mut tag = [0u8; TAG_GCM_BYTES];
        if ler_ate_preencher_ou_eof(&mut leitor, &mut tag)? != TAG_GCM_BYTES {
            return Err(ErroC3::improprio(
                "backup.chunks_truncados_ou_excedentes",
                "Tag de chunk truncada no stream.",
            )
            .com_regra("C3-35.3"));
        }
        chunks.push(ChunkCifrado {
            indice,
            eh_ultimo,
            ciphertext,
            tag,
        });
    }
    Ok(chunks)
}

/// Helper em memória para artefatos pequenos: delega integralmente a [`cifrar_artefato_streaming`].
pub fn cifrar_artefato_em_chunks(
    chaves: &ChavesSnapshotBackup,
    backup_id: &str,
    nome_artefato: &str,
    tipo: TipoArtefatoBackup,
    nonce_base_artefato: &[u8; NONCE_BASE_BACKUP_BYTES],
    dados_claros: &[u8],
    tamanho_chunk: usize,
) -> Result<ArtefatoCifradoEmChunks, ErroC3> {
    let meta = MetadadosArtefatoCifragem {
        backup_id,
        nome_artefato,
        tipo,
        nonce_base_artefato,
        tamanho_chunk,
    };
    let mut stream_cifrado = Vec::new();
    let entrada_manifesto = cifrar_artefato_streaming(
        chaves,
        &meta,
        Cursor::new(dados_claros),
        &mut stream_cifrado,
    )?;
    let chunks = ler_chunks_de_stream(Cursor::new(&stream_cifrado))?;
    Ok(ArtefatoCifradoEmChunks {
        entrada_manifesto,
        chunks,
    })
}

/// Helper em memória para artefatos pequenos: delega integralmente a [`decifrar_artefato_streaming`].
pub fn decifrar_artefato_em_chunks(
    chaves: &ChavesSnapshotBackup,
    backup_id: &str,
    entrada: &EntradaArtefatoManifesto,
    chunks: &[ChunkCifrado],
) -> Result<Vec<u8>, ErroC3> {
    let mut claro = Vec::with_capacity(usize::try_from(entrada.tamanho_claro).unwrap_or(0));
    decifrar_artefato_streaming(
        chaves,
        backup_id,
        entrada,
        LeitorChunksSlice::novo(chunks),
        &mut claro,
    )?;
    Ok(claro)
}

/// Entrada de artefato dentro do `ManifestoBackup`, com `nonce_base_b64` único por artefato (`C3-35.3`, `C3-35.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaArtefatoManifesto {
    pub nome: String,
    pub tipo: TipoArtefatoBackup,
    pub nonce_base_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_version: Option<i64>,
    pub tamanho_claro: u64,
    pub sha256_claro: String,
    pub tamanho_cifrado: u64,
    pub sha256_cifrado: String,
    pub chunks_qtd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contagens_tabelas: Option<BTreeMap<String, u64>>,
}

/// Corpo do manifesto sem o campo `hmac_sha256` usado para serialização canônica (`C3-35.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpoManifestoBackup {
    pub versao_formato: u32,
    pub backup_id: String,
    pub criado_em: i64,
    pub versao_nucleo: String,
    pub sal_backup_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_base_b64: Option<String>,
    pub artefatos: Vec<EntradaArtefatoManifesto>,
}

/// Manifesto autenticado `manifesto.json` com `hmac_sha256` sobre o JSON canônico (`C3-35.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestoBackup {
    pub versao_formato: u32,
    pub backup_id: String,
    pub criado_em: i64,
    pub versao_nucleo: String,
    pub sal_backup_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_base_b64: Option<String>,
    pub artefatos: Vec<EntradaArtefatoManifesto>,
    pub hmac_sha256: String,
}

impl ManifestoBackup {
    fn como_corpo_canonico(&self) -> CorpoManifestoBackup {
        CorpoManifestoBackup {
            versao_formato: self.versao_formato,
            backup_id: self.backup_id.clone(),
            criado_em: self.criado_em,
            versao_nucleo: self.versao_nucleo.clone(),
            sal_backup_b64: self.sal_backup_b64.clone(),
            nonce_base_b64: self.nonce_base_b64.clone(),
            artefatos: self.artefatos.clone(),
        }
    }
}

fn validar_nonces_unicos_artefatos(artefatos: &[EntradaArtefatoManifesto]) -> Result<(), ErroC3> {
    let mut nonces_vistos: HashSet<[u8; NONCE_BASE_BACKUP_BYTES]> =
        HashSet::with_capacity(artefatos.len());
    for entrada in artefatos {
        validar_nome_artefato_backup(&entrada.nome)?;
        let nonce_arr = decodificar_nonce_base_12b(&entrada.nonce_base_b64)?;
        if !nonces_vistos.insert(nonce_arr) {
            return Err(ErroC3::improprio(
                "backup.nonce_artefato_duplicado",
                "Dois ou mais artefatos no manifesto reutilizam o mesmo nonce_base_b64 (proibido em AES-256-GCM).",
            )
            .com_regra("C3-35.3"));
        }
    }
    Ok(())
}

/// Monta e assina `ManifestoBackup` com `HMAC-SHA256(k_manifesto, json_canonico)`, validando
/// unicidade estrita de `nonce_base_b64` entre todos os artefatos (`C3-35.3`, `C3-35.4`).
pub fn assinar_manifesto_backup(
    mut corpo: CorpoManifestoBackup,
    chaves: &ChavesSnapshotBackup,
) -> Result<ManifestoBackup, ErroC3> {
    if corpo.versao_formato != VERSAO_FORMATO_BACKUP {
        return Err(ErroC3::invalido(
            "backup.versao_formato_invalida",
            "versao_formato do manifesto deve ser 1.",
        )
        .com_regra("C3-35.4"));
    }
    validar_backup_id(&corpo.backup_id)?;
    let sal = decodificar_base64_url_sem_pad(&corpo.sal_backup_b64)?;
    if sal.len() != SAL_BACKUP_BYTES {
        return Err(ErroC3::invalido(
            "backup.sal_invalido",
            "sal_backup_b64 deve decodificar para 32 bytes.",
        )
        .com_regra("C3-35.2"));
    }
    if let Some(ref nb) = corpo.nonce_base_b64 {
        decodificar_nonce_base_12b(nb)?;
    }

    // Ordenação canônica dos artefatos por nome, recusando nomes ou nonces duplicados.
    corpo.artefatos.sort_by(|a, b| a.nome.cmp(&b.nome));
    for par in corpo.artefatos.windows(2) {
        if par[0].nome >= par[1].nome {
            return Err(ErroC3::invalido(
                "backup.artefato_duplicado",
                "Artefatos duplicados no manifesto de backup.",
            )
            .com_regra("C3-35.4"));
        }
    }
    validar_nonces_unicos_artefatos(&corpo.artefatos)?;

    let json_canonico = serde_json::to_string(&corpo).map_err(|_| {
        ErroC3::invalido(
            "backup.manifesto_serializacao_falhou",
            "Falha ao serializar corpo canônico do manifesto.",
        )
        .com_regra("C3-35.4")
    })?;
    let mac = hmac_sha256(chaves.k_manifesto(), json_canonico.as_bytes());
    let hmac_hex = codificar_hex_minusculo(&mac);

    Ok(ManifestoBackup {
        versao_formato: corpo.versao_formato,
        backup_id: corpo.backup_id,
        criado_em: corpo.criado_em,
        versao_nucleo: corpo.versao_nucleo,
        sal_backup_b64: corpo.sal_backup_b64,
        nonce_base_b64: corpo.nonce_base_b64,
        artefatos: corpo.artefatos,
        hmac_sha256: hmac_hex,
    })
}

/// Verifica `ManifestoBackup` em tempo constante e valida unicidade de `nonce_base_b64` por artefato
/// **antes** de processar qualquer chunk (`C3-35.3`, `C3-35.4`, `C3-37.1.2`).
pub fn verificar_manifesto_backup(
    manifesto: &ManifestoBackup,
    chave_mestra: &ChaveBackupMestra,
) -> Result<ChavesSnapshotBackup, ErroC3> {
    if manifesto.versao_formato != VERSAO_FORMATO_BACKUP {
        return Err(ErroC3::improprio(
            "backup.versao_formato_invalida",
            "versao_formato do manifesto não suportada.",
        )
        .com_regra("C3-35.4"));
    }
    validar_backup_id(&manifesto.backup_id)?;
    if !eh_hex_64(&manifesto.hmac_sha256) {
        return Err(ErroC3::improprio(
            "backup.manifesto_hmac_invalido",
            "Assinatura HMAC do manifesto malformada.",
        )
        .com_regra("C3-35.4"));
    }

    // Exige artefatos estritamente ordenados por nome e sem duplicatas.
    for par in manifesto.artefatos.windows(2) {
        if par[0].nome >= par[1].nome {
            return Err(ErroC3::improprio(
                "backup.manifesto_ordem_invalida",
                "Artefatos do manifesto fora da ordem canônica ou duplicados.",
            )
            .com_regra("C3-35.4"));
        }
    }

    let sal_vec = decodificar_base64_url_sem_pad(&manifesto.sal_backup_b64).map_err(|_| {
        ErroC3::improprio(
            "backup.manifesto_invalido",
            "sal_backup_b64 inválido no manifesto.",
        )
        .com_regra("C3-35.4")
    })?;
    let sal: [u8; SAL_BACKUP_BYTES] = sal_vec.try_into().map_err(|_| {
        ErroC3::improprio(
            "backup.manifesto_invalido",
            "sal_backup_b64 não possui 32 bytes.",
        )
        .com_regra("C3-35.4")
    })?;

    if let Some(ref nb) = manifesto.nonce_base_b64 {
        decodificar_nonce_base_12b(nb)?;
    }

    // Valida formato e unicidade de todos os nonces por artefato antes de decifrar qualquer chunk.
    validar_nonces_unicos_artefatos(&manifesto.artefatos)?;

    let chaves = derivar_chaves_snapshot(chave_mestra, &sal, &manifesto.backup_id)?;
    let corpo = manifesto.como_corpo_canonico();
    let json_canonico = serde_json::to_string(&corpo).map_err(|_| {
        ErroC3::improprio(
            "backup.manifesto_invalido",
            "Falha ao serializar manifesto para verificação HMAC.",
        )
        .com_regra("C3-35.4")
    })?;
    let mac = hmac_sha256(chaves.k_manifesto(), json_canonico.as_bytes());
    let hmac_calculado = codificar_hex_minusculo(&mac);
    let hmac_fornecido = manifesto.hmac_sha256.to_ascii_lowercase();

    if !igualdade_tempo_constante(hmac_calculado.as_bytes(), hmac_fornecido.as_bytes()) {
        return Err(ErroC3::improprio(
            "backup.manifesto_hmac_invalido",
            "Manifesto adulterado ou chave mestra incorreta (verificação HMAC falhou).",
        )
        .com_regra("C3-37.1.2"));
    }

    Ok(chaves)
}

// =========================================================================
// C3-36 — Destino R2 sob `R12`, Credenciais Cifradas, Retenção e Disco `>= 85%`
// =========================================================================

/// Política configurável de retenção de snapshots no R2 (`14` diários, `8` semanais, `6` mensais).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoliticaRetencaoBackup {
    pub retencao_diarios: u32,
    pub retencao_semanais: u32,
    pub retencao_mensais: u32,
}

impl Default for PoliticaRetencaoBackup {
    fn default() -> Self {
        Self {
            retencao_diarios: RETENCAO_DIARIOS_PADRAO,
            retencao_semanais: RETENCAO_SEMANAIS_PADRAO,
            retencao_mensais: RETENCAO_MENSAIS_PADRAO,
        }
    }
}

impl PoliticaRetencaoBackup {
    pub fn validar(&self) -> Result<(), ErroC3> {
        if !(1..=90).contains(&self.retencao_diarios) {
            return Err(ErroC3::invalido(
                "backup.retencao_invalida",
                "retencao_diarios deve ficar entre 1 e 90.",
            )
            .com_regra("C3-36.3"));
        }
        if self.retencao_semanais > 52 {
            return Err(ErroC3::invalido(
                "backup.retencao_invalida",
                "retencao_semanais deve ficar entre 0 e 52.",
            )
            .com_regra("C3-36.3"));
        }
        if self.retencao_mensais > 36 {
            return Err(ErroC3::invalido(
                "backup.retencao_invalida",
                "retencao_mensais deve ficar entre 0 e 36.",
            )
            .com_regra("C3-36.3"));
        }
        Ok(())
    }
}

/// Envelope de entrada para `PUT /api/v1/config/backup` (`C3-36`, `Debug` redigido).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBackupR2Entrada {
    pub endpoint_url: String,
    pub bucket: String,
    pub bucket_privado: bool,
    #[serde(default = "prefixo_backup_padrao")]
    pub prefixo: String,
    pub access_key_id: SegredoTexto,
    pub secret_access_key: SegredoTexto,
    #[serde(default)]
    pub retencao: PoliticaRetencaoBackup,
}

fn prefixo_backup_padrao() -> String {
    "nucleo/".to_owned()
}

impl fmt::Debug for ConfigBackupR2Entrada {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigBackupR2Entrada")
            .field("endpoint_url", &self.endpoint_url)
            .field("bucket", &self.bucket)
            .field("bucket_privado", &self.bucket_privado)
            .field("prefixo", &self.prefixo)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("retencao", &self.retencao)
            .finish()
    }
}

/// Visão pública de `GET /api/v1/config/backup` (zero credenciais R2 nem chave de backup, `C3-36.2`, `C3-39`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigBackupR2Publica {
    pub habilitado: bool,
    pub provedor: String,
    pub endpoint_url: String,
    pub bucket: String,
    pub prefixo: String,
    pub retencao: PoliticaRetencaoBackup,
}

/// Escopo canônico do `Cofre` para credenciais R2 (`C3-36.2`).
pub fn escopo_cofre_backup_r2() -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "backup_r2".to_owned(),
        id: "padrao".to_owned(),
    }
}

/// Valida endpoint R2 estritamente `https://` sob guarda SSRF `R12` (recusando loopback, RFC1918,
/// link-local, `169.254.169.254`, IPv6 privado, `@` na autoridade e `.local`/`.internal`/`.arpa`).
pub fn validar_endpoint_r2_ssrf(endpoint_url: &str) -> Result<String, ErroC3> {
    let cru = endpoint_url.trim();
    if cru.contains('@') {
        return Err(ErroC3::invalido(
            "backup.endpoint_ssrf_bloqueado",
            "Endpoint R2 não pode conter '@' na autoridade (R12).",
        )
        .com_regra("R12"));
    }
    let validada = validar_url_sintaxe(cru).map_err(|_| {
        ErroC3::invalido(
            "backup.endpoint_ssrf_bloqueado",
            "Endpoint R2 recusado pela guarda SSRF única (R12).",
        )
        .com_regra("R12")
    })?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(ErroC3::invalido(
            "backup.endpoint_https_obrigatorio",
            "Endpoint R2 exige esquema https://.",
        )
        .com_regra("C3-36.1"));
    }
    let host_baixo = validada.host.trim_end_matches('.').to_ascii_lowercase();
    if host_baixo.ends_with(".local")
        || host_baixo.ends_with(".internal")
        || host_baixo == "arpa"
        || host_baixo.ends_with(".arpa")
        || host_baixo == "localhost"
        || host_baixo.ends_with(".localhost")
    {
        return Err(ErroC3::invalido(
            "backup.endpoint_ssrf_bloqueado",
            "Endpoint R2 com domínio interno (.local/.internal/.arpa/localhost) bloqueado (R12).",
        )
        .com_regra("R12"));
    }
    if validada.url.query().is_some() || validada.url.fragment().is_some() {
        return Err(ErroC3::invalido(
            "backup.endpoint_invalido",
            "Endpoint R2 não pode conter query string ou fragmento.",
        )
        .com_regra("C3-36.1"));
    }
    Ok(validada.url.as_str().trim_end_matches('/').to_owned())
}

fn validar_bucket_r2(bucket: &str) -> Result<String, ErroC3> {
    let b = bucket.trim();
    let bytes = b.as_bytes();
    if !(3..=63).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'-'
    {
        return Err(ErroC3::invalido(
            "backup.bucket_invalido",
            "Nome de bucket R2 deve ter 3..=63 caracteres [a-z0-9-] sem hífen nas pontas.",
        )
        .com_regra("C3-36.1"));
    }
    Ok(b.to_owned())
}

fn validar_prefixo_r2(prefixo: &str) -> Result<String, ErroC3> {
    let p = prefixo.trim();
    if p.is_empty()
        || p.len() > 128
        || p.starts_with('/')
        || p.contains("..")
        || p.contains('\\')
        || contem_caracteres_controle_ou_m73(p)
    {
        return Err(
            ErroC3::invalido("backup.prefixo_invalido", "Prefixo do bucket R2 inválido.")
                .com_regra("C3-36.1"),
        );
    }
    Ok(p.to_owned())
}

/// Valida toda a configuração R2 e cifra credenciais via `Cofre` (`v2:`, exigindo sonda aprovada).
pub fn preparar_config_backup_r2(
    cofre: &Cofre,
    entrada: &ConfigBackupR2Entrada,
    sonda_r2_aprovada: bool,
) -> Result<(ConfigBackupR2Publica, String), ErroC3> {
    let endpoint_norm = validar_endpoint_r2_ssrf(&entrada.endpoint_url)?;
    let bucket_norm = validar_bucket_r2(&entrada.bucket)?;
    if !entrada.bucket_privado {
        return Err(ErroC3::invalido(
            "backup.bucket_publico_proibido",
            "Backup R2 exige bucket estritamente privado (nunca CDN público).",
        )
        .com_regra("C3-36.1"));
    }
    let prefixo_norm = validar_prefixo_r2(&entrada.prefixo)?;
    entrada.retencao.validar()?;
    if entrada.access_key_id.expor().trim().is_empty()
        || entrada.secret_access_key.expor().trim().is_empty()
    {
        return Err(ErroC3::invalido(
            "backup.credenciais_ausentes",
            "Credenciais R2 são obrigatórias.",
        )
        .com_regra("C3-36.2"));
    }
    if !sonda_r2_aprovada {
        return Err(ErroC3::novo(
            502,
            "backup.sonda_r2_falhou",
            "Teste pré-persistência no bucket R2 (HeadBucket + objeto-sonda) falhou.",
            true,
        )
        .com_regra("C3-36.2"));
    }

    #[derive(Serialize)]
    struct PayloadCredenciaisR2<'a> {
        access_key_id: &'a str,
        secret_access_key: &'a str,
    }

    let payload_cred = PayloadCredenciaisR2 {
        access_key_id: entrada.access_key_id.expor().trim(),
        secret_access_key: entrada.secret_access_key.expor().trim(),
    };
    let serializado = Zeroizing::new(serde_json::to_string(&payload_cred).map_err(|_| {
        ErroC3::invalido(
            "backup.serializacao_credenciais_falhou",
            "Falha ao serializar credenciais R2.",
        )
        .com_regra("C3-36.2")
    })?);
    let enc = cofre
        .cifrar_no_escopo(&escopo_cofre_backup_r2(), serializado.as_str())
        .map_err(|_| {
            ErroC3::indisponivel(
                "backup.cofre_indisponivel",
                "Falha ao cifrar credenciais R2 no cofre.",
            )
            .com_regra("C3-36.2")
        })?;

    let publica = ConfigBackupR2Publica {
        habilitado: true,
        provedor: "r2_s3".to_owned(),
        endpoint_url: endpoint_norm,
        bucket: bucket_norm,
        prefixo: prefixo_norm,
        retencao: entrada.retencao,
    };
    Ok((publica, enc))
}

/// Snapshot candidato à avaliação de retenção (`C3-36.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRetencao {
    pub backup_id: String,
    pub criado_em: i64,
}

/// Plano determinístico de retenção (`manter` vs `remover`, `C3-36.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoRetencaoBackup {
    pub manter: Vec<String>,
    pub remover: Vec<String>,
}

fn civil_de_dias_utc(dias_desde_epoch: i64) -> (i64, u32, u32) {
    let z = dias_desde_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = y + i64::from(m <= 2);
    (ano, m as u32, d as u32)
}

/// Calcula plano determinístico de retenção no R2 (`14` diários, `8` semanais, `6` mensais por padrão).
///
/// Mantém o snapshot mais recente de cada dia UTC (até `retencao_diarios`), de cada semana ISO UTC
/// (até `retencao_semanais`) e de cada mês UTC (até `retencao_mensais`), marcando os demais para remoção.
pub fn planejar_retencao_r2(
    snapshots: &[SnapshotRetencao],
    politica: &PoliticaRetencaoBackup,
) -> Result<PlanoRetencaoBackup, ErroC3> {
    politica.validar()?;

    // Mais recentes primeiro; desempate determinístico por backup_id descendente.
    let mut ordenados: Vec<&SnapshotRetencao> = snapshots.iter().collect();
    ordenados.sort_by(|a, b| {
        b.criado_em
            .cmp(&a.criado_em)
            .then_with(|| b.backup_id.cmp(&a.backup_id))
    });

    let mut dias_cobertos: BTreeSet<i64> = BTreeSet::new();
    let mut semanas_cobertas: BTreeSet<i64> = BTreeSet::new();
    let mut meses_cobertos: BTreeSet<(i64, u32)> = BTreeSet::new();
    let mut manter_set: HashSet<&str> = HashSet::new();

    for snap in &ordenados {
        let dia_utc = snap.criado_em.div_euclid(86_400);
        let semana_utc = (dia_utc + 3).div_euclid(7);
        let (ano, mes, _) = civil_de_dias_utc(dia_utc);

        let mut manter = false;
        if (dias_cobertos.len() as u32) < politica.retencao_diarios && dias_cobertos.insert(dia_utc)
        {
            manter = true;
        }
        if (semanas_cobertas.len() as u32) < politica.retencao_semanais
            && semanas_cobertas.insert(semana_utc)
        {
            manter = true;
        }
        if (meses_cobertos.len() as u32) < politica.retencao_mensais
            && meses_cobertos.insert((ano, mes))
        {
            manter = true;
        }
        if manter {
            manter_set.insert(snap.backup_id.as_str());
        }
    }

    let mut manter = Vec::new();
    let mut remover = Vec::new();
    for snap in ordenados {
        if manter_set.contains(snap.backup_id.as_str()) {
            manter.push(snap.backup_id.clone());
        } else {
            remover.push(snap.backup_id.clone());
        }
    }

    Ok(PlanoRetencaoBackup { manter, remover })
}

/// Decisão do retrato local horário em função do uso de disco (`>= 85%` pausa com aviso, `C3-36.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoRetratoLocal {
    Executar {
        retencao_dias: u32,
    },
    PausadoPorDiscoCheio {
        uso_disco_pct: u8,
        limiar_pct: u8,
        emitir_aviso_admin: bool,
    },
}

/// Avalia se o retrato local horário deve executar ou pausar com aviso (`uso_disco_pct >= 85`, `C3-36.3`).
pub const fn avaliar_retrato_local_disco(uso_disco_pct: u8) -> DecisaoRetratoLocal {
    if uso_disco_pct >= LIMITE_DISCO_RETRATO_LOCAL_PCT {
        DecisaoRetratoLocal::PausadoPorDiscoCheio {
            uso_disco_pct,
            limiar_pct: LIMITE_DISCO_RETRATO_LOCAL_PCT,
            emitir_aviso_admin: true,
        }
    } else {
        DecisaoRetratoLocal::Executar {
            retencao_dias: RETENCAO_RETRATO_LOCAL_DIAS,
        }
    }
}

// =========================================================================
// C3-38 — Diário Pré-Rollback `A5` (Classe `seguranca`, Cadeia HMAC-SHA256)
// =========================================================================

/// As exatamente `8` mutações fechadas da classe `seguranca` do diário pré-rollback `A5` (`C3-38.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventoSegurancaA5 {
    RevogarAparelho,
    RevogarTodosAparelhos,
    RevogarSessaoWeb,
    TrocarSenha,
    Alterar2fa,
    AlterarPapel,
    SuspenderConta,
    AlterarEscopoAcesso,
}

/// Entrada imutável encadeada em `diario-a5-seguranca.jsonl` e `diario_seguranca_a5` (`C3-38.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaDiarioA5 {
    pub seq: u64,
    pub evento_tipo: EventoSegurancaA5,
    pub pessoa: String,
    pub alvo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nova_versao_seguranca: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nova_epoca_aparelhos: Option<u64>,
    pub payload_canonico_json: String,
    pub cadeia_hmac_sha256: String,
    pub criado_em: i64,
}

/// Dados de entrada para acrescentar um evento à cadeia do diário `A5` (`C3-38.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NovoEventoDiarioA5 {
    pub evento_tipo: EventoSegurancaA5,
    pub pessoa: String,
    #[serde(default)]
    pub alvo_id: String,
    #[serde(default)]
    pub nova_versao_seguranca: Option<u64>,
    #[serde(default)]
    pub nova_epoca_aparelhos: Option<u64>,
    #[serde(default)]
    pub novo_papel: Option<PapelContaS4>,
    #[serde(default)]
    pub novo_escopo_acesso: Option<EscopoAcesso>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub novo_senha_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub novo_totp_segredo_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub novo_totp_ativo: Option<bool>,
    pub criado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadCanonicoA5 {
    evento_tipo: EventoSegurancaA5,
    pessoa: String,
    alvo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nova_versao_seguranca: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nova_epoca_aparelhos: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    novo_papel: Option<PapelContaS4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    novo_escopo_acesso: Option<EscopoAcesso>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    novo_senha_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    novo_totp_segredo_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    novo_totp_ativo: Option<bool>,
    criado_em: i64,
}

/// Calcula `HMAC-SHA256(k_diario_a5, hmac_anterior || "\0" || seq || "\0" || payload_canonico)` (`C3-38.1`).
pub fn calcular_cadeia_hmac_a5(
    chave: &ChaveDiarioA5,
    hmac_anterior: &str,
    seq: u64,
    payload_canonico: &str,
) -> String {
    let seq_str = seq.to_string();
    let mut preimagem =
        Vec::with_capacity(hmac_anterior.len() + seq_str.len() + payload_canonico.len() + 2);
    preimagem.extend_from_slice(hmac_anterior.as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(seq_str.as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(payload_canonico.as_bytes());
    codificar_hex_minusculo(&hmac_sha256(chave.as_bytes(), &preimagem))
}

/// Constrói a próxima entrada encadeada do diário `A5` (`seq = seq_anterior + 1`, `C3-38.1`).
pub fn acrescentar_entrada_diario_a5(
    chave: &ChaveDiarioA5,
    ultimo_seq: u64,
    hmac_anterior: &str,
    evento: &NovoEventoDiarioA5,
) -> Result<EntradaDiarioA5, ErroC3> {
    if !eh_hex_64(hmac_anterior) {
        return Err(ErroC3::invalido(
            "diario_a5.hmac_anterior_invalido",
            "HMAC anterior da cadeia A5 deve ter 64 caracteres hexadecimais.",
        )
        .com_regra("C3-38.1"));
    }
    let pessoa_norm = evento.pessoa.trim().to_ascii_lowercase();
    if pessoa_norm.is_empty() {
        return Err(ErroC3::invalido(
            "diario_a5.pessoa_ausente",
            "Evento A5 exige identificador de pessoa.",
        )
        .com_regra("C3-38.1"));
    }
    if evento.nova_versao_seguranca == Some(0) || evento.nova_epoca_aparelhos == Some(0) {
        return Err(ErroC3::invalido(
            "diario_a5.versao_invalida",
            "nova_versao_seguranca e nova_epoca_aparelhos devem ser >= 1.",
        )
        .com_regra("C3-38.1"));
    }
    if let Some(ref novo_hash) = evento.novo_senha_hash {
        validar_hash_argon2id_phc(novo_hash)?;
    }
    if let Some(ref novo_totp_enc) = evento.novo_totp_segredo_enc
        && !novo_totp_enc.starts_with("v2:")
    {
        return Err(ErroC3::invalido(
            "diario_a5.totp_nao_cifrado",
            "Diário A5 aceita apenas segredo TOTP cifrado em formato v2:.",
        )
        .com_regra("C3-38.1"));
    }
    let seq = ultimo_seq.checked_add(1).ok_or_else(|| {
        ErroC3::invalido(
            "diario_a5.seq_overflow",
            "Estouro de sequência no diário A5.",
        )
        .com_regra("C3-38.1")
    })?;
    let payload_obj = PayloadCanonicoA5 {
        evento_tipo: evento.evento_tipo,
        pessoa: pessoa_norm.clone(),
        alvo_id: evento.alvo_id.trim().to_owned(),
        nova_versao_seguranca: evento.nova_versao_seguranca,
        nova_epoca_aparelhos: evento.nova_epoca_aparelhos,
        novo_papel: evento.novo_papel,
        novo_escopo_acesso: evento.novo_escopo_acesso,
        novo_senha_hash: evento.novo_senha_hash.clone(),
        novo_totp_segredo_enc: evento.novo_totp_segredo_enc.clone(),
        novo_totp_ativo: evento.novo_totp_ativo,
        criado_em: evento.criado_em,
    };
    let payload_canonico_json = serde_json::to_string(&payload_obj).map_err(|_| {
        ErroC3::invalido(
            "diario_a5.serializacao_falhou",
            "Falha ao serializar payload canônico A5.",
        )
        .com_regra("C3-38.1")
    })?;
    let hmac_ant_norm = hmac_anterior.to_ascii_lowercase();
    let cadeia_hmac_sha256 =
        calcular_cadeia_hmac_a5(chave, &hmac_ant_norm, seq, &payload_canonico_json);

    Ok(EntradaDiarioA5 {
        seq,
        evento_tipo: evento.evento_tipo,
        pessoa: pessoa_norm,
        alvo_id: payload_obj.alvo_id,
        nova_versao_seguranca: evento.nova_versao_seguranca,
        nova_epoca_aparelhos: evento.nova_epoca_aparelhos,
        payload_canonico_json,
        cadeia_hmac_sha256,
        criado_em: evento.criado_em,
    })
}

/// Serializa entradas do diário `A5` no formato append-only `diario-a5-seguranca.jsonl`.
pub fn serializar_jsonl_diario_a5(entradas: &[EntradaDiarioA5]) -> Result<String, ErroC3> {
    let mut saida = String::new();
    for ent in entradas {
        let linha = serde_json::to_string(ent).map_err(|_| {
            ErroC3::invalido(
                "diario_a5.serializacao_falhou",
                "Falha ao serializar entrada do diário A5 em JSONL.",
            )
            .com_regra("C3-38.1")
        })?;
        saida.push_str(&linha);
        saida.push('\n');
    }
    Ok(saida)
}

/// Motivo objetivo que força `epoca_seguranca_global += 1` após restauração/rollback (`C3-38.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoInvalidacaoEpocaA5 {
    DiarioAusente,
    DiarioTruncado,
    JsonlCorrompido,
    SequenciaInvalida,
    PayloadDivergente,
    CadeiaHmacQuebrada,
}

/// Ação obrigatória determinada pela verificação pré-abertura do diário `A5` (`C3-38.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "acao", rename_all = "snake_case")]
pub enum AcaoPosRestauracao {
    /// Diário presente e 100% íntegro: reaplicar estas entradas em ordem (`criado_em >= snapshot.criado_em`).
    ReaplicarEntradas {
        entradas: Vec<EntradaDiarioA5>,
        ultimo_seq_verificado: u64,
    },
    /// Diário ausente (quando esperado), truncado, fora de sequência ou HMAC quebrado:
    /// incrementar atomicamente `epoca_seguranca_global += 1`, invalidando `100%` dos tokens/sessões.
    IncrementarEpocaSegurancaGlobal {
        nova_epoca_seguranca_global: u64,
        motivo: MotivoInvalidacaoEpocaA5,
        invalidar_todas_sessoes_e_tokens: bool,
    },
}

/// Verifica integralmente `diario-a5-seguranca.jsonl` em tempo constante e decide entre reaplicar
/// as mutações `criado_em >= snapshot_criado_em` ou forçar `epoca_seguranca_global += 1` (`C3-38.2`).
pub fn avaliar_diario_a5_pos_restauracao(
    chave: &ChaveDiarioA5,
    jsonl_externo: Option<&str>,
    diario_esperado: bool,
    snapshot_criado_em: i64,
    seq_ultimo_no_snapshot: u64,
    epoca_seguranca_global_atual: u64,
) -> AcaoPosRestauracao {
    let forcar_epoca =
        |motivo: MotivoInvalidacaoEpocaA5| AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global: epoca_seguranca_global_atual.saturating_add(1),
            motivo,
            invalidar_todas_sessoes_e_tokens: true,
        };

    let Some(texto) = jsonl_externo else {
        if diario_esperado || seq_ultimo_no_snapshot > 0 {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::DiarioAusente);
        }
        return AcaoPosRestauracao::ReaplicarEntradas {
            entradas: Vec::new(),
            ultimo_seq_verificado: 0,
        };
    };

    let linhas: Vec<&str> = texto
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if linhas.is_empty() {
        if diario_esperado || seq_ultimo_no_snapshot > 0 {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::DiarioTruncado);
        }
        return AcaoPosRestauracao::ReaplicarEntradas {
            entradas: Vec::new(),
            ultimo_seq_verificado: 0,
        };
    }

    let mut hmac_anterior = HMAC_GENESE_A5.to_owned();
    let mut seq_esperado: u64 = 1;
    let mut para_reaplicar = Vec::new();
    let mut ultimo_seq: u64 = 0;

    for linha in linhas {
        let Ok(ent) = serde_json::from_str::<EntradaDiarioA5>(linha) else {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::JsonlCorrompido);
        };
        if ent.seq != seq_esperado {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::SequenciaInvalida);
        }
        if !eh_hex_64(&ent.cadeia_hmac_sha256) {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::CadeiaHmacQuebrada);
        }

        // Confere integridade entre o envelope e o payload canônico assinado.
        let Ok(payload) = serde_json::from_str::<PayloadCanonicoA5>(&ent.payload_canonico_json)
        else {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::PayloadDivergente);
        };
        if payload.evento_tipo != ent.evento_tipo
            || !payload.pessoa.eq_ignore_ascii_case(&ent.pessoa)
            || payload.alvo_id != ent.alvo_id
            || payload.nova_versao_seguranca != ent.nova_versao_seguranca
            || payload.nova_epoca_aparelhos != ent.nova_epoca_aparelhos
            || payload.criado_em != ent.criado_em
        {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::PayloadDivergente);
        }

        let hmac_calculado =
            calcular_cadeia_hmac_a5(chave, &hmac_anterior, ent.seq, &ent.payload_canonico_json);
        let hmac_recebido = ent.cadeia_hmac_sha256.to_ascii_lowercase();
        if !igualdade_tempo_constante(hmac_calculado.as_bytes(), hmac_recebido.as_bytes()) {
            return forcar_epoca(MotivoInvalidacaoEpocaA5::CadeiaHmacQuebrada);
        }

        hmac_anterior = hmac_recebido;
        ultimo_seq = ent.seq;
        seq_esperado = seq_esperado.saturating_add(1);
        // Reaplica todo evento posterior na sequência (`seq > seq_ultimo_no_snapshot`) mesmo sob
        // janela de backup ou recuo NTP, bem como eventos no limite temporal `>= snapshot_criado_em`.
        if ent.seq > seq_ultimo_no_snapshot || ent.criado_em >= snapshot_criado_em {
            para_reaplicar.push(ent);
        }
    }

    if ultimo_seq < seq_ultimo_no_snapshot {
        return forcar_epoca(MotivoInvalidacaoEpocaA5::DiarioTruncado);
    }

    AcaoPosRestauracao::ReaplicarEntradas {
        entradas: para_reaplicar,
        ultimo_seq_verificado: ultimo_seq,
    }
}

/// Projeção pura de estado de conta usada para demonstrar reaplicação determinística `A5` (`TC3-32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoContaRestaurada {
    pub pessoa: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub estado: EstadoConta,
    pub versao_seguranca: u64,
    pub epoca_aparelhos: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub senha_hash_ativo: Option<String>,
    #[serde(default)]
    pub redefinicao_senha_obrigatoria: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_segredo_enc_ativo: Option<String>,
    #[serde(default)]
    pub totp_ativo: bool,
    #[serde(default)]
    pub reenrollment_2fa_obrigatorio: bool,
    pub aparelhos_revogados: BTreeSet<String>,
    pub sessoes_web_revogadas: BTreeSet<String>,
}

impl EstadoContaRestaurada {
    /// Verifica se uma credencial primária (hash de senha) permanece aceita após a reaplicação `A5`
    /// (`TC3-32`): senha antiga do snapshot após `TrocarSenha` sempre retorna `401`.
    pub fn verificar_login_senha_pos_restauracao(
        &self,
        senha_hash_apresentado: &str,
    ) -> Result<(), ErroC3> {
        if self.estado != EstadoConta::Ativa || self.redefinicao_senha_obrigatoria {
            return Err(erro_credenciais_invalidas());
        }
        let Some(ref ativo) = self.senha_hash_ativo else {
            return Err(erro_credenciais_invalidas());
        };
        if !igualdade_tempo_constante(ativo.as_bytes(), senha_hash_apresentado.as_bytes()) {
            return Err(erro_credenciais_invalidas());
        }
        Ok(())
    }

    /// Verifica um código TOTP contra o estado de 2FA pós-reaplicação `A5` (`TC3-32`):
    /// TOTP antigo do snapshot após `Alterar2fa` sempre retorna `401`.
    pub fn verificar_totp_pos_restauracao(
        &self,
        cofre: &Cofre,
        codigo_totp: &str,
        unix_s: i64,
        totp_ultimo_passo: Option<i64>,
    ) -> Result<i64, ErroC3> {
        if self.estado != EstadoConta::Ativa
            || !self.totp_ativo
            || self.reenrollment_2fa_obrigatorio
        {
            return Err(erro_credenciais_invalidas());
        }
        let Some(ref enc) = self.totp_segredo_enc_ativo else {
            return Err(erro_credenciais_invalidas());
        };
        let segredo = decifrar_segredo_totp(cofre, &self.pessoa, enc)?;
        verificar_totp_com_anti_replay(segredo.expor(), codigo_totp, unix_s, totp_ultimo_passo)
    }
}

/// Estado agregado da base restaurada antes da reabertura do serviço (`TC3-32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoBaseRestaurada {
    pub epoca_seguranca_global: u64,
    pub contas: BTreeMap<String, EstadoContaRestaurada>,
}

/// Aplica deterministicamente o resultado do diário `A5` sobre o estado restaurado, garantindo que
/// nenhuma credencial revogada, senha antiga ou TOTP antigo ressuscite no ciclo
/// "revogar -> voltar -> ir de novo" (`C3-38.2` / `TC3-32`).
pub fn aplicar_acao_pos_restauracao_a5(
    base: &mut EstadoBaseRestaurada,
    acao: &AcaoPosRestauracao,
) -> Result<usize, ErroC3> {
    match acao {
        AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global,
            ..
        } => {
            if *nova_epoca_seguranca_global > base.epoca_seguranca_global {
                base.epoca_seguranca_global = *nova_epoca_seguranca_global;
            } else {
                base.epoca_seguranca_global = base.epoca_seguranca_global.saturating_add(1);
            }
            Ok(0)
        }
        AcaoPosRestauracao::ReaplicarEntradas { entradas, .. } => {
            let mut aplicadas = 0usize;
            for ent in entradas {
                let pessoa_norm = ent.pessoa.trim().to_ascii_lowercase();
                let Some(conta) = base.contas.get_mut(&pessoa_norm) else {
                    continue;
                };
                if let Some(nova_v) = ent.nova_versao_seguranca {
                    conta.versao_seguranca = conta.versao_seguranca.max(nova_v);
                }
                if let Some(nova_ep) = ent.nova_epoca_aparelhos {
                    conta.epoca_aparelhos = conta.epoca_aparelhos.max(nova_ep);
                }
                let payload_opt =
                    serde_json::from_str::<PayloadCanonicoA5>(&ent.payload_canonico_json).ok();
                match ent.evento_tipo {
                    EventoSegurancaA5::RevogarAparelho => {
                        if !ent.alvo_id.is_empty() {
                            conta.aparelhos_revogados.insert(ent.alvo_id.clone());
                        }
                    }
                    EventoSegurancaA5::RevogarTodosAparelhos => {
                        if ent.nova_epoca_aparelhos.is_none() {
                            conta.epoca_aparelhos = conta.epoca_aparelhos.saturating_add(1);
                        }
                    }
                    EventoSegurancaA5::RevogarSessaoWeb => {
                        if !ent.alvo_id.is_empty() {
                            conta.sessoes_web_revogadas.insert(ent.alvo_id.clone());
                        }
                    }
                    EventoSegurancaA5::TrocarSenha => {
                        if ent.nova_versao_seguranca.is_none() {
                            conta.versao_seguranca = conta.versao_seguranca.saturating_add(1);
                        }
                        // Invalida explicitamente a senha antiga do snapshot (ou aplica o novo hash PHC).
                        if let Some(ref p) = payload_opt
                            && let Some(ref novo_hash) = p.novo_senha_hash
                        {
                            conta.senha_hash_ativo = Some(novo_hash.clone());
                            conta.redefinicao_senha_obrigatoria = false;
                        } else {
                            conta.senha_hash_ativo = None;
                            conta.redefinicao_senha_obrigatoria = true;
                        }
                    }
                    EventoSegurancaA5::Alterar2fa => {
                        if ent.nova_versao_seguranca.is_none() {
                            conta.versao_seguranca = conta.versao_seguranca.saturating_add(1);
                        }
                        // Invalida explicitamente o TOTP antigo do snapshot (ou aplica novo v2: cifrado).
                        if let Some(ref p) = payload_opt
                            && p.novo_totp_ativo != Some(false)
                            && let Some(ref novo_enc) = p.novo_totp_segredo_enc
                        {
                            conta.totp_segredo_enc_ativo = Some(novo_enc.clone());
                            conta.totp_ativo = true;
                            conta.reenrollment_2fa_obrigatorio = false;
                        } else {
                            conta.totp_segredo_enc_ativo = None;
                            conta.totp_ativo = false;
                            conta.reenrollment_2fa_obrigatorio = true;
                        }
                    }
                    EventoSegurancaA5::AlterarPapel => {
                        if let Some(ref p) = payload_opt
                            && let Some(np) = p.novo_papel
                        {
                            conta.papel = np;
                        }
                        if ent.nova_versao_seguranca.is_none() {
                            conta.versao_seguranca = conta.versao_seguranca.saturating_add(1);
                        }
                    }
                    EventoSegurancaA5::SuspenderConta => {
                        conta.estado = EstadoConta::Suspensa;
                        if ent.nova_versao_seguranca.is_none() {
                            conta.versao_seguranca = conta.versao_seguranca.saturating_add(1);
                        }
                    }
                    EventoSegurancaA5::AlterarEscopoAcesso => {
                        if let Some(ref p) = payload_opt
                            && let Some(ne) = p.novo_escopo_acesso
                        {
                            conta.escopo_acesso = ne;
                        }
                        if ent.nova_versao_seguranca.is_none() {
                            conta.versao_seguranca = conta.versao_seguranca.saturating_add(1);
                        }
                    }
                }
                aplicadas += 1;
            }
            Ok(aplicadas)
        }
    }
}

// =========================================================================
// C3-37 — Máquina de Estados das 7 Etapas de Restauração Determinística Verificada
// =========================================================================

/// Envelope HTTP de entrada para `POST /api/v1/config/backup/restaurar` (`C3-37`, `C3-39`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRestaurarBackup {
    pub backup_id: String,
    #[serde(rename = "chave_backup", alias = "chave_backup_b64")]
    pub chave_backup: SegredoTexto,
    pub confirmar_substituicao: bool,
}

impl fmt::Debug for EnvelopeRestaurarBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeRestaurarBackup")
            .field("backup_id", &self.backup_id)
            .field("chave_backup", &"[REDACTED]")
            .field("confirmar_substituicao", &self.confirmar_substituicao)
            .finish()
    }
}

/// As exatamente 7 etapas sequenciais obrigatórias da restauração determinística (`C3-37.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtapaRestauracao {
    Inicializada,
    Etapa1StagingIsolado,
    Etapa2ManifestoAutenticado,
    Etapa3ArtefatosDecifrados,
    Etapa4BancosVerificados,
    Etapa5BuscaFtsReconstruida,
    Etapa6DiarioA5Aplicado,
    Etapa7Concluida,
}

/// Parâmetros verificados na Etapa 1 (`staging 0700`, `O_NOFOLLOW`, mesmo filesystem sem `EXDEV`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextoStagingRestauracao {
    pub modo_dir_staging: u32,
    pub aberto_com_o_nofollow: bool,
    pub mesmo_filesystem_dados: bool,
}

/// Evidência da Etapa 7 (troca atômica preservando cópia `anterior` + `/saude == 200`, `C3-37.1.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextoTrocaAtomicaRestauracao {
    pub copia_anterior_preservada: bool,
    pub troca_atomica_rename_ok: bool,
    pub saude_http_status: u16,
    pub integrity_check_pos_troca: String,
    pub duracao_total_s: u64,
}

/// Resumo final da restauração verificada (`C3-37`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoRestauracaoConcluida {
    pub backup_id: String,
    pub artefatos_decifrados_qtd: usize,
    pub bancos_verificados_qtd: usize,
    pub busca_db_reconstruida: bool,
    pub acao_diario_a5: AcaoPosRestauracao,
    pub duracao_total_s: u64,
    pub dentro_meta_p9_300s: bool,
}

/// Máquina de estados pura das 7 etapas de restauração determinística (`C3-37` + `C3-38`).
/// Não retém artefatos decifrados em memória: toda decifragem opera em streaming `1 MiB`/chunk.
pub struct MaquinaRestauracaoBackup {
    backup_id_esperado: String,
    etapa_atual: EtapaRestauracao,
    manifesto_verificado: Option<ManifestoBackup>,
    chaves_derivadas: Option<ChavesSnapshotBackup>,
    artefatos_decifrados_qtd: usize,
    bancos_verificados_qtd: usize,
    acao_a5: Option<AcaoPosRestauracao>,
}

impl fmt::Debug for MaquinaRestauracaoBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaquinaRestauracaoBackup")
            .field("backup_id_esperado", &self.backup_id_esperado)
            .field("etapa_atual", &self.etapa_atual)
            .field("manifesto_verificado", &self.manifesto_verificado.is_some())
            .field("chaves_derivadas", &"[REDACTED]")
            .field("artefatos_decifrados_qtd", &self.artefatos_decifrados_qtd)
            .field("bancos_verificados_qtd", &self.bancos_verificados_qtd)
            .finish()
    }
}

impl MaquinaRestauracaoBackup {
    /// Inicia restauração exigindo `confirmar_substituicao == true`, `nivel3_confirmado == true` e `backup_id` válido.
    pub fn iniciar(
        backup_id: &str,
        confirmar_substituicao: bool,
        nivel3_confirmado: bool,
    ) -> Result<Self, ErroC3> {
        if !nivel3_confirmado {
            return Err(ErroC3::proibido(
                "auth.nivel3_obrigatorio",
                "Restauração de backup exige confirmação Nível 3 administrativa (CM-27).",
            )
            .com_regra("C3-37.1"));
        }
        if !confirmar_substituicao {
            return Err(ErroC3::invalido(
                "backup.confirmacao_substituicao_obrigatoria",
                "Restauração exige confirmar_substituicao: true.",
            )
            .com_regra("C3-39"));
        }
        validar_backup_id(backup_id)?;
        Ok(Self {
            backup_id_esperado: backup_id.to_owned(),
            etapa_atual: EtapaRestauracao::Inicializada,
            manifesto_verificado: None,
            chaves_derivadas: None,
            artefatos_decifrados_qtd: 0,
            bancos_verificados_qtd: 0,
            acao_a5: None,
        })
    }

    pub const fn etapa_atual(&self) -> EtapaRestauracao {
        self.etapa_atual
    }

    pub const fn artefatos_decifrados_qtd(&self) -> usize {
        self.artefatos_decifrados_qtd
    }

    pub fn manifesto_verificado(&self) -> Option<&ManifestoBackup> {
        self.manifesto_verificado.as_ref()
    }

    fn exigir_etapa(&self, esperada: EtapaRestauracao) -> Result<(), ErroC3> {
        if self.etapa_atual != esperada {
            return Err(ErroC3::conflito(
                "backup.etapa_fora_de_ordem",
                "Etapa de restauração executada fora da ordem determinística das 7 etapas.",
            )
            .com_regra("C3-37.1"));
        }
        Ok(())
    }

    /// **Etapa 1:** valida diretório de staging isolado (`0700`, `O_NOFOLLOW`, mesmo filesystem).
    pub fn etapa1_validar_staging(
        &mut self,
        ctx: &ContextoStagingRestauracao,
    ) -> Result<(), ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Inicializada)?;
        if (ctx.modo_dir_staging & 0o777) != MODO_DIR_STAGING_OBRIGATORIO {
            return Err(ErroC3::invalido(
                "backup.staging_permissao_insegura",
                "Diretório de staging de restauração exige modo estrito 0700.",
            )
            .com_regra("C3-37.1.1"));
        }
        if !ctx.aberto_com_o_nofollow {
            return Err(ErroC3::invalido(
                "backup.staging_sem_nofollow",
                "Diretório de staging deve ser aberto com O_NOFOLLOW.",
            )
            .com_regra("C3-37.1.1"));
        }
        if !ctx.mesmo_filesystem_dados {
            return Err(ErroC3::invalido(
                "backup.staging_filesystem_divergente",
                "Diretório de staging deve residir no mesmo filesystem dos dados para troca atômica sem EXDEV.",
            )
            .com_regra("C3-37.1.1"));
        }
        self.etapa_atual = EtapaRestauracao::Etapa1StagingIsolado;
        Ok(())
    }

    /// **Etapa 2:** deriva `(k_cifra, k_manifesto)`, valida unicidade de nonces por artefato e
    /// valida `hmac_sha256` do manifesto em tempo constante **antes** de processar qualquer chunk.
    pub fn etapa2_autenticar_manifesto(
        &mut self,
        manifesto: ManifestoBackup,
        chave_mestra: &ChaveBackupMestra,
    ) -> Result<(), ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Etapa1StagingIsolado)?;
        if manifesto.backup_id != self.backup_id_esperado {
            return Err(ErroC3::improprio(
                "backup.manifesto_id_divergente",
                "backup_id do manifesto diverge do backup solicitado.",
            )
            .com_regra("C3-37.1.2"));
        }
        let chaves = verificar_manifesto_backup(&manifesto, chave_mestra)?;
        self.manifesto_verificado = Some(manifesto);
        self.chaves_derivadas = Some(chaves);
        self.etapa_atual = EtapaRestauracao::Etapa2ManifestoAutenticado;
        Ok(())
    }

    /// **Etapa 3 (streaming real `1 MiB`/chunk):** decifra e verifica cada artefato declarado no
    /// manifesto diretamente de `R: Read` para `W: Write` (ex.: arquivo em staging `0700`), sem
    /// acumular nenhum artefato inteiro em RAM (`C3-35.3`, `C3-37.1.3`).
    pub fn etapa3_decifrar_artefatos_streaming<F, R, W>(
        &mut self,
        total_artefatos_disponiveis: usize,
        mut abrir_fluxos: F,
    ) -> Result<(), ErroC3>
    where
        F: FnMut(&EntradaArtefatoManifesto) -> Result<(R, W), ErroC3>,
        R: Read,
        W: Write,
    {
        self.exigir_etapa(EtapaRestauracao::Etapa2ManifestoAutenticado)?;
        let (Some(manifesto), Some(chaves)) = (
            self.manifesto_verificado.as_ref(),
            self.chaves_derivadas.as_ref(),
        ) else {
            return Err(ErroC3::conflito(
                "backup.etapa_fora_de_ordem",
                "Manifesto autenticado ausente.",
            )
            .com_regra("C3-37.1.3"));
        };

        if total_artefatos_disponiveis != manifesto.artefatos.len() {
            return Err(ErroC3::improprio(
                "backup.artefatos_incompletos",
                "Conjunto de artefatos baixados diverge do manifesto autenticado.",
            )
            .com_regra("C3-37.1.3"));
        }

        let mut verificados = 0usize;
        for entrada in &manifesto.artefatos {
            let (leitor_cifrado, escritor_claro) = abrir_fluxos(entrada)?;
            decifrar_artefato_streaming(
                chaves,
                &manifesto.backup_id,
                entrada,
                leitor_cifrado,
                escritor_claro,
            )?;
            verificados += 1;
        }

        self.artefatos_decifrados_qtd = verificados;
        self.etapa_atual = EtapaRestauracao::Etapa3ArtefatosDecifrados;
        Ok(())
    }

    /// Helper de conveniência para Etapa 3 com mapa de chunks pequenos em testes: delega
    /// integralmente a [`Self::etapa3_decifrar_artefatos_streaming`] sem acumular artefatos em RAM.
    pub fn etapa3_decifrar_artefatos(
        &mut self,
        chunks_por_artefato: &BTreeMap<String, Vec<ChunkCifrado>>,
    ) -> Result<(), ErroC3> {
        self.etapa3_decifrar_artefatos_streaming(chunks_por_artefato.len(), |entrada| {
            let Some(chunks) = chunks_por_artefato.get(&entrada.nome) else {
                return Err(ErroC3::improprio(
                    "backup.artefato_ausente",
                    "Artefato declarado no manifesto está ausente no pacote baixado.",
                )
                .com_regra("C3-37.1.3"));
            };
            Ok((LeitorChunksSlice::novo(chunks), io::sink()))
        })
    }

    /// **Etapa 4:** exige para cada banco SQLite restaurado `integrity_check == "ok"`,
    /// `foreign_key_violacoes == 0`, `user_version` conhecido/suportado e **reconciliação exata**
    /// de `contagens_tabelas` contra o manifesto.
    pub fn etapa4_verificar_bancos_sqlite(
        &mut self,
        relatorios_restaurados: &[RelatorioIntegridadeSqlite],
        versoes_suportadas: &VersoesEsquemaSuportadas,
    ) -> Result<(), ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Etapa3ArtefatosDecifrados)?;
        let Some(manifesto) = self.manifesto_verificado.as_ref() else {
            return Err(ErroC3::conflito(
                "backup.etapa_fora_de_ordem",
                "Manifesto autenticado ausente.",
            )
            .com_regra("C3-37.1.4"));
        };

        let mapa_rel: BTreeMap<&str, &RelatorioIntegridadeSqlite> = relatorios_restaurados
            .iter()
            .map(|r| (r.nome_artefato.as_str(), r))
            .collect();

        let mut qtd_bancos = 0usize;
        for entrada in &manifesto.artefatos {
            if !matches!(
                entrada.tipo,
                TipoArtefatoBackup::BancoNucleo
                    | TipoArtefatoBackup::BancoEventos
                    | TipoArtefatoBackup::BancoApp
            ) {
                continue;
            }
            qtd_bancos += 1;
            let Some(rel) = mapa_rel.get(entrada.nome.as_str()) else {
                return Err(ErroC3::improprio(
                    "backup.verificacao_banco_ausente",
                    "Banco SQLite restaurado não foi verificado.",
                )
                .com_regra("C3-37.1.4"));
            };
            if rel.integrity_check != "ok" {
                return Err(ErroC3::improprio(
                    "backup.integrity_check_falhou",
                    "PRAGMA integrity_check falhou no banco restaurado.",
                )
                .com_regra("C3-37.1.4"));
            }
            if rel.foreign_key_violacoes > 0 {
                return Err(ErroC3::improprio(
                    "backup.foreign_key_check_falhou",
                    "PRAGMA foreign_key_check encontrou violações no banco restaurado.",
                )
                .com_regra("C3-37.1.4"));
            }
            if !versoes_suportadas.eh_suportada(entrada.tipo, rel.user_version) {
                return Err(ErroC3::improprio(
                    "backup.user_version_desconhecido",
                    "PRAGMA user_version do banco restaurado é desconhecido ou não suportado (P9).",
                )
                .com_regra("C3-37.1.4"));
            }
            if let Some(uv_manifesto) = entrada.user_version
                && uv_manifesto != rel.user_version
            {
                return Err(ErroC3::improprio(
                    "backup.user_version_divergente",
                    "PRAGMA user_version do banco restaurado diverge do manifesto.",
                )
                .com_regra("C3-37.1.4"));
            }
            let Some(ref contagens_esperadas) = entrada.contagens_tabelas else {
                return Err(ErroC3::improprio(
                    "backup.contagens_tabelas_ausentes",
                    "Manifesto sem contagens_tabelas para reconciliação obrigatória.",
                )
                .com_regra("C3-37.1.4"));
            };
            if &rel.contagens_tabelas != contagens_esperadas {
                return Err(ErroC3::improprio(
                    "backup.contagens_tabelas_divergentes",
                    "Reconciliação exata de contagens_tabelas contra o manifesto falhou.",
                )
                .com_regra("C3-37.1.4"));
            }
        }

        self.bancos_verificados_qtd = qtd_bancos;
        self.etapa_atual = EtapaRestauracao::Etapa4BancosVerificados;
        Ok(())
    }

    /// **Etapa 5:** exige reconstrução íntegra de `busca.db` (FTS5) a partir do `nucleo.db` restaurado.
    pub fn etapa5_registrar_reconstrucao_busca_fts(
        &mut self,
        busca_fts_reconstruida_ok: bool,
    ) -> Result<(), ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Etapa4BancosVerificados)?;
        if !busca_fts_reconstruida_ok {
            return Err(ErroC3::improprio(
                "backup.reconstrucao_busca_falhou",
                "Falha ao reconstruir busca.db (FTS5) a partir do nucleo.db restaurado.",
            )
            .com_regra("C3-37.1.5"));
        }
        self.etapa_atual = EtapaRestauracao::Etapa5BuscaFtsReconstruida;
        Ok(())
    }

    /// **Etapa 6:** verifica e aplica o diário pré-rollback `A5` (`C3-38`) antes da troca atômica.
    pub fn etapa6_avaliar_diario_a5(
        &mut self,
        chave_a5: &ChaveDiarioA5,
        jsonl_externo: Option<&str>,
        diario_esperado: bool,
        seq_ultimo_no_snapshot: u64,
        epoca_seguranca_global_atual: u64,
    ) -> Result<AcaoPosRestauracao, ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Etapa5BuscaFtsReconstruida)?;
        let Some(manifesto) = self.manifesto_verificado.as_ref() else {
            return Err(ErroC3::conflito(
                "backup.etapa_fora_de_ordem",
                "Manifesto autenticado ausente.",
            )
            .com_regra("C3-37.1.6"));
        };

        let acao = avaliar_diario_a5_pos_restauracao(
            chave_a5,
            jsonl_externo,
            diario_esperado,
            manifesto.criado_em,
            seq_ultimo_no_snapshot,
            epoca_seguranca_global_atual,
        );
        self.acao_a5 = Some(acao.clone());
        self.etapa_atual = EtapaRestauracao::Etapa6DiarioA5Aplicado;
        Ok(acao)
    }

    /// **Etapa 7:** exige preservação da cópia pré-restauração (`anterior`), troca atômica por
    /// `rename`, `GET /saude == 200` e `PRAGMA integrity_check == "ok"`.
    pub fn etapa7_concluir_troca_atomica(
        &mut self,
        ctx: &ContextoTrocaAtomicaRestauracao,
    ) -> Result<ResumoRestauracaoConcluida, ErroC3> {
        self.exigir_etapa(EtapaRestauracao::Etapa6DiarioA5Aplicado)?;
        if !ctx.copia_anterior_preservada {
            return Err(ErroC3::improprio(
                "backup.copia_anterior_ausente",
                "Cópia pré-restauração (anterior) deve ser preservada antes da troca atômica.",
            )
            .com_regra("C3-37.1.7"));
        }
        if !ctx.troca_atomica_rename_ok {
            return Err(ErroC3::improprio(
                "backup.troca_atomica_falhou",
                "Troca atômica por rename falhou.",
            )
            .com_regra("C3-37.1.7"));
        }
        if ctx.saude_http_status != 200 || ctx.integrity_check_pos_troca != "ok" {
            return Err(ErroC3::indisponivel(
                "backup.saude_pos_restauracao_falhou",
                "Serviço restaurado não atingiu GET /saude == 200 com integrity_check == ok.",
            )
            .com_regra("C3-37.1.7"));
        }

        let Some(acao_a5) = self.acao_a5.clone() else {
            return Err(ErroC3::conflito(
                "backup.etapa_fora_de_ordem",
                "Etapa do diário A5 ausente.",
            )
            .com_regra("C3-37.1.6"));
        };

        self.etapa_atual = EtapaRestauracao::Etapa7Concluida;
        Ok(ResumoRestauracaoConcluida {
            backup_id: self.backup_id_esperado.clone(),
            artefatos_decifrados_qtd: self.artefatos_decifrados_qtd,
            bancos_verificados_qtd: self.bancos_verificados_qtd,
            busca_db_reconstruida: true,
            acao_diario_a5: acao_a5,
            duracao_total_s: ctx.duracao_total_s,
            dentro_meta_p9_300s: ctx.duracao_total_s < META_RESTAURACAO_MAX_S,
        })
    }
}
