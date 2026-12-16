//! Modelos e validações puras da sincronização em nuvem (zero I/O).

use std::collections::BTreeMap;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::validar_url_sintaxe;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Teto por pedido de proxy `Range` vindo da nuvem (8 MiB, mesmo teto do SFTP `ler_faixa`).
pub const TETO_FAIXA_NUVEM_BYTES: u64 = 8 * 1024 * 1024;
/// Limite de tamanho de arquivo individual em repositório Git no GitHub (100 MiB).
pub const MAX_ARQUIVO_GITHUB_REPO_BYTES: u64 = 100 * 1024 * 1024;
/// Limite de tamanho de Release Asset no GitHub (2 GiB).
pub const MAX_ARQUIVO_GITHUB_RELEASE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Janela mínima de estabilidade antes de arquivamento automático por política (2 min).
pub const ESTABILIDADE_POLITICA_S: i64 = 120;
/// Timeout padrão para reconciliar trabalhos `rodando` sem heartbeat (15 min).
pub const TIMEOUT_TRABALHO_ORFAO_MS: i64 = 15 * 60 * 1000;

/// Provedor de armazenamento em nuvem suportado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvedorNuvem {
    R2,
    GoogleDrive,
    Github,
}

impl ProvedorNuvem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R2 => "r2",
            Self::GoogleDrive => "google_drive",
            Self::Github => "github",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s.trim().to_ascii_lowercase().as_str() {
            "r2" => Ok(Self::R2),
            "google_drive" | "google-drive" | "gdrive" => Ok(Self::GoogleDrive),
            "github" => Ok(Self::Github),
            _ => Err(Recusa::entrada_invalida(
                "Provedor inválido (use r2, google_drive ou github).",
            )),
        }
    }
}

/// Origem lógica de um vínculo de arquivo no CorpPane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemVinculo {
    Area,
    Drive,
}

impl OrigemVinculo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Area => "area",
            Self::Drive => "drive",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s.trim().to_ascii_lowercase().as_str() {
            "area" => Ok(Self::Area),
            "drive" => Ok(Self::Drive),
            _ => Err(Recusa::entrada_invalida(
                "Origem inválida (use area ou drive).",
            )),
        }
    }
}

/// Estado local de um arquivo vinculado à nuvem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoLocalVinculo {
    LocalENuvem,
    SomenteNuvem,
    LocalModificado,
    Enviando,
    Trazendo,
    Erro,
    RemotoAusente,
}

impl EstadoLocalVinculo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalENuvem => "local_e_nuvem",
            Self::SomenteNuvem => "somente_nuvem",
            Self::LocalModificado => "local_modificado",
            Self::Enviando => "enviando",
            Self::Trazendo => "trazendo",
            Self::Erro => "erro",
            Self::RemotoAusente => "remoto_ausente",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s {
            "local_e_nuvem" => Ok(Self::LocalENuvem),
            "somente_nuvem" => Ok(Self::SomenteNuvem),
            "local_modificado" => Ok(Self::LocalModificado),
            "enviando" => Ok(Self::Enviando),
            "trazendo" => Ok(Self::Trazendo),
            "erro" => Ok(Self::Erro),
            "remoto_ausente" => Ok(Self::RemotoAusente),
            _ => Err(Recusa::erro_interno(format!(
                "estado_local desconhecido no banco: {s}"
            ))),
        }
    }
}

/// Modo de execução de uma política automática.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoPolitica {
    Copiar,
    Descarregar,
}

impl ModoPolitica {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copiar => "copiar",
            Self::Descarregar => "descarregar",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s.trim().to_ascii_lowercase().as_str() {
            "copiar" => Ok(Self::Copiar),
            "descarregar" => Ok(Self::Descarregar),
            _ => Err(Recusa::entrada_invalida(
                "Modo de política inválido (use copiar ou descarregar).",
            )),
        }
    }
}

/// Tipo de trabalho durável na fila `nuvem_trabalhos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoTrabalhoNuvem {
    Enviar,
    Descarregar,
    Trazer,
    Indexar,
    Verificar,
    ApagarRemoto,
}

impl TipoTrabalhoNuvem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enviar => "enviar",
            Self::Descarregar => "descarregar",
            Self::Trazer => "trazer",
            Self::Indexar => "indexar",
            Self::Verificar => "verificar",
            Self::ApagarRemoto => "apagar_remoto",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s {
            "enviar" => Ok(Self::Enviar),
            "descarregar" => Ok(Self::Descarregar),
            "trazer" => Ok(Self::Trazer),
            "indexar" => Ok(Self::Indexar),
            "verificar" => Ok(Self::Verificar),
            "apagar_remoto" => Ok(Self::ApagarRemoto),
            _ => Err(Recusa::erro_interno(format!(
                "tipo de trabalho desconhecido: {s}"
            ))),
        }
    }
}

/// Estado de um trabalho na fila `nuvem_trabalhos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoTrabalhoNuvem {
    Pendente,
    Rodando,
    Concluido,
    Erro,
    Cancelado,
}

impl EstadoTrabalhoNuvem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::Rodando => "rodando",
            Self::Concluido => "concluido",
            Self::Erro => "erro",
            Self::Cancelado => "cancelado",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s {
            "pendente" => Ok(Self::Pendente),
            "rodando" => Ok(Self::Rodando),
            "concluido" => Ok(Self::Concluido),
            "erro" => Ok(Self::Erro),
            "cancelado" => Ok(Self::Cancelado),
            _ => Err(Recusa::erro_interno(format!(
                "estado de trabalho desconhecido: {s}"
            ))),
        }
    }
}

/// Configuração pública (sem segredos) de um destino Cloudflare R2 / S3 compatível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDestinoR2 {
    pub account_id: String,
    pub bucket: String,
    #[serde(default)]
    pub prefixo: String,
    /// Endpoint HTTPS opcional para S3 compatível; vazio usa `https://<account_id>.r2.cloudflarestorage.com`.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "regiao_auto")]
    pub regiao: String,
}

fn regiao_auto() -> String {
    "auto".to_owned()
}

impl ConfigDestinoR2 {
    pub fn endpoint_efetivo(&self) -> String {
        match &self.endpoint {
            Some(ep) if !ep.trim().is_empty() => ep.trim().trim_end_matches('/').to_owned(),
            _ => format!(
                "https://{}.r2.cloudflarestorage.com",
                self.account_id.trim()
            ),
        }
    }
}

/// Modo de autenticação do destino Google Drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoAuthGoogleDrive {
    Oauth2Refresh,
    ServiceAccount,
}

/// Configuração pública (sem segredos) de um destino Google Drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDestinoGoogleDrive {
    pub modo_auth: ModoAuthGoogleDrive,
    /// ID da pasta raiz no Google Drive (ou `"root"` para Meu Drive).
    #[serde(default = "pasta_raiz_drive_padrao")]
    pub pasta_raiz_id: String,
    /// ID do Drive Compartilhado (obrigatório para Service Account sem delegação).
    #[serde(default)]
    pub drive_compartilhado_id: Option<String>,
    #[serde(default)]
    pub prefixo: String,
}

fn pasta_raiz_drive_padrao() -> String {
    "root".to_owned()
}

/// Modo de armazenamento no GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoDestinoGithub {
    RepoArquivos,
    ReleaseAssets,
    GitSync,
}

/// Configuração pública (sem segredos) de um destino GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDestinoGithub {
    pub owner: String,
    pub repo: String,
    #[serde(default = "ramo_main_padrao")]
    pub ramo: String,
    #[serde(default)]
    pub prefixo: String,
    #[serde(default = "modo_github_padrao")]
    pub modo: ModoDestinoGithub,
    /// Tag de release (obrigatória quando `modo == ReleaseAssets`).
    #[serde(default)]
    pub release_tag: Option<String>,
}

fn ramo_main_padrao() -> String {
    "main".to_owned()
}

const fn modo_github_padrao() -> ModoDestinoGithub {
    ModoDestinoGithub::RepoArquivos
}

/// Configuração tipada por provedor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigDestino {
    R2(ConfigDestinoR2),
    GoogleDrive(ConfigDestinoGoogleDrive),
    Github(ConfigDestinoGithub),
}

impl ConfigDestino {
    pub const fn provedor(&self) -> ProvedorNuvem {
        match self {
            Self::R2(_) => ProvedorNuvem::R2,
            Self::GoogleDrive(_) => ProvedorNuvem::GoogleDrive,
            Self::Github(_) => ProvedorNuvem::Github,
        }
    }

    pub fn para_json(&self) -> Result<String, Recusa> {
        let v = match self {
            Self::R2(c) => serde_json::to_string(c),
            Self::GoogleDrive(c) => serde_json::to_string(c),
            Self::Github(c) => serde_json::to_string(c),
        };
        v.map_err(|e| Recusa::erro_interno(format!("serializar config de destino: {e}")))
    }

    pub fn de_json(provedor: ProvedorNuvem, json_str: &str) -> Result<Self, Recusa> {
        let cfg = match provedor {
            ProvedorNuvem::R2 => Self::R2(
                serde_json::from_str::<ConfigDestinoR2>(json_str)
                    .map_err(|e| Recusa::entrada_invalida(format!("config R2 inválida: {e}")))?,
            ),
            ProvedorNuvem::GoogleDrive => Self::GoogleDrive(
                serde_json::from_str::<ConfigDestinoGoogleDrive>(json_str).map_err(|e| {
                    Recusa::entrada_invalida(format!("config Google Drive inválida: {e}"))
                })?,
            ),
            ProvedorNuvem::Github => Self::Github(
                serde_json::from_str::<ConfigDestinoGithub>(json_str).map_err(|e| {
                    Recusa::entrada_invalida(format!("config GitHub inválida: {e}"))
                })?,
            ),
        };
        validar_config_destino(&cfg)?;
        Ok(cfg)
    }

    pub fn prefixo(&self) -> &str {
        match self {
            Self::R2(c) => &c.prefixo,
            Self::GoogleDrive(c) => &c.prefixo,
            Self::Github(c) => &c.prefixo,
        }
    }
}

/// Registro persistido de destino em `nuvem_destinos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinoNuvem {
    pub id: String,
    pub area_id: Option<String>,
    pub nome: String,
    pub provedor: ProvedorNuvem,
    pub config_json: String,
    pub cofre_ref: String,
    pub somente_leitura: bool,
    pub ativo: bool,
    pub ultimo_teste_em: Option<i64>,
    pub ultimo_erro: Option<String>,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl DestinoNuvem {
    /// Visão segura para API HTTP: **nunca** expõe `cofre_ref` nem credenciais.
    pub fn visao_publica(&self) -> Value {
        let config: Value = serde_json::from_str(&self.config_json)
            .unwrap_or_else(|_| Value::Object(Default::default()));
        serde_json::json!({
            "id": self.id,
            "area_id": self.area_id,
            "nome": self.nome,
            "provedor": self.provedor.as_str(),
            "config": config,
            "somente_leitura": self.somente_leitura,
            "ativo": self.ativo,
            "ultimo_teste_em": self.ultimo_teste_em,
            "ultimo_erro": self.ultimo_erro,
            "criado_por": self.criado_por,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
        })
    }

    pub fn config_tipada(&self) -> Result<ConfigDestino, Recusa> {
        ConfigDestino::de_json(self.provedor, &self.config_json)
    }
}

/// Registro persistido de vínculo em `nuvem_vinculos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VinculoNuvem {
    pub id: String,
    pub origem: OrigemVinculo,
    pub area_id: String,
    pub caminho_rel: String,
    pub pasta_pai: String,
    pub drive_arquivo_id: Option<i64>,
    pub drive_versao: Option<i64>,
    pub destino_id: String,
    pub chave_remota: String,
    pub id_remoto: Option<String>,
    pub etag_remoto: Option<String>,
    pub sha256: String,
    pub md5: Option<String>,
    pub tamanho_bytes: u64,
    pub mime_seguro: String,
    pub mtime_ms: i64,
    pub estado_local: EstadoLocalVinculo,
    pub miniatura_chave: Option<String>,
    pub sincronizado_em: i64,
    pub verificado_em: Option<i64>,
    pub ultimo_erro: Option<String>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

/// Metadado compacto de nuvem anexado a cada item de arquivo na árvore da Área ou no Drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeloNuvemArquivo {
    pub vinculo_id: String,
    pub destino_id: String,
    pub destino_nome: String,
    pub provedor: ProvedorNuvem,
    pub estado_local: EstadoLocalVinculo,
    pub chave_remota: String,
    pub tamanho_bytes: u64,
    pub sha256: String,
    pub sincronizado_em: i64,
}

/// Subpasta virtual sintetizada quando todos os filhos de uma pasta estão `somente_nuvem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastaVirtualNuvem {
    pub nome: String,
    pub caminho: String,
    pub itens_nuvem: usize,
    pub bytes_nuvem: u64,
    pub provedores: Vec<ProvedorNuvem>,
}

/// Registro persistido de política em `nuvem_politicas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaNuvem {
    pub id: String,
    pub area_id: String,
    pub origem: OrigemVinculo,
    pub prefixo_caminho: String,
    pub destino_id: String,
    pub modo: ModoPolitica,
    pub dias_inativo: i64,
    pub tamanho_min_bytes: u64,
    pub habilitada: bool,
    pub pausada: bool,
    pub ultima_rodada_em: Option<i64>,
    pub ultimo_erro: Option<String>,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

/// Registro persistido de trabalho em `nuvem_trabalhos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrabalhoNuvem {
    pub id: String,
    pub tipo: TipoTrabalhoNuvem,
    pub area_id: String,
    pub destino_id: String,
    pub origem: OrigemVinculo,
    pub caminho_rel: String,
    pub vinculo_id: Option<String>,
    pub estado: EstadoTrabalhoNuvem,
    pub bytes_total: u64,
    pub bytes_feitos: u64,
    pub arquivos_total: i64,
    pub arquivos_feitos: i64,
    #[serde(default, skip_serializing)]
    pub rodada_token: Option<String>,
    pub heartbeat_em: Option<i64>,
    pub motivo_erro: Option<String>,
    pub pedido_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

/// Resumo de uso na nuvem por área.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResumoUsoNuvem {
    pub total_vinculos: i64,
    pub somente_nuvem_arquivos: i64,
    pub somente_nuvem_bytes: u64,
    pub sincronizados_arquivos: i64,
    pub sincronizados_bytes: u64,
}

// ------------------------------------------------------------ validações puras

/// Valida identificador seguro de destino (`[a-z0-9._-]`, 1..=64).
pub fn validar_id_destino(id: &str) -> Result<String, Recusa> {
    let t = id.trim();
    if t.is_empty() || t.len() > 64 {
        return Err(Recusa::entrada_invalida(
            "id do destino deve ter entre 1 e 64 caracteres.",
        ));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Recusa::entrada_invalida(
            "id do destino aceita apenas letras minúsculas, dígitos, '.', '_' e '-'.",
        ));
    }
    if t.starts_with('.') || t.starts_with('-') || t.contains("..") {
        return Err(Recusa::entrada_invalida(
            "id do destino não pode começar com '.'/'-' nem conter '..'.",
        ));
    }
    Ok(t.to_owned())
}

/// Valida referência ao Cofre (`cofre://...`, `pass://...` ou `op://...`).
pub fn validar_cofre_ref(cofre_ref: &str) -> Result<String, Recusa> {
    let cr = cofre_ref.trim();
    let resto = cr
        .strip_prefix("cofre://")
        .or_else(|| cr.strip_prefix("pass://"))
        .or_else(|| cr.strip_prefix("op://"));
    let Some(r) = resto else {
        return Err(Recusa::entrada_invalida(
            "cofre_ref deve usar prefixo 'cofre://', 'pass://' ou 'op://'.",
        ));
    };
    if r.is_empty() || cr.len() > 256 || cr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Recusa::entrada_invalida("cofre_ref inválida."));
    }
    Ok(cr.to_owned())
}

/// Valida e normaliza caminho relativo seguro (`pasta/arquivo.ext`, sem `/`, `\`, `..`, controle).
pub fn validar_caminho_relativo(caminho: &str, permitir_vazio: bool) -> Result<String, Recusa> {
    let t = caminho.trim();
    if t.is_empty() {
        return if permitir_vazio {
            Ok(String::new())
        } else {
            Err(Recusa::entrada_invalida("caminho relativo obrigatório."))
        };
    }
    if t.len() > 1024
        || t.starts_with('/')
        || t.ends_with('/')
        || t.contains('\\')
        || t.contains("//")
        || t.chars().any(char::is_control)
    {
        return Err(Recusa::entrada_invalida("caminho relativo inválido."));
    }
    for seg in t.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Recusa::entrada_invalida(
                "caminho relativo contém segmento proibido.",
            ));
        }
    }
    Ok(t.to_owned())
}

/// Calcula `pasta_pai` a partir de um `caminho_rel` já validado (`a/b/c.mp4` -> `a/b`; `c.mp4` -> `""`).
pub fn pasta_pai_de(caminho_rel: &str) -> String {
    match caminho_rel.rsplit_once('/') {
        Some((pai, _)) => pai.to_owned(),
        None => String::new(),
    }
}

/// Valida hash SHA-256 hex minúsculo de 64 caracteres.
pub fn validar_sha256_hex(sha: &str) -> Result<String, Recusa> {
    let s = sha.trim().to_ascii_lowercase();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Recusa::entrada_invalida(
            "sha256 deve ter 64 dígitos hexadecimais.",
        ));
    }
    Ok(s)
}

/// Valida hash MD5 hex minúsculo de 32 caracteres.
pub fn validar_md5_hex(md5: &str) -> Result<String, Recusa> {
    let s = md5.trim().to_ascii_lowercase();
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Recusa::entrada_invalida(
            "md5 deve ter 32 dígitos hexadecimais.",
        ));
    }
    Ok(s)
}

/// Valida prefixo opcional de pasta no destino remoto.
pub fn normalizar_prefixo(prefixo: &str) -> Result<String, Recusa> {
    let limpo = prefixo.trim().trim_matches('/');
    if limpo.is_empty() {
        return Ok(String::new());
    }
    validar_caminho_relativo(limpo, false)
}

/// Junta prefixo de destino com caminho relativo produzindo a chave remota.
pub fn montar_chave_remota(prefixo: &str, caminho_rel: &str) -> Result<String, Recusa> {
    let p = normalizar_prefixo(prefixo)?;
    let c = validar_caminho_relativo(caminho_rel, false)?;
    let chave = if p.is_empty() { c } else { format!("{p}/{c}") };
    if chave.len() > 1024 {
        return Err(Recusa::entrada_invalida(
            "chave_remota excede o limite de 1024 caracteres.",
        ));
    }
    Ok(chave)
}

/// Junta prefixo de destino com namespace isolado por origem e `area_id`, impedindo colisões em
/// destinos compartilhados (`area_id IS NULL`):
/// - `OrigemVinculo::Area`: `<prefixo>/areas/<area_id>/<caminho_rel>`
/// - `OrigemVinculo::Drive`: `<prefixo>/drive/<area_id>/<drive_arquivo_id>/<v>/<caminho_rel>`
pub fn montar_chave_remota_vinculo(
    prefixo: &str,
    origem: OrigemVinculo,
    area_id: &str,
    drive_arquivo_id: Option<i64>,
    drive_versao: Option<i64>,
    caminho_rel: &str,
) -> Result<String, Recusa> {
    let area = validar_caminho_relativo(area_id, false)?;
    if area.contains('/') || area.chars().any(char::is_whitespace) {
        return Err(Recusa::entrada_invalida(
            "area_id inválido para chave remota.",
        ));
    }
    let c = validar_caminho_relativo(caminho_rel, false)?;
    let sub = match origem {
        OrigemVinculo::Area => format!("areas/{area}/{c}"),
        OrigemVinculo::Drive => {
            let did = drive_arquivo_id.ok_or_else(|| {
                Recusa::entrada_invalida("drive_arquivo_id obrigatório para chave remota do Drive.")
            })?;
            if did <= 0 {
                return Err(Recusa::entrada_invalida("drive_arquivo_id inválido."));
            }
            let ver = match drive_versao {
                Some(v) if v > 0 => format!("v{v}"),
                Some(_) => return Err(Recusa::entrada_invalida("drive_versao inválida.")),
                None => "atual".to_owned(),
            };
            format!("drive/{area}/{did}/{ver}/{c}")
        }
    };
    montar_chave_remota(prefixo, &sub)
}

/// Remove o prefixo do destino de uma chave remota (usado na indexação de pasta existente).
pub fn retirar_prefixo_remoto(prefixo: &str, chave_remota: &str) -> Option<String> {
    let ch = chave_remota.trim_start_matches('/');
    let p = prefixo.trim().trim_matches('/');
    let rel = if p.is_empty() {
        ch
    } else {
        ch.strip_prefix(&format!("{p}/"))?
    };
    validar_caminho_relativo(rel, false).ok()
}

/// Extrai o `caminho_rel` para `indexar_remoto` respeitando o namespace `<prefixo>/areas/<area_id>/`:
/// - se estiver sob `areas/<area_id>/<rel>`, devolve `Some(rel)`;
/// - se estiver sob `areas/<outra_area>/...` ou `drive/...`, recusa (`None`) para não indexar
///   objetos de outras áreas nem do Drive em destinos compartilhados;
/// - caso contrário (objeto legado sem namespace), devolve `Some(sem_prefixo)`.
pub fn retirar_prefixo_e_namespace_area(
    prefixo: &str,
    area_id: &str,
    chave_remota: &str,
) -> Option<String> {
    let sem_pref = retirar_prefixo_remoto(prefixo, chave_remota)?;
    if sem_pref == "areas" || sem_pref.starts_with("areas/") {
        let resto = sem_pref.strip_prefix("areas/")?;
        let (obj_area, rel) = resto.split_once('/')?;
        if obj_area != area_id {
            return None;
        }
        return validar_caminho_relativo(rel, false).ok();
    }
    if sem_pref == "drive" || sem_pref.starts_with("drive/") {
        return None;
    }
    Some(sem_pref)
}

/// Retorna `true` quando `sha256` é a sentinela de 64 zeros usada por vínculos indexados sem
/// metadado `x-amz-meta-sha256`.
pub fn sha256_eh_sentinela(sha256: &str) -> bool {
    sha256.len() == 64 && sha256.bytes().all(|b| b == b'0')
}

fn normalizar_comp_nfc_lower(seg: &str) -> String {
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(seg);
    nfc.to_lowercase()
}

fn eh_chave_ssh_privada(n: &str) -> bool {
    if n.ends_with(".pub") {
        return false;
    }
    for pref in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        if n == pref {
            return true;
        }
        if let Some(resto) = n.strip_prefix(pref)
            && resto.starts_with(['_', '-', '.'])
        {
            return true;
        }
    }
    false
}

/// Verifica se um caminho cai na política única `PS-A6` (alinhada a `arquivos::classificar_sensivel`,
/// após normalização NFC + minúsculas por componente) ou em `rclone.conf`: nunca pode ser enviado,
/// indexado ou hidratado via nuvem.
pub fn caminho_sensivel_para_nuvem(caminho_rel: &str) -> bool {
    const PASTAS_OU_EXATOS: &[&str] = &[
        ".git",
        ".secrets",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".env",
        ".envrc",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "auth.json",
        "rclone.conf",
    ];
    const EXTENSOES: &[&str] = &[
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cookies",
    ];
    if caminho_rel.is_empty() {
        return false;
    }
    let segs: Vec<String> = caminho_rel
        .split('/')
        .map(normalizar_comp_nfc_lower)
        .collect();
    let mut anterior: Option<&str> = None;
    for s in &segs {
        let n = s.as_str();
        if PASTAS_OU_EXATOS.contains(&n) || EXTENSOES.iter().any(|e| n.ends_with(e)) {
            return true;
        }
        if n == "gcloud" && anterior == Some(".config") {
            return true;
        }
        if n == "settings.local.json" && anterior == Some(".claude") {
            return true;
        }
        if let Some(resto) = n.strip_prefix(".env.")
            && !matches!(resto, "example" | "sample" | "template" | "dist")
        {
            return true;
        }
        if eh_chave_ssh_privada(n) {
            return true;
        }
        if n.ends_with(".json")
            && (n.starts_with("credentials")
                || n.ends_with("-credentials.json")
                || n.starts_with("service-account")
                || n.starts_with("token")
                || n.starts_with("cookies")
                || n.starts_with("storage-state")
                || n.starts_with("storagestate"))
        {
            return true;
        }
        anterior = Some(n);
    }
    false
}

/// Verifica se um caminho cai na política `PS-A7` (alinhada a `arquivos::eh_execucao_automatica`):
/// arquivos/pastas que disparam execução automática em sessão ou commit (`.mcp.json`, `.envrc`,
/// `.codex`, `.husky`, `.githooks`, `.claude/hooks`, `.claude/settings*.json`, `.github/workflows`).
pub fn caminho_execucao_automatica_para_nuvem(caminho_rel: &str) -> bool {
    if caminho_rel.is_empty() {
        return false;
    }
    let segs: Vec<String> = caminho_rel
        .split('/')
        .map(normalizar_comp_nfc_lower)
        .collect();
    let mut anterior: Option<&str> = None;
    for s in &segs {
        if matches!(
            s.as_str(),
            ".mcp.json" | ".envrc" | ".codex" | ".husky" | ".githooks"
        ) {
            return true;
        }
        if anterior == Some(".claude")
            && (s == "hooks" || (s.starts_with("settings") && s.ends_with(".json")))
        {
            return true;
        }
        if anterior == Some(".github") && s == "workflows" {
            return true;
        }
        anterior = Some(s.as_str());
    }
    false
}

/// Valida regras específicas de configuração por provedor (sem segredos, URLs R12).
pub fn validar_config_destino(cfg: &ConfigDestino) -> Result<(), Recusa> {
    match cfg {
        ConfigDestino::R2(c) => {
            let acc = c.account_id.trim();
            if acc.is_empty()
                || acc.len() > 64
                || !acc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(Recusa::entrada_invalida("account_id R2 inválido."));
            }
            let bkt = c.bucket.trim();
            if !(3..=63).contains(&bkt.len())
                || !bkt
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || bkt.starts_with('-')
                || bkt.ends_with('-')
            {
                return Err(Recusa::entrada_invalida(
                    "Nome de bucket R2 inválido (3..63 caracteres [a-z0-9-]).",
                ));
            }
            normalizar_prefixo(&c.prefixo)?;
            let ep = c.endpoint_efetivo();
            let parsed = validar_url_sintaxe(&ep)?;
            if parsed.esquema != nucleo_fundacao::ssrf::EsquemaHttp::Https {
                return Err(Recusa::entrada_invalida("Endpoint R2/S3 exige https://."));
            }
            if c.regiao.trim().is_empty() || c.regiao.len() > 32 {
                return Err(Recusa::entrada_invalida("regiao R2 inválida."));
            }
            Ok(())
        }
        ConfigDestino::GoogleDrive(c) => {
            let raiz = c.pasta_raiz_id.trim();
            if raiz.is_empty()
                || raiz.len() > 128
                || !raiz
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Recusa::entrada_invalida(
                    "pasta_raiz_id do Google Drive inválido.",
                ));
            }
            if let Some(ref sd) = c.drive_compartilhado_id {
                let s = sd.trim();
                if !s.is_empty()
                    && (s.len() > 128
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                {
                    return Err(Recusa::entrada_invalida(
                        "drive_compartilhado_id do Google Drive inválido.",
                    ));
                }
            }
            normalizar_prefixo(&c.prefixo)?;
            Ok(())
        }
        ConfigDestino::Github(c) => {
            let ok_slug = |s: &str| {
                !s.is_empty()
                    && s.len() <= 100
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !s.contains("..")
            };
            if !ok_slug(c.owner.trim()) || !ok_slug(c.repo.trim()) {
                return Err(Recusa::entrada_invalida("owner/repo do GitHub inválido."));
            }
            let ramo = c.ramo.trim();
            if ramo.is_empty()
                || ramo.len() > 128
                || ramo.contains("..")
                || ramo.starts_with('-')
                || ramo.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(Recusa::entrada_invalida("ramo do GitHub inválido."));
            }
            if c.modo == ModoDestinoGithub::ReleaseAssets {
                let tag = c.release_tag.as_deref().map(str::trim).unwrap_or("");
                if tag.is_empty() || tag.len() > 128 || tag.chars().any(char::is_whitespace) {
                    return Err(Recusa::entrada_invalida(
                        "release_tag obrigatória quando modo = release_assets.",
                    ));
                }
            }
            normalizar_prefixo(&c.prefixo)?;
            Ok(())
        }
    }
}

/// Verifica se o arquivo cabe nos limites do destino antes de tentar enviar.
pub fn validar_tamanho_para_destino(
    cfg: &ConfigDestino,
    tamanho_bytes: u64,
    mime_seguro: &str,
) -> Result<(), Recusa> {
    if let ConfigDestino::Github(gh) = cfg {
        match gh.modo {
            ModoDestinoGithub::RepoArquivos | ModoDestinoGithub::GitSync => {
                if tamanho_bytes > MAX_ARQUIVO_GITHUB_REPO_BYTES {
                    return Err(Recusa::entrada_invalida(
                        "Arquivo excede o limite de 100 MiB do GitHub; use um destino Cloudflare R2 ou Google Drive.",
                    ));
                }
                if mime_seguro.starts_with("video/") && tamanho_bytes > 25 * 1024 * 1024 {
                    return Err(Recusa::entrada_invalida(
                        "Vídeos acima de 25 MiB não devem ir para repositório Git no GitHub; use Cloudflare R2 ou Google Drive.",
                    ));
                }
            }
            ModoDestinoGithub::ReleaseAssets => {
                if tamanho_bytes > MAX_ARQUIVO_GITHUB_RELEASE_BYTES {
                    return Err(Recusa::entrada_invalida(
                        "Arquivo excede o limite de 2 GiB de Release Asset do GitHub; use Cloudflare R2 ou Google Drive.",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Sintetiza subpastas virtuais imediatamente abaixo de `pasta_atual` a partir de caminhos de
/// vínculos mais profundos (para pastas inteiras descarregadas continuarem visíveis na árvore).
pub fn sintetizar_pastas_virtuais(
    pasta_atual: &str,
    vinculos_subarvore: &[(String, u64, ProvedorNuvem)],
) -> Vec<PastaVirtualNuvem> {
    let prefixo = if pasta_atual.is_empty() {
        String::new()
    } else {
        format!("{pasta_atual}/")
    };
    let mut mapa: BTreeMap<String, (usize, u64, Vec<ProvedorNuvem>)> = BTreeMap::new();
    for (caminho, tamanho, prov) in vinculos_subarvore {
        let resto = if prefixo.is_empty() {
            caminho.as_str()
        } else {
            let Some(r) = caminho.strip_prefix(&prefixo) else {
                continue;
            };
            r
        };
        let Some((sub, _)) = resto.split_once('/') else {
            continue;
        };
        if sub.is_empty() {
            continue;
        }
        let ent = mapa.entry(sub.to_owned()).or_insert((0, 0, Vec::new()));
        ent.0 += 1;
        ent.1 = ent.1.saturating_add(*tamanho);
        if !ent.2.contains(prov) {
            ent.2.push(*prov);
        }
    }
    mapa.into_iter()
        .map(|(nome, (itens_nuvem, bytes_nuvem, provedores))| {
            let caminho = if pasta_atual.is_empty() {
                nome.clone()
            } else {
                format!("{pasta_atual}/{nome}")
            };
            PastaVirtualNuvem {
                nome,
                caminho,
                itens_nuvem,
                bytes_nuvem,
                provedores,
            }
        })
        .collect()
}

/// Gera identificador opaco seguro (`<prefixo>-<24 hex>`) usando `getrandom`.
pub fn gerar_id_opaco(prefixo: &str) -> Result<String, Recusa> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes)
        .map_err(|e| Recusa::erro_interno(format!("entropia indisponível: {e}")))?;
    Ok(format!("{prefixo}-{}", hex::encode(bytes)))
}

/// Corta uma string de erro com limite de caracteres e sem caracteres de controle.
pub fn sanitizar_erro(msg: &str, segredos: &[&str]) -> String {
    let mut out = msg.to_owned();
    let mut ordenados: Vec<&str> = segredos.iter().copied().filter(|s| s.len() >= 4).collect();
    ordenados.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for s in ordenados {
        if out.contains(s) {
            out = out.replace(s, "***");
        }
    }
    let limpo: String = out
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .take(480)
        .collect();
    limpo.trim().to_owned()
}
