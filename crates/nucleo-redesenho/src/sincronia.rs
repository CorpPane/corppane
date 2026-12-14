//! Módulo redesenhado `sincronia -> modo nó` sobre o núcleo Rust (`D24..D25`).
//!
//! Substitui a fila em disco `fila/<usuario>/sync-*.json` por execução direta via
//! [`PortaExecutorSincronia`], preservando integralmente:
//! - normalização segura de `origin_url` GitHub (HTTPS/SSH, anti-flag-injection);
//! - diff puro [`calcular_plano_sincronia`] (produtos, fast-forward seguro, skills pessoais
//!   excluindo as skills gerenciadas pela instalação, lista `ignorados` e
//!   `so_locais_sem_remote`). A lista de skills gerenciadas vem da configuração da
//!   instalação ([`ServicoSincronia::com_skills_gerenciadas`]); o padrão é vazia;
//! - trava granular `D24` em `atualizar_config`: exige `tela_com_login()` **somente** nas
//!   transições `false -> true` de `auth_ia`, `chaves_env`, `skills_pessoais` e
//!   `clonar_produtos_novos`; permite desligar pela ponte; retorna `409` ao ligar `chaves_env`
//!   com `auth_ia == false` ou ao ligar export sem `pub_pc` fixada;
//! - cache de 3 min do retrato da VPS invalidado por `forcar_retrato`, `sync_forcar` em RAM
//!   entregue/consumido no heartbeat (`D25`), e ações web `ignorar`, `designorar`, `clonar_vps`,
//!   `atualizar_vps`, `retrato` e `sincronizar`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::cortar_chars;
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

pub const CACHE_RETRATO_VPS_MS: i64 = 3 * 60_000;
pub const MAX_CLONES_POR_RODADA: usize = 4;
pub const MAX_HISTORICO_SYNC: usize = 40;
pub const MAX_CACHE_RETRATOS_RAM: usize = 512;

pub type FutSync<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginSeguro {
    pub chave: String,
    pub url_https: String,
}

/// Valida e normaliza URL remota GitHub (HTTPS/SSH), bloqueando flag injection (`-...`),
/// espaços, caracteres de controle, traversal (`..`) e hosts fora de `github.com`.
pub fn normalizar_origin_seguro(url: &str) -> Option<OriginSeguro> {
    let crua = url.trim();
    if crua.is_empty()
        || crua.len() > 260
        || crua.starts_with('-')
        || crua.chars().any(|c| c.is_whitespace() || c.is_control())
        || crua.contains("..")
        || crua.contains('?')
        || crua.contains('#')
    {
        return None;
    }

    let caminho = crua
        .strip_prefix("https://github.com/")
        .or_else(|| crua.strip_prefix("HTTPS://github.com/"))
        .or_else(|| crua.strip_prefix("ssh://git@github.com/"))
        .or_else(|| crua.strip_prefix("git@github.com:"))?;

    let sem_barra = caminho.trim_end_matches('/');
    let mut partes = sem_barra.split('/');
    let owner = partes.next()?;
    let repo_raw = partes.next()?;
    if partes.next().is_some() {
        return None;
    }
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if !segmento_github_valido(owner) || !segmento_github_valido(repo) {
        return None;
    }

    Some(OriginSeguro {
        chave: format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        ),
        url_https: format!("https://github.com/{owner}/{repo}.git"),
    })
}

fn segmento_github_valido(s: &str) -> bool {
    if s.is_empty() || s.len() > 100 || s.starts_with('-') || s.starts_with('.') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn validar_slug_produto(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > 80 {
        return false;
    }
    let mut chars = slug.chars();
    let Some(primeiro) = chars.next() else {
        return false;
    };
    if !(primeiro.is_ascii_lowercase() || primeiro.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncConfig {
    #[serde(default = "default_true")]
    pub ativo: bool,
    #[serde(default)]
    pub auth_ia: bool,
    #[serde(default)]
    pub chaves_env: bool,
    #[serde(default)]
    pub skills_pessoais: bool,
    #[serde(default)]
    pub clonar_produtos_novos: bool,
    #[serde(default = "default_true")]
    pub atualizar_repos_ff: bool,
    #[serde(default)]
    pub ignorados: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            ativo: true,
            auth_ia: false,
            chaves_env: false,
            skills_pessoais: false,
            clonar_produtos_novos: false,
            atualizar_repos_ff: true,
            ignorados: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConfigPatch {
    pub ativo: Option<bool>,
    pub auth_ia: Option<bool>,
    pub chaves_env: Option<bool>,
    pub skills_pessoais: Option<bool>,
    pub clonar_produtos_novos: Option<bool>,
    pub atualizar_repos_ff: Option<bool>,
    pub ignorados: Option<Vec<String>>,
}

pub fn ler_sync_config(json_str: &str, auth_sync_col: bool) -> SyncConfig {
    let mut cfg = if json_str.trim().is_empty() {
        SyncConfig::default()
    } else {
        serde_json::from_str::<SyncConfig>(json_str).unwrap_or_default()
    };
    if !auth_sync_col {
        cfg.auth_ia = false;
        cfg.chaves_env = false;
    }
    cfg.ignorados.retain(|s| validar_slug_produto(s));
    cfg.ignorados.sort();
    cfg.ignorados.dedup();
    cfg
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepoRetrato {
    pub slug: String,
    #[serde(default)]
    pub origin_url: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub head_sha: String,
    #[serde(default)]
    pub sujo: bool,
    #[serde(default)]
    pub frente: i64,
    #[serde(default)]
    pub atras: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SkillRetrato {
    pub slug: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub mtime_ms: i64,
    #[serde(default)]
    pub arquivos: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetratoWorkspace {
    #[serde(default)]
    pub lado: String,
    #[serde(default)]
    pub coletado_em: i64,
    #[serde(default)]
    pub raiz: Option<RepoRetrato>,
    #[serde(default)]
    pub produtos: Vec<RepoRetrato>,
    #[serde(default)]
    pub skills: Vec<SkillRetrato>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AcaoSyncRegistro {
    pub em: i64,
    pub lado: String,
    pub acao: String,
    pub alvo: String,
    pub ok: bool,
    pub detalhe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ItemClonarSync {
    pub slug: String,
    pub origin_url: String,
    pub origin_chave: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ItemAtualizarSync {
    pub slug: String,
    pub sha_origem: String,
    pub sha_destino: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ItemSkillSync {
    pub slug: String,
    pub hash_origem: String,
    pub mtime_origem: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResumoPlanoSincronia {
    pub total_vps: usize,
    pub total_pc: usize,
    pub em_comum: usize,
    pub faltam_na_vps: usize,
    pub faltam_no_pc: usize,
    pub atualizar_na_vps: usize,
    pub atualizar_no_pc: usize,
    pub so_locais: usize,
    pub skills_diff: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlanoSincronia {
    pub clonar_na_vps: Vec<ItemClonarSync>,
    pub clonar_no_pc: Vec<ItemClonarSync>,
    pub atualizar_na_vps: Vec<ItemAtualizarSync>,
    pub atualizar_no_pc: Vec<ItemAtualizarSync>,
    pub skills_para_pc: Vec<ItemSkillSync>,
    pub skills_para_vps: Vec<ItemSkillSync>,
    pub so_locais_sem_remote: Vec<String>,
    pub ignorados_aplicados: Vec<String>,
    pub resumo: ResumoPlanoSincronia,
}

/// Diff puro entre o retrato da VPS e o retrato do PC, sem skill gerenciada (lista vazia).
pub fn calcular_plano_sincronia(
    vps: Option<&RetratoWorkspace>,
    pc: Option<&RetratoWorkspace>,
    config: &SyncConfig,
) -> PlanoSincronia {
    calcular_plano_sincronia_com_gerenciadas(vps, pc, config, &[])
}

/// Diff puro entre o retrato da VPS e o retrato do PC. As skills de `skills_gerenciadas`
/// (mantidas pela instalação, não pela pessoa) ficam fora da sincronia de skills pessoais.
pub fn calcular_plano_sincronia_com_gerenciadas(
    vps: Option<&RetratoWorkspace>,
    pc: Option<&RetratoWorkspace>,
    config: &SyncConfig,
    skills_gerenciadas: &[String],
) -> PlanoSincronia {
    let ignorados: HashSet<&str> = config.ignorados.iter().map(String::as_str).collect();
    let mut ignorados_aplicados: BTreeSet<String> = BTreeSet::new();

    let vps_prods: BTreeMap<&str, &RepoRetrato> = vps
        .map(|r| {
            r.produtos
                .iter()
                .filter(|p| {
                    if ignorados.contains(p.slug.as_str()) {
                        ignorados_aplicados.insert(p.slug.clone());
                        false
                    } else {
                        true
                    }
                })
                .map(|p| (p.slug.as_str(), p))
                .collect()
        })
        .unwrap_or_default();

    let pc_prods: BTreeMap<&str, &RepoRetrato> = pc
        .map(|r| {
            r.produtos
                .iter()
                .filter(|p| {
                    if ignorados.contains(p.slug.as_str()) {
                        ignorados_aplicados.insert(p.slug.clone());
                        false
                    } else {
                        true
                    }
                })
                .map(|p| (p.slug.as_str(), p))
                .collect()
        })
        .unwrap_or_default();

    let mut clonar_na_vps = Vec::new();
    let mut clonar_no_pc = Vec::new();
    let mut atualizar_na_vps = Vec::new();
    let mut atualizar_no_pc = Vec::new();
    let mut so_locais_sem_remote = Vec::new();
    let mut em_comum = 0usize;

    // Compara repositório raiz se presente nos dois lados.
    if let (Some(r_vps), Some(r_pc)) = (
        vps.and_then(|v| v.raiz.as_ref()),
        pc.and_then(|p| p.raiz.as_ref()),
    ) {
        comparar_ff(
            "__raiz__",
            r_vps,
            r_pc,
            &mut atualizar_na_vps,
            &mut atualizar_no_pc,
        );
    }

    for (&slug, p_pc) in &pc_prods {
        if let Some(&p_vps) = vps_prods.get(slug) {
            em_comum += 1;
            comparar_ff(
                slug,
                p_vps,
                p_pc,
                &mut atualizar_na_vps,
                &mut atualizar_no_pc,
            );
        } else if let Some(orig) = normalizar_origin_seguro(&p_pc.origin_url) {
            clonar_na_vps.push(ItemClonarSync {
                slug: slug.to_string(),
                origin_url: orig.url_https,
                origin_chave: orig.chave,
            });
        } else {
            so_locais_sem_remote.push(format!("pc:{slug}"));
        }
    }

    for (&slug, p_vps) in &vps_prods {
        if pc_prods.contains_key(slug) {
            continue;
        }
        if let Some(orig) = normalizar_origin_seguro(&p_vps.origin_url) {
            clonar_no_pc.push(ItemClonarSync {
                slug: slug.to_string(),
                origin_url: orig.url_https,
                origin_chave: orig.chave,
            });
        } else {
            so_locais_sem_remote.push(format!("vps:{slug}"));
        }
    }

    let gerenciadas: HashSet<&str> = skills_gerenciadas.iter().map(String::as_str).collect();
    let vps_skills: BTreeMap<&str, &SkillRetrato> = vps
        .map(|r| {
            r.skills
                .iter()
                .filter(|s| !gerenciadas.contains(s.slug.as_str()))
                .map(|s| (s.slug.as_str(), s))
                .collect()
        })
        .unwrap_or_default();
    let pc_skills: BTreeMap<&str, &SkillRetrato> = pc
        .map(|r| {
            r.skills
                .iter()
                .filter(|s| !gerenciadas.contains(s.slug.as_str()))
                .map(|s| (s.slug.as_str(), s))
                .collect()
        })
        .unwrap_or_default();

    let mut skills_para_pc = Vec::new();
    let mut skills_para_vps = Vec::new();

    for (&slug, s_vps) in &vps_skills {
        match pc_skills.get(slug) {
            None => skills_para_pc.push(ItemSkillSync {
                slug: slug.to_string(),
                hash_origem: s_vps.hash.clone(),
                mtime_origem: s_vps.mtime_ms,
            }),
            Some(&s_pc) if s_pc.hash != s_vps.hash && s_vps.mtime_ms > s_pc.mtime_ms => {
                skills_para_pc.push(ItemSkillSync {
                    slug: slug.to_string(),
                    hash_origem: s_vps.hash.clone(),
                    mtime_origem: s_vps.mtime_ms,
                });
            }
            _ => {}
        }
    }

    for (&slug, s_pc) in &pc_skills {
        match vps_skills.get(slug) {
            None => skills_para_vps.push(ItemSkillSync {
                slug: slug.to_string(),
                hash_origem: s_pc.hash.clone(),
                mtime_origem: s_pc.mtime_ms,
            }),
            Some(&s_vps) if s_pc.hash != s_vps.hash && s_pc.mtime_ms > s_vps.mtime_ms => {
                skills_para_vps.push(ItemSkillSync {
                    slug: slug.to_string(),
                    hash_origem: s_pc.hash.clone(),
                    mtime_origem: s_pc.mtime_ms,
                });
            }
            _ => {}
        }
    }

    let resumo = ResumoPlanoSincronia {
        total_vps: vps_prods.len(),
        total_pc: pc_prods.len(),
        em_comum,
        faltam_na_vps: clonar_na_vps.len(),
        faltam_no_pc: clonar_no_pc.len(),
        atualizar_na_vps: atualizar_na_vps.len(),
        atualizar_no_pc: atualizar_no_pc.len(),
        so_locais: so_locais_sem_remote.len(),
        skills_diff: skills_para_pc.len() + skills_para_vps.len(),
    };

    PlanoSincronia {
        clonar_na_vps,
        clonar_no_pc,
        atualizar_na_vps,
        atualizar_no_pc,
        skills_para_pc,
        skills_para_vps,
        so_locais_sem_remote,
        ignorados_aplicados: ignorados_aplicados.into_iter().collect(),
        resumo,
    }
}

fn comparar_ff(
    slug: &str,
    r_vps: &RepoRetrato,
    r_pc: &RepoRetrato,
    atualizar_na_vps: &mut Vec<ItemAtualizarSync>,
    atualizar_no_pc: &mut Vec<ItemAtualizarSync>,
) {
    if r_vps.head_sha.is_empty() || r_pc.head_sha.is_empty() || r_vps.head_sha == r_pc.head_sha {
        return;
    }
    if !r_vps.sujo && r_vps.frente == 0 && r_pc.atras == 0 && r_vps.atras > 0 {
        atualizar_na_vps.push(ItemAtualizarSync {
            slug: slug.to_string(),
            sha_origem: r_pc.head_sha.clone(),
            sha_destino: r_vps.head_sha.clone(),
        });
    } else if !r_pc.sujo && r_pc.frente == 0 && r_vps.atras == 0 && r_pc.atras > 0 {
        atualizar_no_pc.push(ItemAtualizarSync {
            slug: slug.to_string(),
            sha_origem: r_vps.head_sha.clone(),
            sha_destino: r_pc.head_sha.clone(),
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessaoChamadorSync {
    pub email: String,
    pub eh_ponte: bool,
}

impl SessaoChamadorSync {
    pub fn tela_com_login(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            eh_ponte: false,
        }
    }

    pub fn ponte_desktop(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            eh_ponte: true,
        }
    }

    fn exigir_tela_com_login(&self, oque: &str) -> Result<(), Recusa> {
        if self.eh_ponte {
            return Err(Recusa::nova(
                403,
                format!(
                    "{oque}: só pela tela do Orquestrador, com login. O token do Desktop não faz isso."
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoOpSyncVps {
    pub ok: bool,
    pub detalhe: String,
    #[serde(default)]
    pub retrato: Option<RetratoWorkspace>,
}

/// Porta do executor de sincronia no lado VPS (substitui `fila/<usuario>/sync-*.json`).
pub trait PortaExecutorSincronia: Send + Sync {
    fn coletar_retrato_vps<'a>(
        &'a self,
        email: &'a str,
    ) -> FutSync<'a, Result<RetratoWorkspace, Recusa>>;

    fn clonar_produto_vps<'a>(
        &'a self,
        email: &'a str,
        slug: &'a str,
        origin_url: &'a str,
    ) -> FutSync<'a, Result<ResultadoOpSyncVps, Recusa>>;

    fn atualizar_repo_vps<'a>(
        &'a self,
        email: &'a str,
        slug: &'a str,
    ) -> FutSync<'a, Result<ResultadoOpSyncVps, Recusa>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespostaSincronia {
    pub ok: bool,
    pub no_id: i64,
    pub no_slug: String,
    pub no_nome: String,
    pub config: SyncConfig,
    pub ultimo_em: Option<i64>,
    pub estado_vps: Option<RetratoWorkspace>,
    pub estado_pc: Option<RetratoWorkspace>,
    pub plano: PlanoSincronia,
    pub historico: Vec<AcaoSyncRegistro>,
    pub pc_sinalizado: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoAcaoSyncWeb {
    pub acao: String,
    #[serde(default)]
    pub slug: String,
}

#[derive(Default)]
struct RamSincronia {
    /// Cache de retrato da VPS por `no_id` (TTL 3 min, invalidado por `forcar_retrato`).
    retrato_vps_cache: HashMap<i64, RetratoWorkspace>,
    /// Sinal de sincronia forçada entregue e consumido no próximo heartbeat (`D25`).
    sync_forcar: HashSet<i64>,
}

struct LinhaNoSync {
    id: i64,
    email: String,
    slug: String,
    nome: String,
    estado: String,
    auth_sync: bool,
    pub_pc: String,
    sync_config: String,
    sync_estado_vps: String,
    sync_estado_pc: String,
    sync_ultimo_em: Option<i64>,
    sync_historico: String,
}

pub struct ServicoSincronia {
    nucleo: SqlitePool,
    eventos: SqlitePool,
    executor: Arc<dyn PortaExecutorSincronia>,
    ram: Mutex<RamSincronia>,
    /// Skills mantidas pela instalação, fora da sincronia de skills pessoais (padrão: nenhuma).
    skills_gerenciadas: Vec<String>,
}

impl ServicoSincronia {
    pub fn novo(
        nucleo: SqlitePool,
        eventos: SqlitePool,
        executor: Arc<dyn PortaExecutorSincronia>,
    ) -> Self {
        Self {
            nucleo,
            eventos,
            executor,
            ram: Mutex::new(RamSincronia::default()),
            skills_gerenciadas: Vec::new(),
        }
    }

    /// Define as skills gerenciadas pela instalação (configuração, não código): ficam fora
    /// da sincronia de skills pessoais. Nome vazio é descartado; repetido conta uma vez.
    pub fn com_skills_gerenciadas<I, S>(mut self, lista: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut vistas = BTreeSet::new();
        self.skills_gerenciadas = lista
            .into_iter()
            .map(Into::into)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && vistas.insert(s.clone()))
            .collect();
        self
    }

    /// As skills gerenciadas em vigor (na ordem em que foram configuradas).
    pub fn skills_gerenciadas(&self) -> &[String] {
        &self.skills_gerenciadas
    }

    fn travar_ram(&self) -> Result<std::sync::MutexGuard<'_, RamSincronia>, Recusa> {
        self.ram
            .lock()
            .map_err(|_| Recusa::nova(500, "Trava interna de sincronia indisponível."))
    }

    fn inserir_retrato_vps_cache(
        &self,
        no_id: i64,
        mut retrato: RetratoWorkspace,
        agora_ms: i64,
    ) -> Result<RetratoWorkspace, Recusa> {
        retrato.lado = "vps".to_string();
        if retrato.coletado_em <= 0 {
            retrato.coletado_em = agora_ms;
        }
        let mut g = self.travar_ram()?;
        if !g.retrato_vps_cache.contains_key(&no_id) {
            if g.retrato_vps_cache.len() >= MAX_CACHE_RETRATOS_RAM {
                g.retrato_vps_cache
                    .retain(|_, v| agora_ms.saturating_sub(v.coletado_em) < CACHE_RETRATO_VPS_MS);
            }
            while g.retrato_vps_cache.len() >= MAX_CACHE_RETRATOS_RAM {
                let mais_antigo = g
                    .retrato_vps_cache
                    .iter()
                    .min_by_key(|(nid, v)| (v.coletado_em, **nid))
                    .map(|(&nid, _)| nid);
                let Some(nid) = mais_antigo else {
                    break;
                };
                g.retrato_vps_cache.remove(&nid);
            }
        }
        g.retrato_vps_cache.insert(no_id, retrato.clone());
        Ok(retrato)
    }

    /// Tamanho atual do cache RAM de retratos da VPS (verificação de hard-cap).
    pub fn tamanho_cache_retratos(&self) -> usize {
        self.ram
            .lock()
            .map(|g| g.retrato_vps_cache.len())
            .unwrap_or(0)
    }

    /// `D25`: consome a flag `sync_forcar` no heartbeat do nó (entrega 1× e limpa).
    pub fn consumir_sync_forcar(&self, no_id: i64) -> bool {
        self.ram
            .lock()
            .map(|mut g| g.sync_forcar.remove(&no_id))
            .unwrap_or(false)
    }

    pub fn tem_sync_forcar(&self, no_id: i64) -> bool {
        self.ram
            .lock()
            .map(|g| g.sync_forcar.contains(&no_id))
            .unwrap_or(false)
    }

    async fn anotar(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) {
        let _ = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(cortar_chars(detalhe, 400))
        .bind(agora_ms)
        .execute(&self.eventos)
        .await;
    }

    async fn carregar_no(&self, email: &str, no_id: i64) -> Result<LinhaNoSync, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, slug, nome, estado, auth_sync, pub_pc, sync_config, \
                    sync_estado_vps, sync_estado_pc, sync_ultimo_em, sync_historico \
             FROM desktop_nos \
             WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(no_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar nó desktop: {e}")))?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Computador Desktop não encontrado."));
        };
        let auth_int: i64 = row.try_get("auth_sync").unwrap_or(0);
        Ok(LinhaNoSync {
            id: row
                .try_get("id")
                .map_err(|e| Recusa::nova(500, format!("Erro lendo id do nó: {e}")))?,
            email: row.try_get("email").unwrap_or_default(),
            slug: row.try_get("slug").unwrap_or_default(),
            nome: row.try_get("nome").unwrap_or_default(),
            estado: row.try_get("estado").unwrap_or_default(),
            auth_sync: auth_int != 0,
            pub_pc: row.try_get("pub_pc").unwrap_or_default(),
            sync_config: row.try_get("sync_config").unwrap_or_default(),
            sync_estado_vps: row.try_get("sync_estado_vps").unwrap_or_default(),
            sync_estado_pc: row.try_get("sync_estado_pc").unwrap_or_default(),
            sync_ultimo_em: row.try_get("sync_ultimo_em").ok().flatten(),
            sync_historico: row.try_get("sync_historico").unwrap_or_default(),
        })
    }

    fn montar_resposta(&self, no: &LinhaNoSync, pc_sinalizado: bool) -> RespostaSincronia {
        let config = ler_sync_config(&no.sync_config, no.auth_sync);
        let estado_vps = ler_retrato_salvo(&no.sync_estado_vps, "vps");
        let estado_pc = ler_retrato_salvo(&no.sync_estado_pc, "pc");
        let plano = calcular_plano_sincronia_com_gerenciadas(
            estado_vps.as_ref(),
            estado_pc.as_ref(),
            &config,
            &self.skills_gerenciadas,
        );
        let historico = ler_historico_sync(&no.sync_historico);
        RespostaSincronia {
            ok: true,
            no_id: no.id,
            no_slug: no.slug.clone(),
            no_nome: no.nome.clone(),
            config,
            ultimo_em: no.sync_ultimo_em,
            estado_vps,
            estado_pc,
            plano,
            historico,
            pc_sinalizado,
        }
    }

    /// `D24`: atualiza `sincronia/config` com trava granular `tela_com_login()` **somente** nas
    /// transições `false -> true` dos 4 campos sensíveis; `409` se `chaves_env` sem `auth_ia`.
    pub async fn atualizar_config(
        &self,
        chamador: &SessaoChamadorSync,
        no_id: i64,
        patch: SyncConfigPatch,
        agora_ms: i64,
    ) -> Result<RespostaSincronia, Recusa> {
        let no = self.carregar_no(&chamador.email, no_id).await?;
        if no.estado == "revogado" {
            return Err(Recusa::nova(409, "Este computador foi revogado."));
        }
        let atual = ler_sync_config(&no.sync_config, no.auth_sync);

        let liga_auth = patch.auth_ia == Some(true) && !atual.auth_ia;
        let liga_chaves = patch.chaves_env == Some(true) && !atual.chaves_env;
        let liga_skills = patch.skills_pessoais == Some(true) && !atual.skills_pessoais;
        let liga_clonar = patch.clonar_produtos_novos == Some(true) && !atual.clonar_produtos_novos;

        if liga_auth || liga_chaves {
            chamador.exigir_tela_com_login("Ligar o export de chaves")?;
        }
        if liga_skills {
            chamador.exigir_tela_com_login("Ligar sincronização de skills pessoais")?;
        }
        if liga_clonar {
            chamador.exigir_tela_com_login("Ligar clonagem automática de produtos")?;
        }

        let mut novo = SyncConfig {
            ativo: patch.ativo.unwrap_or(atual.ativo),
            auth_ia: patch.auth_ia.unwrap_or(atual.auth_ia),
            chaves_env: patch.chaves_env.unwrap_or(atual.chaves_env),
            skills_pessoais: patch.skills_pessoais.unwrap_or(atual.skills_pessoais),
            clonar_produtos_novos: patch
                .clonar_produtos_novos
                .unwrap_or(atual.clonar_produtos_novos),
            atualizar_repos_ff: patch.atualizar_repos_ff.unwrap_or(atual.atualizar_repos_ff),
            ignorados: patch.ignorados.unwrap_or(atual.ignorados),
        };
        novo.ignorados.retain(|s| validar_slug_produto(s));
        novo.ignorados.sort();
        novo.ignorados.dedup();

        if (liga_auth || liga_chaves) && no.pub_pc.trim().is_empty() {
            return Err(Recusa::nova(
                409,
                "Este computador foi pareado sem chave pública fixa. Atualize o Orquestrador Desktop, use \"Reconectar\" e ligue de novo.",
            ));
        }
        if liga_chaves && !novo.auth_ia {
            return Err(Recusa::nova(
                409,
                "O chaves.env vai junto com as chaves dos agentes: libere antes o export de chaves pra este PC e ligue de novo.",
            ));
        }
        if !novo.auth_ia {
            novo.chaves_env = false;
        }

        let novo_json = serde_json::to_string(&novo)
            .map_err(|e| Recusa::nova(500, format!("Falha ao serializar sync_config: {e}")))?;
        let auth_int: i64 = if novo.auth_ia { 1 } else { 0 };

        if liga_auth || liga_chaves {
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_config = ?1, auth_sync = ?2, auth_consentido_em = ?3, atualizado_em = ?3 \
                 WHERE id = ?4 AND email = ?5",
            )
            .bind(&novo_json)
            .bind(auth_int)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao salvar sync_config: {e}")))?;

            if let Ok(mut g) = self.ram.lock() {
                g.sync_forcar.insert(no.id);
            }
        } else if !novo.auth_ia {
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_config = ?1, auth_sync = 0, auth_consentido_em = NULL, atualizado_em = ?2 \
                 WHERE id = ?3 AND email = ?4",
            )
            .bind(&novo_json)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao salvar sync_config: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_config = ?1, auth_sync = ?2, atualizado_em = ?3 \
                 WHERE id = ?4 AND email = ?5",
            )
            .bind(&novo_json)
            .bind(auth_int)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao salvar sync_config: {e}")))?;
        }

        self.anotar(
            &no.email,
            if chamador.eh_ponte { "desktop" } else { "tela" },
            "desktop-sync-config",
            &no.id.to_string(),
            &format!("{}: ativo={}", no.slug, novo.ativo),
            agora_ms,
        )
        .await;

        let atualizado = self.carregar_no(&no.email, no.id).await?;
        Ok(self.montar_resposta(&atualizado, liga_auth || liga_chaves))
    }

    /// `D25`: atualiza retrato da VPS respeitando cache de 3 min (invalidado por `forcar`).
    pub async fn obter_retrato_vps(
        &self,
        no_id: i64,
        email: &str,
        salvo_no_banco: Option<RetratoWorkspace>,
        forcar: bool,
        agora_ms: i64,
    ) -> Result<Option<RetratoWorkspace>, Recusa> {
        if !forcar {
            let em_ram = self.travar_ram()?.retrato_vps_cache.get(&no_id).cloned();
            if let Some(cached) = em_ram
                && cached.coletado_em > 0
                && agora_ms.saturating_sub(cached.coletado_em) < CACHE_RETRATO_VPS_MS
            {
                return Ok(Some(cached));
            }
            if let Some(salvo) = salvo_no_banco.as_ref()
                && salvo.coletado_em > 0
                && agora_ms.saturating_sub(salvo.coletado_em) < CACHE_RETRATO_VPS_MS
            {
                return Ok(Some(salvo.clone()));
            }
        }

        match self.executor.coletar_retrato_vps(email).await {
            Ok(retrato) => {
                let salvo = self.inserir_retrato_vps_cache(no_id, retrato, agora_ms)?;
                Ok(Some(salvo))
            }
            Err(_) => Ok(salvo_no_banco),
        }
    }

    /// `D25`: executa ações web `ignorar`, `designorar`, `clonar_vps`, `atualizar_vps`,
    /// `retrato` e `sincronizar` (sinalizando `sync_forcar` para o próximo heartbeat).
    pub async fn executar_acao_web(
        &self,
        chamador: &SessaoChamadorSync,
        no_id: i64,
        req: PedidoAcaoSyncWeb,
        agora_ms: i64,
    ) -> Result<RespostaSincronia, Recusa> {
        let email = chamador.email.as_str();
        let no = self.carregar_no(email, no_id).await?;
        if no.estado == "revogado" {
            return Err(Recusa::nova(409, "Este computador foi revogado."));
        }
        let config = ler_sync_config(&no.sync_config, no.auth_sync);
        let historico = ler_historico_sync(&no.sync_historico);
        let estado_vps_salvo = ler_retrato_salvo(&no.sync_estado_vps, "vps");
        let estado_pc = ler_retrato_salvo(&no.sync_estado_pc, "pc");
        let slug = req.slug.trim();

        match req.acao.as_str() {
            "ignorar" | "designorar" => {
                if !validar_slug_produto(slug) {
                    return Err(Recusa::nova(400, "Slug de produto inválido."));
                }
                let mut set: BTreeSet<String> = config.ignorados.into_iter().collect();
                if req.acao == "ignorar" {
                    set.insert(slug.to_string());
                } else {
                    set.remove(slug);
                }
                let novo_cfg = SyncConfig {
                    ignorados: set.into_iter().collect(),
                    ..config
                };
                let cfg_json = serde_json::to_string(&novo_cfg)
                    .map_err(|e| Recusa::nova(500, format!("Erro serializando config: {e}")))?;
                sqlx::query(
                    "UPDATE desktop_nos SET sync_config = ?1, atualizado_em = ?2 \
                     WHERE id = ?3 AND email = ?4",
                )
                .bind(&cfg_json)
                .bind(agora_ms)
                .bind(no.id)
                .bind(&no.email)
                .execute(&self.nucleo)
                .await
                .map_err(|e| Recusa::nova(500, format!("Falha ao atualizar ignorados: {e}")))?;
                let at = self.carregar_no(email, no_id).await?;
                Ok(self.montar_resposta(&at, false))
            }
            "clonar_vps" => {
                chamador.exigir_tela_com_login("Clonar produto na VPS")?;
                if !validar_slug_produto(slug) {
                    return Err(Recusa::nova(400, "Slug de produto inválido."));
                }
                let prod_pc = estado_pc
                    .as_ref()
                    .and_then(|pc| pc.produtos.iter().find(|p| p.slug == slug));
                let Some(norm) = prod_pc.and_then(|p| normalizar_origin_seguro(&p.origin_url))
                else {
                    return Err(Recusa::nova(
                        400,
                        format!("Produto \"{slug}\" não tem URL GitHub válida registrada no PC."),
                    ));
                };

                let r = self
                    .executor
                    .clonar_produto_vps(&no.email, slug, &norm.url_https)
                    .await?;
                let reg = AcaoSyncRegistro {
                    em: agora_ms,
                    lado: "vps".to_string(),
                    acao: "clonar-produto".to_string(),
                    alvo: slug.to_string(),
                    ok: r.ok,
                    detalhe: cortar_chars(
                        if r.detalhe.is_empty() {
                            if r.ok {
                                "Clonado na VPS"
                            } else {
                                "Falha ao clonar"
                            }
                        } else {
                            &r.detalhe
                        },
                        300,
                    ),
                };
                let novo_vps = if r.ok {
                    if let Some(ret) = r.retrato {
                        Some(self.inserir_retrato_vps_cache(no.id, ret, agora_ms)?)
                    } else {
                        self.obter_retrato_vps(no.id, &no.email, estado_vps_salvo, true, agora_ms)
                            .await?
                    }
                } else {
                    estado_vps_salvo
                };
                let hist_novo = acrescentar_historico(historico, vec![reg]);
                self.persistir_estado_sync(&no, novo_vps.as_ref(), &hist_novo, agora_ms)
                    .await?;
                if !r.ok {
                    return Err(Recusa::nova(
                        502,
                        if r.detalhe.is_empty() {
                            "Falha ao clonar produto na VPS.".to_string()
                        } else {
                            r.detalhe
                        },
                    ));
                }
                self.anotar(
                    &no.email,
                    "tela",
                    "desktop-sync-clonar-vps",
                    &no.id.to_string(),
                    &format!("{}: {slug}", no.slug),
                    agora_ms,
                )
                .await;
                let at = self.carregar_no(email, no_id).await?;
                Ok(self.montar_resposta(&at, false))
            }
            "atualizar_vps" => {
                chamador.exigir_tela_com_login("Atualizar repositório na VPS")?;
                if slug != "__raiz__" && !validar_slug_produto(slug) {
                    return Err(Recusa::nova(400, "Slug de repositório inválido."));
                }
                let r = self.executor.atualizar_repo_vps(&no.email, slug).await?;
                let reg = AcaoSyncRegistro {
                    em: agora_ms,
                    lado: "vps".to_string(),
                    acao: "atualizar-repo".to_string(),
                    alvo: slug.to_string(),
                    ok: r.ok,
                    detalhe: cortar_chars(&r.detalhe, 300),
                };
                let novo_vps = self
                    .obter_retrato_vps(no.id, &no.email, estado_vps_salvo, true, agora_ms)
                    .await?;
                let hist_novo = acrescentar_historico(historico, vec![reg]);
                self.persistir_estado_sync(&no, novo_vps.as_ref(), &hist_novo, agora_ms)
                    .await?;
                let at = self.carregar_no(email, no_id).await?;
                Ok(self.montar_resposta(&at, false))
            }
            "retrato" | "sincronizar" => {
                let novo_vps = self
                    .obter_retrato_vps(no.id, &no.email, estado_vps_salvo, true, agora_ms)
                    .await?;
                let sinalizar = req.acao == "sincronizar";
                if sinalizar {
                    self.travar_ram()?.sync_forcar.insert(no.id);
                }
                self.persistir_estado_sync(&no, novo_vps.as_ref(), &historico, agora_ms)
                    .await?;
                let at = self.carregar_no(email, no_id).await?;
                Ok(self.montar_resposta(&at, sinalizar))
            }
            _ => Err(Recusa::nova(400, "Ação de sincronia inválida.")),
        }
    }

    async fn persistir_estado_sync(
        &self,
        no: &LinhaNoSync,
        estado_vps: Option<&RetratoWorkspace>,
        historico: &[AcaoSyncRegistro],
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let hist_json = serde_json::to_string(historico)
            .map_err(|e| Recusa::nova(500, format!("Erro serializando histórico sync: {e}")))?;
        if let Some(vps) = estado_vps {
            let vps_json = serde_json::to_string(vps)
                .map_err(|e| Recusa::nova(500, format!("Erro serializando retrato VPS: {e}")))?;
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_estado_vps = ?1, sync_historico = ?2, sync_ultimo_em = ?3, atualizado_em = ?3 \
                 WHERE id = ?4 AND email = ?5",
            )
            .bind(vps_json)
            .bind(hist_json)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao persistir estado sync: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_historico = ?1, sync_ultimo_em = ?2, atualizado_em = ?2 \
                 WHERE id = ?3 AND email = ?4",
            )
            .bind(hist_json)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao persistir histórico sync: {e}")))?;
        }
        Ok(())
    }

    /// Recebe o retrato enviado pelo PC, aplica cache de 3 min (ou força retrato VPS) e devolve
    /// o plano atualizado.
    pub async fn sincronizar_estado_do_pc(
        &self,
        email: &str,
        no_id: i64,
        mut retrato_pc: RetratoWorkspace,
        forcar_retrato_vps: bool,
        acoes_pc: Vec<AcaoSyncRegistro>,
        agora_ms: i64,
    ) -> Result<RespostaSincronia, Recusa> {
        let no = self.carregar_no(email, no_id).await?;
        if no.estado == "revogado" {
            return Err(Recusa::nova(409, "Este computador foi revogado."));
        }
        retrato_pc.lado = "pc".to_string();
        if retrato_pc.coletado_em <= 0 {
            retrato_pc.coletado_em = agora_ms;
        }
        let salvo_vps = ler_retrato_salvo(&no.sync_estado_vps, "vps");
        let estado_vps = self
            .obter_retrato_vps(no.id, &no.email, salvo_vps, forcar_retrato_vps, agora_ms)
            .await?;

        let historico = acrescentar_historico(ler_historico_sync(&no.sync_historico), acoes_pc);
        let pc_json = serde_json::to_string(&retrato_pc)
            .map_err(|e| Recusa::nova(500, format!("Erro serializando retrato PC: {e}")))?;
        let hist_json = serde_json::to_string(&historico)
            .map_err(|e| Recusa::nova(500, format!("Erro serializando histórico sync: {e}")))?;

        if let Some(vps) = estado_vps.as_ref() {
            let vps_json = serde_json::to_string(vps)
                .map_err(|e| Recusa::nova(500, format!("Erro serializando retrato VPS: {e}")))?;
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_estado_pc = ?1, sync_estado_vps = ?2, sync_historico = ?3, \
                     sync_ultimo_em = ?4, ultimo_visto_em = ?4, atualizado_em = ?4 \
                 WHERE id = ?5 AND email = ?6",
            )
            .bind(pc_json)
            .bind(vps_json)
            .bind(hist_json)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao salvar sincronia do PC: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE desktop_nos \
                 SET sync_estado_pc = ?1, sync_historico = ?2, sync_ultimo_em = ?3, \
                     ultimo_visto_em = ?3, atualizado_em = ?3 \
                 WHERE id = ?4 AND email = ?5",
            )
            .bind(pc_json)
            .bind(hist_json)
            .bind(agora_ms)
            .bind(no.id)
            .bind(&no.email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao salvar retrato do PC: {e}")))?;
        }

        let at = self.carregar_no(email, no_id).await?;
        Ok(self.montar_resposta(&at, false))
    }
}

fn ler_retrato_salvo(json_str: &str, lado: &str) -> Option<RetratoWorkspace> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return None;
    }
    let mut r: RetratoWorkspace = serde_json::from_str(trimmed).ok()?;
    if r.coletado_em == 0 && r.produtos.is_empty() && r.skills.is_empty() && r.raiz.is_none() {
        return None;
    }
    r.lado = lado.to_string();
    Some(r)
}

fn ler_historico_sync(json_str: &str) -> Vec<AcaoSyncRegistro> {
    if json_str.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<AcaoSyncRegistro>>(json_str).unwrap_or_default()
}

fn acrescentar_historico(
    mut atual: Vec<AcaoSyncRegistro>,
    novos: Vec<AcaoSyncRegistro>,
) -> Vec<AcaoSyncRegistro> {
    atual.extend(novos);
    atual.sort_by_key(|a| std::cmp::Reverse(a.em));
    atual.truncate(MAX_HISTORICO_SYNC);
    atual
}
