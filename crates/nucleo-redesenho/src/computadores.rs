//! Módulo redesenhado `computadores -> executor` sobre o núcleo Rust (`K07..K10`, `K12`).
//!
//! Substitui a fila em disco `fila/<usuario>/comp-*.json` por chamadas diretas a uma porta
//! tipada [`PortaExecutorNavegador`], mantendo:
//! - cota compartilhada `MAX_LIGADOS` (`1..=8`, padrão `3`) entre computadores de funcionários
//!   e navegadores de site (excluindo `leve`), com reserva concorrente RAII (sem `Mutex`
//!   cruzando `.await`);
//! - `OCIOSO_MIN` (`2..=120`, padrão `10`);
//! - bloqueio `403` para chamadas vindas da ponte (`eh_ponte == true`) em `importar_cookies`
//!   (incluindo `criar_site` com `importar_cookies: true`) e `clip` (`K07`);
//! - ponte bidirecional com `nucleo_navegadores::chrome` (`K09`), populando `dominios` na
//!   primeira importação se estiver vazio;
//! - parada silenciosa de `chrome` + `leve` em `apagar_site` e `resumo` separando `ligados`,
//!   `sites_ligados`, `sites_total` e `ajuda` (`K10`);
//! - `executar_pelo_chat` (`orq_computador`, `K12`) vetando `ajuda` em `leve` (`400`) e
//!   exigindo `conv.funcionario_id` apenas para computadores de funcionários.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::cortar_chars;
use nucleo_fundacao::Recusa;
use nucleo_navegadores::cookies_util::{
    CookieSanitizado, StorageOrigemSanitizado, host_casa_com_dominios, normalizar_lista_dominios,
    normalizar_url_site, parsear_dominios_banco, sanitizar_cookie_entrada,
    sanitizar_storage_entrada, slugificar_site,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

pub const MAX_LIGADOS_MIN: usize = 1;
pub const MAX_LIGADOS_MAX: usize = 8;
pub const MAX_LIGADOS_PADRAO: usize = 3;
pub const OCIOSO_MIN_MIN: i64 = 2;
pub const OCIOSO_MIN_MAX: i64 = 120;
pub const OCIOSO_MIN_PADRAO: i64 = 10;
pub const MAX_SITES_POR_PESSOA: usize = 40;
pub const MAX_COOKIES_TRANSFER: usize = 400;

pub type FutComp<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub fn max_ligados_clamped(valor: Option<usize>) -> usize {
    valor
        .unwrap_or(MAX_LIGADOS_PADRAO)
        .clamp(MAX_LIGADOS_MIN, MAX_LIGADOS_MAX)
}

pub fn ocioso_min_clamped(valor: Option<i64>) -> i64 {
    valor
        .unwrap_or(OCIOSO_MIN_PADRAO)
        .clamp(OCIOSO_MIN_MIN, OCIOSO_MIN_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoNavegador {
    Chrome,
    Leve,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum AlvoNavegador {
    Funcionario {
        email: String,
        funcionario_id: i64,
    },
    Site {
        email: String,
        site_id: i64,
        slug: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoExecutor {
    pub ok: bool,
    pub detalhe: String,
    #[serde(default)]
    pub dados: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessaoChamadorComp {
    pub email: String,
    pub eh_ponte: bool,
}

impl SessaoChamadorComp {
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

    pub fn exigir_tela_com_login(&self, oque: &str) -> Result<(), Recusa> {
        if self.eh_ponte {
            return Err(Recusa::nova(
                403,
                format!(
                    "{oque}: só pela tela do Orquestrador, com login. A ponte do Desktop não faz isso."
                ),
            ));
        }
        Ok(())
    }
}

/// Porta direta para o executor de navegadores do núcleo (Chrome completo e modo `leve`).
pub trait PortaExecutorNavegador: Send + Sync {
    fn iniciar<'a>(
        &'a self,
        alvo: AlvoNavegador,
        modo: ModoNavegador,
        url_inicial: Option<String>,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>>;

    fn parar<'a>(
        &'a self,
        alvo: AlvoNavegador,
        modo: ModoNavegador,
    ) -> FutComp<'a, Result<(), Recusa>>;

    fn executar_acao<'a>(
        &'a self,
        alvo: AlvoNavegador,
        modo: ModoNavegador,
        acao: String,
        params: Value,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>>;

    fn ler_clip<'a>(&'a self, alvo: AlvoNavegador) -> FutComp<'a, Result<String, Recusa>>;

    fn aplicar_cookies<'a>(
        &'a self,
        alvo: AlvoNavegador,
        cookies: Vec<CookieSanitizado>,
        storage: Vec<StorageOrigemSanitizado>,
    ) -> FutComp<'a, Result<usize, Recusa>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigComputadores {
    pub max_ligados: usize,
    pub ocioso_min: i64,
}

impl Default for ConfigComputadores {
    fn default() -> Self {
        Self {
            max_ligados: MAX_LIGADOS_PADRAO,
            ocioso_min: OCIOSO_MIN_PADRAO,
        }
    }
}

impl ConfigComputadores {
    pub fn nova(max_ligados: Option<usize>, ocioso_min: Option<i64>) -> Self {
        Self {
            max_ligados: max_ligados_clamped(max_ligados),
            ocioso_min: ocioso_min_clamped(ocioso_min),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteNavegador {
    pub id: i64,
    pub email: String,
    pub slug: String,
    pub nome: String,
    pub url_inicial: String,
    pub dominios: Vec<String>,
    pub descricao: String,
    pub ligado_em: Option<i64>,
    pub usado_em: Option<i64>,
    pub cookies_importados_em: Option<i64>,
    pub cookies_qtd: i64,
    pub cookies_origem: String,
    pub ajuda_motivo: String,
    pub ajuda_conversa_id: Option<i64>,
    pub ajuda_em: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteParaExtensao {
    pub id: i64,
    pub slug: String,
    pub nome: String,
    pub url_inicial: String,
    pub dominios: Vec<String>,
    pub cookies_qtd: i64,
    pub cookies_importados_em: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoCriarSite {
    pub nome: String,
    #[serde(default)]
    pub url_inicial: String,
    #[serde(default)]
    pub dominios: Vec<String>,
    #[serde(default)]
    pub descricao: String,
    #[serde(default)]
    pub importar_cookies: bool,
    #[serde(default)]
    pub cookies: Vec<Value>,
    #[serde(default)]
    pub storage: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AjudaAbertaItem {
    pub tipo: String,
    pub alvo_id: i64,
    pub rotulo: String,
    pub motivo: String,
    pub conversa_id: Option<i64>,
    pub ajuda_em: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumoComputadores {
    pub max_ligados: usize,
    pub ocioso_min: i64,
    pub ligados: usize,
    pub sites_ligados: usize,
    pub sites_total: usize,
    pub ajuda: Vec<AjudaAbertaItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoChatComputador {
    pub conversa_id: i64,
    pub acao: String,
    #[serde(default = "default_modo_chrome")]
    pub modo: ModoNavegador,
    #[serde(default)]
    pub site_slug: Option<String>,
    #[serde(default)]
    pub motivo_ajuda: Option<String>,
    #[serde(default)]
    pub params: Value,
}

/// Ações do `usar` que mexem na página (clique, digitação, tecla): não se repetem depois de
/// religar o navegador, porque a religada abre a URL inicial numa aba nova.
fn acao_interage_com_pagina(acao: &str) -> bool {
    matches!(acao, "clicar" | "digitar" | "tecla")
}

fn default_modo_chrome() -> ModoNavegador {
    ModoNavegador::Chrome
}

#[derive(Default)]
struct ControleCotaRam {
    /// Reservas de inicialização em voo por `email` (impede corrida sobre `MAX_LIGADOS`).
    em_voo_por_email: HashMap<String, usize>,
}

struct ReservaLigado {
    cota: Arc<Mutex<ControleCotaRam>>,
    email: String,
    ativa: bool,
}

impl Drop for ReservaLigado {
    fn drop(&mut self) {
        if !self.ativa {
            return;
        }
        if let Ok(mut g) = self.cota.lock()
            && let Some(n) = g.em_voo_por_email.get_mut(&self.email)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.em_voo_por_email.remove(&self.email);
            }
        }
    }
}

pub struct ServicoComputadores {
    nucleo: SqlitePool,
    eventos: SqlitePool,
    executor: Arc<dyn PortaExecutorNavegador>,
    config: ConfigComputadores,
    cota: Arc<Mutex<ControleCotaRam>>,
}

impl ServicoComputadores {
    pub fn novo(
        nucleo: SqlitePool,
        eventos: SqlitePool,
        executor: Arc<dyn PortaExecutorNavegador>,
        config: ConfigComputadores,
    ) -> Self {
        Self {
            nucleo,
            eventos,
            executor,
            config: ConfigComputadores::nova(Some(config.max_ligados), Some(config.ocioso_min)),
            cota: Arc::new(Mutex::new(ControleCotaRam::default())),
        }
    }

    pub fn config(&self) -> &ConfigComputadores {
        &self.config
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

    async fn contar_ligados_db(&self, email: &str) -> Result<(usize, usize), Recusa> {
        let row_f = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM computadores WHERE email = ?1 AND ligado_em IS NOT NULL",
        )
        .bind(email)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao contar computadores ligados: {e}")))?;
        let comp_ligados: i64 = row_f.try_get("qtd").unwrap_or(0);

        let row_s = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM navegadores_site WHERE email = ?1 AND ligado_em IS NOT NULL",
        )
        .bind(email)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao contar sites ligados: {e}")))?;
        let sites_ligados: i64 = row_s.try_get("qtd").unwrap_or(0);

        Ok((comp_ligados.max(0) as usize, sites_ligados.max(0) as usize))
    }

    async fn reservar_vaga_ligado(
        &self,
        email: &str,
        ja_ligado: bool,
    ) -> Result<Option<ReservaLigado>, Recusa> {
        if ja_ligado {
            return Ok(None);
        }
        let (comp_lig, site_lig) = self.contar_ligados_db(email).await?;
        let ligados_db = comp_lig.saturating_add(site_lig);

        // Seção crítica curta (sem cruzar .await): reserva 1 vaga de inicialização concorrente.
        let reserva = {
            let mut g = self.cota.lock().map_err(|_| {
                Recusa::nova(500, "Trava interna de cota de navegadores indisponível.")
            })?;
            let em_voo = g.em_voo_por_email.get(email).copied().unwrap_or(0);
            if ligados_db.saturating_add(em_voo) >= self.config.max_ligados {
                return Err(Recusa::nova(
                    409,
                    format!(
                        "Limite de {} navegador(es) ligado(s) simultaneamente atingido (compartilhado entre funcionários e sites). Desligue um antes de ligar outro.",
                        self.config.max_ligados
                    ),
                ));
            }
            *g.em_voo_por_email.entry(email.to_string()).or_insert(0) += 1;
            ReservaLigado {
                cota: Arc::clone(&self.cota),
                email: email.to_string(),
                ativa: true,
            }
        };

        // Reconfere o DB após adquirir a reserva em RAM para fechar corrida com outro commit.
        let (comp_lig2, site_lig2) = self.contar_ligados_db(email).await?;
        let total_atual = comp_lig2.saturating_add(site_lig2);
        let em_voo_atual = self
            .cota
            .lock()
            .map(|g| g.em_voo_por_email.get(email).copied().unwrap_or(0))
            .unwrap_or(1);
        if total_atual.saturating_add(em_voo_atual) > self.config.max_ligados {
            drop(reserva);
            return Err(Recusa::nova(
                409,
                format!(
                    "Limite de {} navegador(es) ligado(s) simultaneamente atingido.",
                    self.config.max_ligados
                ),
            ));
        }

        Ok(Some(reserva))
    }

    /// Liga o computador de um funcionário no modo Chrome (consome `MAX_LIGADOS`) ou `leve`
    /// (não consome `MAX_LIGADOS`).
    pub async fn ligar_funcionario(
        &self,
        email: &str,
        funcionario_id: i64,
        modo: ModoNavegador,
        url_inicial: Option<String>,
        agora_ms: i64,
    ) -> Result<ResultadoExecutor, Recusa> {
        let existente = sqlx::query(
            "SELECT id, ligado_em FROM computadores WHERE email = ?1 AND funcionario_id = ?2 LIMIT 1",
        )
        .bind(email)
        .bind(funcionario_id)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar computador: {e}")))?;

        let ja_ligado = existente
            .as_ref()
            .and_then(|r| r.try_get::<Option<i64>, _>("ligado_em").ok().flatten())
            .is_some();

        let _reserva = if modo == ModoNavegador::Chrome {
            self.reservar_vaga_ligado(email, ja_ligado).await?
        } else {
            None
        };

        let res = self
            .executor
            .iniciar(
                AlvoNavegador::Funcionario {
                    email: email.to_string(),
                    funcionario_id,
                },
                modo,
                url_inicial,
            )
            .await?;

        if modo == ModoNavegador::Chrome {
            sqlx::query(
                "INSERT INTO computadores \
                 (email, funcionario_id, ligado_em, usado_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?3, ?3, ?3) \
                 ON CONFLICT(email, funcionario_id) DO UPDATE SET \
                 ligado_em = COALESCE(computadores.ligado_em, excluded.ligado_em), \
                 usado_em = excluded.usado_em, \
                 atualizado_em = excluded.atualizado_em",
            )
            .bind(email)
            .bind(funcionario_id)
            .bind(agora_ms)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao gravar estado ligado: {e}")))?;
        }
        Ok(res)
    }

    pub async fn desligar_funcionario(
        &self,
        email: &str,
        funcionario_id: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let _ = self
            .executor
            .parar(
                AlvoNavegador::Funcionario {
                    email: email.to_string(),
                    funcionario_id,
                },
                ModoNavegador::Chrome,
            )
            .await;
        let _ = self
            .executor
            .parar(
                AlvoNavegador::Funcionario {
                    email: email.to_string(),
                    funcionario_id,
                },
                ModoNavegador::Leve,
            )
            .await;
        sqlx::query(
            "UPDATE computadores \
             SET ligado_em = NULL, ajuda_motivo = '', ajuda_conversa_id = NULL, ajuda_em = NULL, \
                 atualizado_em = ?1 \
             WHERE email = ?2 AND funcionario_id = ?3",
        )
        .bind(agora_ms)
        .bind(email)
        .bind(funcionario_id)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao desligar computador: {e}")))?;
        Ok(())
    }

    /// `K07`: lê clipboard do navegador de funcionário — bloqueia ponte com `403`.
    pub async fn ler_clip_funcionario(
        &self,
        chamador: &SessaoChamadorComp,
        funcionario_id: i64,
    ) -> Result<String, Recusa> {
        chamador.exigir_tela_com_login("Ler a área de transferência do navegador")?;
        self.executor
            .ler_clip(AlvoNavegador::Funcionario {
                email: chamador.email.clone(),
                funcionario_id,
            })
            .await
    }

    /// `K07`: lê clipboard do navegador de site — bloqueia ponte com `403`.
    pub async fn ler_clip_site(
        &self,
        chamador: &SessaoChamadorComp,
        site_id: i64,
    ) -> Result<String, Recusa> {
        chamador.exigir_tela_com_login("Ler a área de transferência do navegador de site")?;
        let site = self.obter_site_por_id(&chamador.email, site_id).await?;
        self.executor
            .ler_clip(AlvoNavegador::Site {
                email: chamador.email.clone(),
                site_id: site.id,
                slug: site.slug,
            })
            .await
    }

    /// `K07`: cria navegador de site; se `importar_cookies == true`, exige tela com login (`403`).
    pub async fn criar_site(
        &self,
        chamador: &SessaoChamadorComp,
        req: PedidoCriarSite,
        agora_ms: i64,
    ) -> Result<SiteNavegador, Recusa> {
        if req.importar_cookies {
            chamador.exigir_tela_com_login("Importar cookies ao criar navegador de site")?;
        }
        let nome = req.nome.trim();
        if nome.len() < 2 || nome.chars().count() > 80 {
            return Err(Recusa::nova(
                400,
                "Nome do site deve ter entre 2 e 80 caracteres.",
            ));
        }
        let total_row =
            sqlx::query("SELECT COUNT(*) AS qtd FROM navegadores_site WHERE email = ?1")
                .bind(&chamador.email)
                .fetch_one(&self.nucleo)
                .await
                .map_err(|e| Recusa::nova(500, format!("Falha ao contar sites: {e}")))?;
        let qtd: i64 = total_row.try_get("qtd").unwrap_or(0);
        if qtd as usize >= MAX_SITES_POR_PESSOA {
            return Err(Recusa::nova(
                409,
                format!("Limite de {MAX_SITES_POR_PESSOA} navegadores de site atingido."),
            ));
        }

        let url_inicial = normalizar_url_site(&req.url_inicial)
            .ok_or_else(|| Recusa::nova(400, "URL inicial do site inválida."))?;
        let dom_val = Value::Array(req.dominios.into_iter().map(Value::String).collect());
        let dom_res = normalizar_lista_dominios(&dom_val, &url_inicial);
        if !dom_res.ok {
            return Err(Recusa::nova(
                400,
                dom_res
                    .erro
                    .unwrap_or_else(|| "Lista de domínios inválida.".to_string()),
            ));
        }
        let dominios = dom_res.dominios.unwrap_or_default();
        let dominios_json = serde_json::to_string(&dominios)
            .map_err(|e| Recusa::nova(500, format!("Falha ao serializar domínios: {e}")))?;

        let slug_base = slugificar_site(nome);
        let slug = self
            .escolher_slug_unico(&chamador.email, &slug_base)
            .await?;

        let row = sqlx::query(
            "INSERT INTO navegadores_site \
             (email, slug, nome, url_inicial, dominios, descricao, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
             RETURNING id",
        )
        .bind(&chamador.email)
        .bind(&slug)
        .bind(nome)
        .bind(&url_inicial)
        .bind(&dominios_json)
        .bind(cortar_chars(req.descricao.trim(), 400))
        .bind(agora_ms)
        .fetch_one(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao criar navegador de site: {e}")))?;

        let site_id: i64 = row
            .try_get("id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo site.id: {e}")))?;

        if req.importar_cookies && (!req.cookies.is_empty() || !req.storage.is_empty()) {
            self.importar_cookies_site(
                chamador,
                site_id,
                req.cookies,
                req.storage,
                "tela",
                agora_ms,
            )
            .await?;
        }

        self.anotar(
            &chamador.email,
            if chamador.eh_ponte { "desktop" } else { "tela" },
            "site-criar",
            &site_id.to_string(),
            &slug,
            agora_ms,
        )
        .await;
        self.obter_site_por_id(&chamador.email, site_id).await
    }

    async fn escolher_slug_unico(&self, email: &str, base: &str) -> Result<String, Recusa> {
        let rows = sqlx::query("SELECT slug FROM navegadores_site WHERE email = ?1")
            .bind(email)
            .fetch_all(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao checar slugs de sites: {e}")))?;
        let mut usados = BTreeSet::new();
        for r in rows {
            if let Ok(s) = r.try_get::<String, _>("slug") {
                usados.insert(s);
            }
        }
        if !usados.contains(base) {
            return Ok(base.to_string());
        }
        for i in 2..=999 {
            let cand = format!("{}-{i}", cortar_chars(base, 40));
            if !usados.contains(&cand) {
                return Ok(cand);
            }
        }
        Err(Recusa::nova(
            409,
            "Não foi possível gerar slug único para o site.",
        ))
    }

    /// `K07`: importa cookies no navegador de site — bloqueia ponte com `403`.
    pub async fn importar_cookies_site(
        &self,
        chamador: &SessaoChamadorComp,
        site_id: i64,
        cookies: Vec<Value>,
        storage: Vec<Value>,
        origem: &str,
        agora_ms: i64,
    ) -> Result<SiteNavegador, Recusa> {
        chamador.exigir_tela_com_login("Importar cookies no navegador de site")?;
        self.aplicar_cookies_em_site(&chamador.email, site_id, cookies, storage, origem, agora_ms)
            .await
    }

    /// `K07`: importa cookies no computador de funcionário — bloqueia ponte com `403`.
    pub async fn importar_cookies_funcionario(
        &self,
        chamador: &SessaoChamadorComp,
        funcionario_id: i64,
        cookies: Vec<Value>,
        storage: Vec<Value>,
        origem: &str,
        agora_ms: i64,
    ) -> Result<usize, Recusa> {
        chamador.exigir_tela_com_login("Importar cookies no computador do funcionário")?;
        let mut sanitizados = Vec::with_capacity(cookies.len().min(MAX_COOKIES_TRANSFER));
        for c in &cookies {
            if sanitizados.len() >= MAX_COOKIES_TRANSFER {
                break;
            }
            if let Some(s) = sanitizar_cookie_entrada(c) {
                sanitizados.push(s);
            }
        }
        let storage_ok = sanitizar_storage_entrada(&Value::Array(storage));
        let qtd = self
            .executor
            .aplicar_cookies(
                AlvoNavegador::Funcionario {
                    email: chamador.email.clone(),
                    funcionario_id,
                },
                sanitizados,
                storage_ok,
            )
            .await?;

        sqlx::query(
            "INSERT INTO computadores \
             (email, funcionario_id, cookies_importados_em, cookies_qtd, cookies_origem, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?3, ?3) \
             ON CONFLICT(email, funcionario_id) DO UPDATE SET \
             cookies_importados_em = excluded.cookies_importados_em, \
             cookies_qtd = excluded.cookies_qtd, \
             cookies_origem = excluded.cookies_origem, \
             atualizado_em = excluded.atualizado_em",
        )
        .bind(&chamador.email)
        .bind(funcionario_id)
        .bind(agora_ms)
        .bind(qtd as i64)
        .bind(cortar_chars(origem, 64))
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao registrar cookies do funcionário: {e}")))?;
        Ok(qtd)
    }

    /// `K09`: lista navegadores de site da pessoa para a extensão Chrome (`nucleo_navegadores::chrome`).
    pub async fn listar_sites_para_extensao(
        &self,
        email: &str,
    ) -> Result<Vec<SiteParaExtensao>, Recusa> {
        let sites = self.listar_sites(email).await?;
        Ok(sites
            .into_iter()
            .map(|s| SiteParaExtensao {
                id: s.id,
                slug: s.slug,
                nome: s.nome,
                url_inicial: s.url_inicial,
                dominios: s.dominios,
                cookies_qtd: s.cookies_qtd,
                cookies_importados_em: s.cookies_importados_em,
            })
            .collect())
    }

    /// `K09`: recebe cookies enviados pela extensão Chrome para um site da pessoa e popula
    /// `dominios` automaticamente na primeira importação se estiver vazio.
    pub async fn receber_cookies_da_extensao(
        &self,
        email: &str,
        site_id: i64,
        cookies: Vec<Value>,
        storage: Vec<Value>,
        agora_ms: i64,
    ) -> Result<SiteNavegador, Recusa> {
        self.aplicar_cookies_em_site(
            email,
            site_id,
            cookies,
            storage,
            "extensao-chrome",
            agora_ms,
        )
        .await
    }

    async fn aplicar_cookies_em_site(
        &self,
        email: &str,
        site_id: i64,
        cookies: Vec<Value>,
        storage: Vec<Value>,
        origem: &str,
        agora_ms: i64,
    ) -> Result<SiteNavegador, Recusa> {
        let site = self.obter_site_por_id(email, site_id).await?;
        let mut sanitizados = Vec::with_capacity(cookies.len().min(MAX_COOKIES_TRANSFER));
        let mut dominios_detectados = BTreeSet::new();
        for c in &cookies {
            if sanitizados.len() >= MAX_COOKIES_TRANSFER {
                break;
            }
            if let Some(s) = sanitizar_cookie_entrada(c) {
                let dom_limpo = s.domain.trim_start_matches('.').to_ascii_lowercase();
                if !site.dominios.is_empty() && !host_casa_com_dominios(&dom_limpo, &site.dominios)
                {
                    continue;
                }
                if !dom_limpo.is_empty() {
                    dominios_detectados.insert(dom_limpo);
                }
                sanitizados.push(s);
            }
        }
        let mut storage_ok = sanitizar_storage_entrada(&Value::Array(storage));
        if !site.dominios.is_empty() {
            storage_ok.retain(|st| {
                url::Url::parse(&st.origin)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .is_some_and(|h| host_casa_com_dominios(&h, &site.dominios))
            });
        }

        let qtd = self
            .executor
            .aplicar_cookies(
                AlvoNavegador::Site {
                    email: email.to_string(),
                    site_id: site.id,
                    slug: site.slug.clone(),
                },
                sanitizados,
                storage_ok,
            )
            .await?;

        // `K09`: popula `dominios` na 1ª importação se ainda estiver vazio.
        let novos_dominios_json = if site.dominios.is_empty() && !dominios_detectados.is_empty() {
            let lista: Vec<String> = dominios_detectados.into_iter().take(20).collect();
            Some(
                serde_json::to_string(&lista)
                    .map_err(|e| Recusa::nova(500, format!("Erro serializando domínios: {e}")))?,
            )
        } else {
            None
        };

        if let Some(dom_json) = novos_dominios_json {
            sqlx::query(
                "UPDATE navegadores_site \
                 SET dominios = ?1, cookies_importados_em = ?2, cookies_qtd = ?3, \
                     cookies_origem = ?4, atualizado_em = ?2 \
                 WHERE id = ?5 AND email = ?6",
            )
            .bind(dom_json)
            .bind(agora_ms)
            .bind(qtd as i64)
            .bind(cortar_chars(origem, 64))
            .bind(site.id)
            .bind(email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao atualizar cookies do site: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE navegadores_site \
                 SET cookies_importados_em = ?1, cookies_qtd = ?2, cookies_origem = ?3, \
                     atualizado_em = ?1 \
                 WHERE id = ?4 AND email = ?5",
            )
            .bind(agora_ms)
            .bind(qtd as i64)
            .bind(cortar_chars(origem, 64))
            .bind(site.id)
            .bind(email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao atualizar cookies do site: {e}")))?;
        }

        self.obter_site_por_id(email, site.id).await
    }

    /// Liga navegador de site (consome `MAX_LIGADOS` em modo Chrome; não consome em `leve`).
    pub async fn ligar_site(
        &self,
        email: &str,
        site_id: i64,
        modo: ModoNavegador,
        agora_ms: i64,
    ) -> Result<ResultadoExecutor, Recusa> {
        let site = self.obter_site_por_id(email, site_id).await?;
        let _reserva = if modo == ModoNavegador::Chrome {
            self.reservar_vaga_ligado(email, site.ligado_em.is_some())
                .await?
        } else {
            None
        };

        let url = (!site.url_inicial.is_empty()).then_some(site.url_inicial.clone());
        let res = self
            .executor
            .iniciar(
                AlvoNavegador::Site {
                    email: email.to_string(),
                    site_id: site.id,
                    slug: site.slug.clone(),
                },
                modo,
                url,
            )
            .await?;

        if modo == ModoNavegador::Chrome {
            sqlx::query(
                "UPDATE navegadores_site \
                 SET ligado_em = COALESCE(ligado_em, ?1), usado_em = ?1, atualizado_em = ?1 \
                 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms)
            .bind(site.id)
            .bind(email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao marcar site ligado: {e}")))?;
        }
        Ok(res)
    }

    /// Desliga navegador de site (para Chrome + leve sem apagar o cadastro).
    pub async fn desligar_site(
        &self,
        email: &str,
        slug_ou_id: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let chave = slug_ou_id.trim();
        if chave.is_empty() {
            return Err(Recusa::nova(400, "Informe o slug ou id do site."));
        }
        let site = match chave.parse::<i64>() {
            Ok(id) if id > 0 => self.obter_site_por_id(email, id).await?,
            _ => self.obter_site_por_slug(email, chave).await?,
        };
        let alvo = AlvoNavegador::Site {
            email: email.to_string(),
            site_id: site.id,
            slug: site.slug.clone(),
        };
        let _ = self
            .executor
            .parar(alvo.clone(), ModoNavegador::Chrome)
            .await;
        let _ = self.executor.parar(alvo, ModoNavegador::Leve).await;

        sqlx::query(
            "UPDATE navegadores_site \
             SET ligado_em = NULL, ajuda_motivo = '', ajuda_conversa_id = NULL, ajuda_em = NULL, \
                 atualizado_em = ?1 \
             WHERE id = ?2 AND email = ?3",
        )
        .bind(agora_ms)
        .bind(site.id)
        .bind(email)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao desligar navegador de site: {e}")))?;

        self.anotar(
            email,
            "chat",
            "site-desligar",
            &site.id.to_string(),
            &site.slug,
            agora_ms,
        )
        .await;
        Ok(())
    }

    /// `K10`: ao apagar navegador de site, para silenciosamente `chrome` + `leve` antes do DELETE.
    pub async fn apagar_site(
        &self,
        email: &str,
        site_id: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let site = self.obter_site_por_id(email, site_id).await?;
        let alvo = AlvoNavegador::Site {
            email: email.to_string(),
            site_id: site.id,
            slug: site.slug.clone(),
        };
        let _ = self
            .executor
            .parar(alvo.clone(), ModoNavegador::Chrome)
            .await;
        let _ = self.executor.parar(alvo, ModoNavegador::Leve).await;

        sqlx::query("DELETE FROM navegadores_site WHERE id = ?1 AND email = ?2")
            .bind(site.id)
            .bind(email)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao apagar navegador de site: {e}")))?;

        self.anotar(
            email,
            "tela",
            "site-apagar",
            &site.id.to_string(),
            &site.slug,
            agora_ms,
        )
        .await;
        Ok(())
    }

    /// `K12` (`orq_computador`): executa ação via chat respeitando:
    /// - `acao == "ajuda"` é proibido em `ModoNavegador::Leve` (`400`);
    /// - site pode ser usado por qualquer conversa orquestrada da pessoa;
    /// - computador de funcionário exige `conv.funcionario_id` presente.
    pub async fn executar_pelo_chat(
        &self,
        email: &str,
        req: PedidoChatComputador,
        agora_ms: i64,
    ) -> Result<ResultadoExecutor, Recusa> {
        let acao = req.acao.trim().to_ascii_lowercase();
        if acao.is_empty() {
            return Err(Recusa::nova(400, "Informe a ação para o navegador."));
        }
        if acao == "ajuda" && req.modo == ModoNavegador::Leve {
            return Err(Recusa::nova(
                400,
                "O modo leve não tem tela pra pessoa assumir; use o navegador completo (chrome).",
            ));
        }

        let conv_row = sqlx::query(
            "SELECT id, orquestrada, funcionario_id FROM conversas WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(req.conversa_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar conversa: {e}")))?;

        let Some(conv_row) = conv_row else {
            return Err(Recusa::nova(404, "Conversa não encontrada."));
        };
        let orquestrada: i64 = conv_row.try_get("orquestrada").unwrap_or(0);
        if orquestrada == 0 {
            return Err(Recusa::nova(
                403,
                "Apenas conversas orquestradas podem operar o computador.",
            ));
        }
        let conv_func_id: Option<i64> = conv_row.try_get("funcionario_id").ok().flatten();

        if let Some(slug) = req
            .site_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let site = self.obter_site_por_slug(email, slug).await?;
            if acao == "ajuda" {
                let motivo = cortar_chars(
                    req.motivo_ajuda
                        .as_deref()
                        .unwrap_or("Ação manual necessária no navegador."),
                    400,
                );
                sqlx::query(
                    "UPDATE navegadores_site \
                     SET ajuda_motivo = ?1, ajuda_conversa_id = ?2, ajuda_em = ?3, atualizado_em = ?3 \
                     WHERE id = ?4 AND email = ?5",
                )
                .bind(&motivo)
                .bind(req.conversa_id)
                .bind(agora_ms)
                .bind(site.id)
                .bind(email)
                .execute(&self.nucleo)
                .await
                .map_err(|e| Recusa::nova(500, format!("Falha ao registrar ajuda do site: {e}")))?;
                // A pessoa entra pela tela do Navegador interno, no perfil deste site (o mesmo
                // perfil do daemon que o agente usa). O rótulo é o que a tela mostra no seletor.
                let rotulo = match site.nome.trim() {
                    "" => site.slug.clone(),
                    nome => nome.to_owned(),
                };
                return Ok(ResultadoExecutor {
                    ok: true,
                    detalhe: motivo,
                    dados: json!({
                        "site_id": site.id,
                        "slug": site.slug,
                        "ajuda": true,
                        "como_a_pessoa_entra": format!(
                            "No portal: aba nova (+) › Navegador interno › perfil \"Site {rotulo}\" › \
                             Ligar e depois Assumir. Ela resolve na tela e avisa nesta conversa."
                        ),
                    }),
                });
            }

            let alvo_site = AlvoNavegador::Site {
                email: email.to_string(),
                site_id: site.id,
                slug: site.slug.clone(),
            };
            if req.modo == ModoNavegador::Chrome && site.ligado_em.is_none() {
                self.ligar_site(email, site.id, ModoNavegador::Chrome, agora_ms)
                    .await?;
            }
            let res = match self
                .executor
                .executar_acao(
                    alvo_site.clone(),
                    req.modo,
                    acao.clone(),
                    req.params.clone(),
                )
                .await
            {
                Ok(r) => r,
                Err(e)
                    if req.modo == ModoNavegador::Chrome
                        && e.status == 404
                        && !acao_interage_com_pagina(&acao) =>
                {
                    // Se o daemon reiniciou e perdeu o perfil em memória, religa de forma
                    // idempotente antes de repetir a ação (sem duplicar aba no caminho normal).
                    // Clique, digitação e tecla não se repetem sozinhos: a religada abre a URL
                    // inicial e a ação cairia numa página que o agente não leu.
                    self.ligar_site(email, site.id, ModoNavegador::Chrome, agora_ms)
                        .await?;
                    self.executor
                        .executar_acao(alvo_site, req.modo, acao, req.params)
                        .await?
                }
                Err(e) => return Err(e),
            };
            let _ = sqlx::query(
                "UPDATE navegadores_site SET usado_em = ?1, atualizado_em = ?1 \
                 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms)
            .bind(site.id)
            .bind(email)
            .execute(&self.nucleo)
            .await;
            return Ok(res);
        }

        let Some(func_id) = conv_func_id else {
            return Err(Recusa::nova(
                400,
                "Esta conversa não pertence a um funcionário; informe um navegador de site (site_slug) ou use uma conversa de funcionário.",
            ));
        };

        if acao == "ajuda" {
            let motivo = cortar_chars(
                req.motivo_ajuda
                    .as_deref()
                    .unwrap_or("Ação manual necessária no navegador."),
                400,
            );
            sqlx::query(
                "INSERT INTO computadores \
                 (email, funcionario_id, ajuda_motivo, ajuda_conversa_id, ajuda_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5) \
                 ON CONFLICT(email, funcionario_id) DO UPDATE SET \
                 ajuda_motivo = excluded.ajuda_motivo, \
                 ajuda_conversa_id = excluded.ajuda_conversa_id, \
                 ajuda_em = excluded.ajuda_em, \
                 atualizado_em = excluded.atualizado_em",
            )
            .bind(email)
            .bind(func_id)
            .bind(&motivo)
            .bind(req.conversa_id)
            .bind(agora_ms)
            .execute(&self.nucleo)
            .await
            .map_err(|e| Recusa::nova(500, format!("Falha ao registrar ajuda do funcionário: {e}")))?;
            return Ok(ResultadoExecutor {
                ok: true,
                detalhe: motivo,
                dados: json!({ "funcionario_id": func_id, "ajuda": true }),
            });
        }

        if req.modo == ModoNavegador::Chrome {
            self.ligar_funcionario(email, func_id, ModoNavegador::Chrome, None, agora_ms)
                .await?;
        }
        let res = self
            .executor
            .executar_acao(
                AlvoNavegador::Funcionario {
                    email: email.to_string(),
                    funcionario_id: func_id,
                },
                req.modo,
                acao,
                req.params,
            )
            .await?;
        let _ = sqlx::query(
            "UPDATE computadores SET usado_em = ?1, atualizado_em = ?1 \
             WHERE email = ?2 AND funcionario_id = ?3",
        )
        .bind(agora_ms)
        .bind(email)
        .bind(func_id)
        .execute(&self.nucleo)
        .await;
        Ok(res)
    }

    /// `K10`: resumo separando `ligados`, `sites_ligados`, `sites_total` e `ajuda`.
    pub async fn resumo(&self, email: &str) -> Result<ResumoComputadores, Recusa> {
        let (ligados, sites_ligados) = self.contar_ligados_db(email).await?;
        let sites = self.listar_sites(email).await?;
        let sites_total = sites.len();

        let mut ajuda = Vec::new();
        let ajuda_funcs = sqlx::query(
            "SELECT funcionario_id, ajuda_motivo, ajuda_conversa_id, ajuda_em \
             FROM computadores \
             WHERE email = ?1 AND ajuda_em IS NOT NULL \
             ORDER BY ajuda_em DESC",
        )
        .bind(email)
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao listar ajudas de funcionários: {e}")))?;

        for row in ajuda_funcs {
            let fid: i64 = row.try_get("funcionario_id").unwrap_or(0);
            let a_em: i64 = row.try_get("ajuda_em").unwrap_or(0);
            ajuda.push(AjudaAbertaItem {
                tipo: "funcionario".to_string(),
                alvo_id: fid,
                rotulo: format!("funcionario#{fid}"),
                motivo: row.try_get("ajuda_motivo").unwrap_or_default(),
                conversa_id: row.try_get("ajuda_conversa_id").ok().flatten(),
                ajuda_em: a_em,
            });
        }
        for s in &sites {
            if let Some(a_em) = s.ajuda_em {
                ajuda.push(AjudaAbertaItem {
                    tipo: "site".to_string(),
                    alvo_id: s.id,
                    rotulo: s.slug.clone(),
                    motivo: s.ajuda_motivo.clone(),
                    conversa_id: s.ajuda_conversa_id,
                    ajuda_em: a_em,
                });
            }
        }
        ajuda.sort_by_key(|a| std::cmp::Reverse(a.ajuda_em));

        Ok(ResumoComputadores {
            max_ligados: self.config.max_ligados,
            ocioso_min: self.config.ocioso_min,
            ligados,
            sites_ligados,
            sites_total,
            ajuda,
        })
    }

    pub async fn listar_sites(&self, email: &str) -> Result<Vec<SiteNavegador>, Recusa> {
        let rows = sqlx::query(
            "SELECT id, email, slug, nome, url_inicial, dominios, descricao, ligado_em, usado_em, \
                    cookies_importados_em, cookies_qtd, cookies_origem, ajuda_motivo, \
                    ajuda_conversa_id, ajuda_em, criado_em, atualizado_em \
             FROM navegadores_site \
             WHERE email = ?1 \
             ORDER BY atualizado_em DESC, id DESC",
        )
        .bind(email)
        .fetch_all(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao listar navegadores de site: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(mapear_site(&r)?);
        }
        Ok(out)
    }

    pub async fn obter_site_por_id(
        &self,
        email: &str,
        site_id: i64,
    ) -> Result<SiteNavegador, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, slug, nome, url_inicial, dominios, descricao, ligado_em, usado_em, \
                    cookies_importados_em, cookies_qtd, cookies_origem, ajuda_motivo, \
                    ajuda_conversa_id, ajuda_em, criado_em, atualizado_em \
             FROM navegadores_site \
             WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(site_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao buscar navegador de site: {e}")))?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Navegador de site não encontrado."));
        };
        mapear_site(&row)
    }

    pub async fn obter_site_por_slug(
        &self,
        email: &str,
        slug: &str,
    ) -> Result<SiteNavegador, Recusa> {
        let limpo = slug.trim().to_ascii_lowercase();
        let row = sqlx::query(
            "SELECT id, email, slug, nome, url_inicial, dominios, descricao, ligado_em, usado_em, \
                    cookies_importados_em, cookies_qtd, cookies_origem, ajuda_motivo, \
                    ajuda_conversa_id, ajuda_em, criado_em, atualizado_em \
             FROM navegadores_site \
             WHERE slug = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(limpo)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao buscar navegador de site: {e}")))?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Navegador de site não encontrado."));
        };
        mapear_site(&row)
    }
}

fn mapear_site(row: &sqlx::sqlite::SqliteRow) -> Result<SiteNavegador, Recusa> {
    let dom_raw: String = row.try_get("dominios").unwrap_or_default();
    Ok(SiteNavegador {
        id: row
            .try_get("id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo site.id: {e}")))?,
        email: row
            .try_get("email")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo site.email: {e}")))?,
        slug: row
            .try_get("slug")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo site.slug: {e}")))?,
        nome: row
            .try_get("nome")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo site.nome: {e}")))?,
        url_inicial: row.try_get("url_inicial").unwrap_or_default(),
        dominios: parsear_dominios_banco(&dom_raw),
        descricao: row.try_get("descricao").unwrap_or_default(),
        ligado_em: row.try_get("ligado_em").ok().flatten(),
        usado_em: row.try_get("usado_em").ok().flatten(),
        cookies_importados_em: row.try_get("cookies_importados_em").ok().flatten(),
        cookies_qtd: row.try_get("cookies_qtd").unwrap_or(0),
        cookies_origem: row.try_get("cookies_origem").unwrap_or_default(),
        ajuda_motivo: row.try_get("ajuda_motivo").unwrap_or_default(),
        ajuda_conversa_id: row.try_get("ajuda_conversa_id").ok().flatten(),
        ajuda_em: row.try_get("ajuda_em").ok().flatten(),
        criado_em: row.try_get("criado_em").unwrap_or(0),
        atualizado_em: row.try_get("atualizado_em").unwrap_or(0),
    })
}
