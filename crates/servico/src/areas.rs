//! Gestão de áreas reais de trabalho (`PS-A1`, `PS-C1`, `PS-G9`, CADERNO-3 §7.1).
//!
//! Fonte única de verdade em SQLite (`nucleo.db` v49: tabelas `areas`, `areas_membros`,
//! `auth_contas`, `pessoas`), semeada de forma idempotente a partir de `servico.toml`,
//! compartilhada entre `/api/v1/areas*`, `PUT /api/v1/sessao-web/area-ativa`,
//! `GET /api/v1/sessao-web/atual`, `/api/v1/sessoes`, `/api/v1/fluxo` e `/api/orq/*`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{host_interno, validar_url_sintaxe};
use nucleo_regras::regras::AreaDefinicao;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::{
    AreaConfig, CORES_AREA, Papel, TipoAtor, caminho_raiz_proibido, componente_trancado,
    normalizar_caminho_area, validar_area_id, validar_caminho_area, validar_cor_area,
};
use crate::nucleo::estado::{agora_ms, sha256_hex};
use crate::seguranca::{Credencial, Identidade};
use crate::{Publico, Srv, travar};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AreaRegistro {
    pub id: String,
    pub nome: String,
    pub descricao: String,
    pub raiz_rel: String,
    pub caminho: String,
    pub grupo_so: String,
    pub cor: String,
    pub politica_acesso: String,
    pub dono_pessoa: Option<String>,
    pub cota_bytes: Option<i64>,
    pub arquivada: bool,
    pub arquivada_em: Option<i64>,
    pub arquivada_por: Option<String>,
    pub etag: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MembroArea {
    pub pessoa: String,
    pub papel_area: String,
    pub adicionado_em: i64,
}

/// Quem é uma conta da casca no domínio N2 (C-B1).
///
/// Casa só por `pessoa_identidades.pessoa_casca` ou `pessoa_identidades.email`
/// exatos (os valores já são gravados em minúsculas). Sem linha, a conta é ela
/// mesma (`email` = a conta). Nunca por `pessoas.usuario` e nunca pela parte do
/// e-mail antes do `@`: `ana@fora.com` não vira a conta `ana`, nem o contrário.
#[derive(Debug, Clone)]
pub struct IdentidadeResolvida {
    pub pessoa_casca: String,
    pub email: String,
    /// Nome no domínio N2 (`pessoas.usuario`): o da linha de `pessoa_identidades`,
    /// ou a própria conta quando ela não tem `@`; vazio quando não há nenhum dos dois.
    pub usuario: String,
    /// `usuario` veio de `pessoa_identidades` (admin ou `--mapear-pessoa`): só aí
    /// ele conta como chave de pertencimento.
    pub usuario_confirmado: bool,
}

impl IdentidadeResolvida {
    /// A conta sem linha em `pessoa_identidades`: ela mesma, sem `usuario` deduzido.
    fn propria(conta: &str) -> Self {
        Self {
            pessoa_casca: conta.to_owned(),
            email: conta.to_owned(),
            usuario: usuario_da_conta(conta),
            usuario_confirmado: false,
        }
    }

    /// Chaves que contam para pertencimento a área (PS-A4): a conta, o e-mail e,
    /// só quando veio de registro, o `usuario`.
    pub fn chaves_normalizadas(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(3);
        let usuario = if self.usuario_confirmado {
            self.usuario.as_str()
        } else {
            ""
        };
        for s in [self.pessoa_casca.as_str(), self.email.as_str(), usuario] {
            let n = s.trim().to_ascii_lowercase();
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
        out
    }

    /// As duas chaves da identidade (conta e e-mail): é por elas que um aviso
    /// `Publico::Pessoa` acha a pessoa. O `usuario` não entra.
    fn chaves_identidade(&self) -> [&str; 2] {
        [self.pessoa_casca.as_str(), self.email.as_str()]
    }

    /// O `usuario` que pode ir para o domínio N2 (`pessoas.usuario`, `PessoaAgenda`):
    /// `None` quando não há nenhum (o domínio guarda o que já tinha).
    pub fn usuario_dominio(&self) -> Option<&str> {
        (!self.usuario.is_empty()).then_some(self.usuario.as_str())
    }
}

/// O `usuario` que uma conta leva ao domínio quando não tem linha em
/// `pessoa_identidades`: a própria conta sem `@`, ou nada (C-B1).
pub fn usuario_da_conta(conta: &str) -> String {
    let c = conta.trim().to_ascii_lowercase();
    if c.contains('@') { String::new() } else { c }
}

/// Uma chave (conta ou e-mail) no cache de identidades.
#[derive(Debug, Clone)]
enum EntradaIdentidade {
    Uma(IdentidadeResolvida),
    /// A chave casa com duas linhas de `pessoa_identidades` (a conta de uma e o
    /// e-mail de outra): ninguém é resolvido por ela (*fail closed*).
    Ambigua,
}

/// Índice do cache: cada linha de `auth_contas` com e-mail real (não `.invalid`) entra pela
/// conta (`pessoa`) e pelo e-mail, junto com `pessoas.usuario` confirmado (`C-B1`).
/// Chave que aponta para duas contas diferentes vira `Ambigua` (*fail closed*).
fn indexar_identidades(
    linhas: Vec<(String, String, String)>,
) -> HashMap<String, EntradaIdentidade> {
    let mut mapa: HashMap<String, EntradaIdentidade> = HashMap::with_capacity(linhas.len() * 2);
    for (pc, em, us) in linhas {
        let (pc, em, us) = (
            normalizar_pessoa(&pc),
            normalizar_pessoa(&em),
            normalizar_pessoa(&us),
        );
        if pc.is_empty() || em.is_empty() || em.ends_with(".invalid") {
            continue;
        }
        let ident = IdentidadeResolvida {
            usuario: if us.is_empty() {
                usuario_da_conta(&pc)
            } else {
                us.clone()
            },
            usuario_confirmado: !us.is_empty(),
            pessoa_casca: pc.clone(),
            email: em.clone(),
        };
        for chave in [pc, em] {
            let ambigua = match mapa.get(&chave) {
                None => false,
                Some(EntradaIdentidade::Uma(outra)) => outra.pessoa_casca != ident.pessoa_casca,
                Some(EntradaIdentidade::Ambigua) => true,
            };
            let valor = if ambigua {
                EntradaIdentidade::Ambigua
            } else {
                EntradaIdentidade::Uma(ident.clone())
            };
            mapa.insert(chave, valor);
        }
    }
    mapa
}

#[derive(Debug, Clone, Serialize)]
pub struct ResumoAreaSessao {
    pub id: String,
    pub nome: String,
    pub cor: String,
    pub arquivada: bool,
    pub pendencias: usize,
    pub somente_leitura: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EstadoAreasSessao {
    pub area_ativa: String,
    pub area_migrada_de: Option<String>,
    pub areas: Vec<ResumoAreaSessao>,
    pub pendencias_outras_areas: usize,
}

#[derive(Debug, Clone, Default)]
struct CacheArea {
    membros: HashSet<String>,
    arquivada: bool,
    caminho: String,
    /// `politica_acesso = 'todos_membros'`: toda conta da empresa (C3-23.1), com ou sem lista.
    aberta_legado: bool,
    /// `politica_acesso = 'somente_admins'`: o filtro síncrono não sabe o papel, então fecha.
    so_admins: bool,
}

pub struct ServicoAreas {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    raiz_areas: Option<PathBuf>,
    area_padrao: String,
    pasta_dados: PathBuf,
    cache_areas: Mutex<HashMap<String, CacheArea>>,
    /// Mapeamentos reais de `auth_contas` + `pessoas.usuario`, pela conta e pelo e-mail (C-B1, C-B9).
    cache_identidades: Mutex<HashMap<String, EntradaIdentidade>>,
    /// Caminhos absolutos de seeds que ficaram fora de `raiz_base()` (compatibilidade com testes/configs).
    caminhos_seed: Mutex<HashMap<String, PathBuf>>,
}

/// A etag nova encadeia a `anterior` (vazia na criação): duas versões seguidas nunca
/// repetem a etag, nem no mesmo milissegundo, e o CAS do `UPDATE` (C-B7) sempre separa.
fn calcular_etag_area(
    anterior: &str,
    id: &str,
    nome: &str,
    descricao: &str,
    cor: &str,
    arquivada: bool,
    t: i64,
) -> String {
    let base = format!("{anterior}|{id}|{nome}|{descricao}|{cor}|{arquivada}|{t}");
    format!("\"{}\"", &sha256_hex(&base)[..24])
}

fn normalizar_pessoa(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn papel_area_valido(s: &str) -> bool {
    matches!(s, "administrador" | "operador" | "somente_leitura")
}

fn validar_relativa_simples(rel: &str) -> Result<PathBuf, ErroApi> {
    let s = rel.trim();
    if s.is_empty() || s.len() > 512 || s.contains('\0') || s.contains('\\') || s.starts_with('/') {
        return Err(ErroApi::invalido("pasta_relativa inválida."));
    }
    let mut pb = PathBuf::new();
    let mut anterior: Option<&str> = None;
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.chars().any(char::is_control) {
            return Err(ErroApi::invalido(
                "pasta_relativa contém segmento inválido.",
            ));
        }
        // C-B6 / PS-A6: pasta oculta ou trancada (`.git`, `.secrets`, `.ssh`, `.env`…)
        // não vira raiz de área: lá dentro a lista do PS-A6 não acharia mais o segmento.
        if componente_trancado(seg, anterior) {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Pasta oculta ou trancada não pode ser raiz de área (PS-A6).",
                false,
            ));
        }
        anterior = Some(seg);
        pb.push(seg);
    }
    Ok(pb)
}

/// C-B6: confere, **antes** de resolver links, cada componente de `candidato` abaixo
/// de `raiz`: nenhum pode ser link simbólico nem deixar de ser pasta. O `canonicalize`
/// depois segue os links e nunca mais os vê; um link que não sai da raiz deixaria criar
/// a área em cima da pasta de outra.
fn conferir_componentes_sem_link(raiz: &Path, candidato: &Path) -> Result<(), ErroApi> {
    let resto = candidato.strip_prefix(raiz).map_err(|_| {
        ErroApi::novo(
            403,
            "acesso.proibido",
            "Pasta fora da raiz de áreas autorizada (PS-A1).",
            false,
        )
    })?;
    let mut atual = raiz.to_path_buf();
    for comp in resto.components() {
        match comp {
            Component::Normal(s) => atual.push(s),
            _ => {
                return Err(ErroApi::invalido(
                    "pasta_relativa contém segmento inválido.",
                ));
            }
        }
        let meta = fs::symlink_metadata(&atual)
            .map_err(|_| ErroApi::invalido("Pasta existente informada não foi encontrada."))?;
        if meta.file_type().is_symlink() {
            return Err(ErroApi::invalido(
                "O caminho da área não pode passar por link simbólico.",
            ));
        }
        if !meta.is_dir() {
            return Err(ErroApi::invalido(
                "O destino de pasta_existente precisa ser um diretório real (não symlink).",
            ));
        }
    }
    Ok(())
}

/// Dois caminhos (já canonicalizados) em que um contém o outro, por componente.
fn aninhados(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn criar_dir_area(caminho: &Path) -> Result<(), ErroApi> {
    if let Ok(meta) = fs::symlink_metadata(caminho) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ErroApi::invalido(
                "Caminho da área já existe e não é um diretório regular.",
            ));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o770)
            .create(caminho)
            .map_err(|e| ErroApi::interno(&format!("criar pasta de área: {e}")))?;
        let _ = fs::set_permissions(caminho, fs::Permissions::from_mode(0o770));
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(caminho)
            .map_err(|e| ErroApi::interno(&format!("criar pasta de área: {e}")))?;
    }
    Ok(())
}

fn mapear_area_row(
    svc: &ServicoAreas,
    row: &sqlx::sqlite::SqliteRow,
) -> Result<AreaRegistro, Recusa> {
    let id: String = row
        .try_get("id")
        .map_err(|e| Recusa::erro_interno(format!("erro lendo areas.id: {e}")))?;
    let raiz_rel: String = row
        .try_get("raiz_rel")
        .map_err(|e| Recusa::erro_interno(format!("erro lendo areas.raiz_rel: {e}")))?;
    let arquivada_i: i64 = row
        .try_get("arquivada")
        .map_err(|e| Recusa::erro_interno(format!("erro lendo areas.arquivada: {e}")))?;
    let caminho = svc.caminho_de_raiz_rel(&id, &raiz_rel);
    Ok(AreaRegistro {
        id,
        nome: row
            .try_get("nome")
            .map_err(|e| Recusa::erro_interno(format!("erro lendo areas.nome: {e}")))?,
        descricao: row.try_get("descricao").unwrap_or_default(),
        raiz_rel,
        caminho,
        grupo_so: row.try_get("grupo_so").unwrap_or_default(),
        cor: row.try_get("cor").unwrap_or_else(|_| "neutro".to_owned()),
        politica_acesso: row
            .try_get("politica_acesso")
            .unwrap_or_else(|_| "lista".to_owned()),
        dono_pessoa: row.try_get("dono_pessoa").ok().flatten(),
        cota_bytes: row.try_get("cota_bytes").ok().flatten(),
        arquivada: arquivada_i != 0,
        arquivada_em: row.try_get("arquivada_em").ok().flatten(),
        arquivada_por: row.try_get("arquivada_por").ok().flatten(),
        etag: row.try_get("etag").unwrap_or_default(),
        criado_em: row.try_get("criado_em").unwrap_or(0),
        atualizado_em: row.try_get("atualizado_em").unwrap_or(0),
    })
}

/// Garante linha em `auth_contas` (`estado = 'convite_pendente'`, `senha_hash = NULL`)
/// antes de gravar `areas_membros`, satisfazendo a FK canônica do CADERNO-3 §7.1 sem nunca
/// permitir login nem ativação automática.
async fn garantir_conta_stub_conn(
    conn: &mut sqlx::SqliteConnection,
    pessoa: &str,
    agora_s: i64,
) -> Result<(), Recusa> {
    let p = normalizar_pessoa(pessoa);
    if p.is_empty() || p.len() > 128 {
        return Err(Recusa::entrada_invalida(
            "Identificador de pessoa inválido.",
        ));
    }
    let ja_existe: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM auth_contas WHERE pessoa = ?1 LIMIT 1")
            .bind(&p)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("verificar auth_contas: {e}")))?;
    if ja_existe.is_some() {
        return Ok(());
    }
    let email_base = if p.len() >= 3 && p.len() <= 254 && p.find('@').is_some_and(|i| i > 0) {
        p.clone()
    } else {
        format!("{p}@local.invalid")
    };
    let email_ocupado: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM auth_contas WHERE lower(email) = lower(?1) LIMIT 1")
            .bind(&email_base)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("verificar email auth_contas: {e}")))?;
    let email = if email_ocupado.is_some() {
        let base: String = p
            .chars()
            .map(|c| if c == '@' { '.' } else { c })
            .take(160)
            .collect();
        format!("{base}.{}.stub@local.invalid", &sha256_hex(&p)[..8])
    } else {
        email_base
    };
    let nome: String = p.chars().take(120).collect();
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
          versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
         VALUES (?1, ?2, ?3, 'usuario', 'completo', 'convite_pendente', 'local', NULL, 1, 1, ?4, ?4, NULL) \
         ON CONFLICT(pessoa) DO NOTHING",
    )
    .bind(&p)
    .bind(&email)
    .bind(&nome)
    .bind(agora_s.max(0))
    .execute(&mut *conn)
    .await
    .map_err(|e| Recusa::erro_interno(format!("criar conta convite_pendente {p}: {e}")))?;
    Ok(())
}

fn mapear_membro_row(r: &sqlx::sqlite::SqliteRow) -> Result<MembroArea, Recusa> {
    Ok(MembroArea {
        pessoa: r
            .try_get("pessoa")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        papel_area: r
            .try_get("papel_area")
            .unwrap_or_else(|_| "operador".to_owned()),
        adicionado_em: r.try_get("adicionado_em").unwrap_or(0),
    })
}

/// R2 M-3 / R3-M1: só a recusa de acesso vira 403 permanente no disparo (saiu da área ou foi
/// rebaixado: 403; área inexistente: 404; área arquivada: 409). O resto (5xx da leitura das
/// áreas e dos membros: `SQLITE_BUSY`, espera no pool) passa como veio, e o agendado volta
/// para a hora dele em vez de ser cancelado.
pub(crate) fn recusa_de_disparo(e: ErroApi) -> Recusa {
    if matches!(e.status, 403 | 404 | 409) {
        Recusa::proibido(format!("Disparo recusado: {}", e.mensagem))
    } else {
        Recusa::nova(e.status, e.mensagem)
    }
}

pub(crate) fn erro_recusa(r: Recusa) -> ErroApi {
    crate::nucleo::recusa_para_erro(r)
}

impl ServicoAreas {
    pub fn novo(
        pool_nucleo: SqlitePool,
        pool_eventos: SqlitePool,
        raiz_areas: Option<PathBuf>,
        area_padrao: String,
        pasta_dados: PathBuf,
    ) -> Self {
        let padrao = if validar_area_id(&area_padrao) {
            area_padrao
        } else {
            "trabalho".to_owned()
        };
        Self {
            pool_nucleo,
            pool_eventos,
            raiz_areas,
            area_padrao: padrao,
            pasta_dados,
            cache_areas: Mutex::new(HashMap::new()),
            cache_identidades: Mutex::new(HashMap::new()),
            caminhos_seed: Mutex::new(HashMap::new()),
        }
    }

    pub fn area_padrao(&self) -> &str {
        &self.area_padrao
    }

    pub fn raiz_base(&self) -> PathBuf {
        self.raiz_areas
            .clone()
            .unwrap_or_else(|| self.pasta_dados.join("areas"))
    }

    fn caminho_de_raiz_rel(&self, id: &str, raiz_rel: &str) -> String {
        if let Some(p) = travar(&self.caminhos_seed).get(id).cloned() {
            return p.to_string_lossy().into_owned();
        }
        normalizar_caminho_area(&self.raiz_base().join(raiz_rel))
            .to_string_lossy()
            .into_owned()
    }

    fn raiz_rel_de_caminho(&self, id: &str, caminho: &Path) -> String {
        let raiz_real = normalizar_caminho_area(&self.raiz_base());
        let cam_real = normalizar_caminho_area(caminho);
        if let Ok(rel) = cam_real.strip_prefix(&raiz_real) {
            let txt = rel.to_string_lossy().replace('\\', "/");
            if !txt.is_empty() && !txt.starts_with('/') && !txt.contains("..") {
                return txt;
            }
        }
        travar(&self.caminhos_seed).insert(id.to_owned(), cam_real);
        id.to_owned()
    }

    /// Seed idempotente na subida a partir de `servico.toml` (PS-A1, CADERNO-3 §7.1).
    /// Se a tabela `areas` continuar vazia, cria a área padrão e vincula `pessoas_iniciais`.
    pub async fn sincronizar_seed(
        &self,
        seeds: &[AreaConfig],
        pessoas_iniciais: &[String],
        agora: i64,
    ) -> Result<(), Recusa> {
        // C-B1: os membros entram pela chave canônica da pessoa, então as identidades
        // (`auth_contas` + `pessoas.usuario`) têm de estar no cache antes do primeiro membro.
        self.recarregar_cache().await?;
        for s in seeds {
            if !validar_area_id(&s.id) || !validar_cor_area(&s.cor) {
                return Err(Recusa::entrada_invalida(format!(
                    "Configuração de área inválida no seed: {}",
                    s.id
                )));
            }
            if let Err(msg) = validar_caminho_area(&s.caminho, &format!("area {}", s.id)) {
                return Err(Recusa::entrada_invalida(msg));
            }
            let caminho = normalizar_caminho_area(&s.caminho);
            // C-B6: uma área não fica dentro de outra, nem contém outra.
            self.conferir_sem_aninhar(&s.id, &caminho).await?;
            let raiz_rel = self.raiz_rel_de_caminho(&s.id, &caminho);
            let grupo_so = "";
            let etag =
                calcular_etag_area("", &s.id, &s.nome, &s.descricao, &s.cor, s.arquivada, agora);
            // C-B6 (R B-2): `ON CONFLICT(id)` só pula a área que já existe. `raiz_rel` repetido
            // (`UNIQUE(raiz_rel)`) vira erro, em vez de sumir calado junto com os membros.
            let res = sqlx::query(
                "INSERT INTO areas \
                 (id, nome, descricao, raiz_rel, grupo_so, cor, politica_acesso, dono_pessoa, cota_bytes, \
                  arquivada, arquivada_em, arquivada_por, etag, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'lista', NULL, NULL, ?7, ?8, NULL, ?9, ?10, ?10) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&s.id)
            .bind(s.nome.trim())
            .bind(s.descricao.trim())
            .bind(&raiz_rel)
            .bind(grupo_so)
            .bind(&s.cor)
            .bind(if s.arquivada { 1i64 } else { 0i64 })
            .bind(if s.arquivada { Some(agora) } else { None })
            .bind(&etag)
            .bind(agora)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::entrada_invalida(format!("seed area {}: {e}", s.id)))?;

            if res.rows_affected() > 0 {
                let lista = if s.membros.iter().any(|m| !m.trim().is_empty()) {
                    &s.membros[..]
                } else {
                    pessoas_iniciais
                };
                self.gravar_membros_seed(&s.id, lista, agora).await?;
            }
        }

        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM areas")
            .fetch_one(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("contar areas: {e}")))?;

        if total == 0 {
            let dir = self.raiz_base().join(&self.area_padrao);
            let _ = criar_dir_area(&dir);
            let raiz_rel = self.raiz_rel_de_caminho(&self.area_padrao, &dir);
            let grupo_so = "";
            let nome = if self.area_padrao == "trabalho" {
                "Trabalho".to_owned()
            } else {
                self.area_padrao.clone()
            };
            let etag = calcular_etag_area("", &self.area_padrao, &nome, "", "azul", false, agora);
            sqlx::query(
                "INSERT INTO areas \
                 (id, nome, descricao, raiz_rel, grupo_so, cor, politica_acesso, dono_pessoa, cota_bytes, \
                  arquivada, arquivada_em, arquivada_por, etag, criado_em, atualizado_em) \
                 VALUES (?1, ?2, '', ?3, ?4, 'azul', 'lista', NULL, NULL, 0, NULL, NULL, ?5, ?6, ?6) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&self.area_padrao)
            .bind(&nome)
            .bind(&raiz_rel)
            .bind(grupo_so)
            .bind(&etag)
            .bind(agora)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("criar area padrão: {e}")))?;

            let _ = sqlx::query(
                "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                 VALUES ('area_padrao_sistema', ?1, ?2) \
                 ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
            )
            .bind(json!(self.area_padrao).to_string())
            .bind(agora / 1000)
            .execute(&self.pool_nucleo)
            .await;

            // C-B1 (G A-03): uma linha por pessoa, pela chave canônica.
            let mut nomes: Vec<String> = pessoas_iniciais.to_vec();
            let emails: Vec<String> = sqlx::query_scalar("SELECT email FROM pessoas")
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(format!("ler pessoas do seed: {e}")))?;
            nomes.extend(emails);
            self.gravar_membros_seed(&self.area_padrao, &nomes, agora)
                .await?;
        } else if seeds.is_empty() {
            // Se a área padrão foi gerada automaticamente pelo sistema e contas novas foram
            // criadas via `servico conta definir`, vincula contas que ainda não estão em nenhuma área.
            let meta_padrao: Option<String> = sqlx::query_scalar(
                "SELECT valor_json FROM servico_meta WHERE chave = 'area_padrao_sistema'",
            )
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler area padrão: {e}")))?;
            let gerada_sistema = meta_padrao
                .and_then(|s| serde_json::from_str::<String>(&s).ok())
                .is_some_and(|a| a == self.area_padrao);
            if gerada_sistema {
                for p in pessoas_iniciais {
                    let norm = normalizar_pessoa(p);
                    if norm.is_empty() {
                        continue;
                    }
                    let mut ja_tem = false;
                    for chave in self.chaves_de_membro(&norm) {
                        let n: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM areas_membros WHERE pessoa = ?1",
                        )
                        .bind(&chave)
                        .fetch_one(&self.pool_nucleo)
                        .await
                        .map_err(|e| Recusa::erro_interno(format!("ler membros: {e}")))?;
                        if n > 0 {
                            ja_tem = true;
                            break;
                        }
                    }
                    if !ja_tem {
                        self.gravar_membros_seed(&self.area_padrao, std::slice::from_ref(p), agora)
                            .await?;
                    }
                }
            }
        }

        self.recarregar_cache().await?;
        Ok(())
    }

    /// Grava os membros de um seed pela chave canônica (C-B1), sem repetir a pessoa.
    async fn gravar_membros_seed(
        &self,
        area_id: &str,
        nomes: &[String],
        agora: i64,
    ) -> Result<(), Recusa> {
        let mut vistos: HashSet<String> = HashSet::new();
        let agora_s = agora / 1000;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| Recusa::erro_interno(format!("conexao seed membro: {e}")))?;
        for n in nomes {
            let norm = normalizar_pessoa(n);
            if norm.is_empty() || norm.len() > 128 || norm.chars().any(char::is_control) {
                continue;
            }
            let chave = self.chave_canonica_membro(&norm);
            if !vistos.insert(chave.clone()) {
                continue;
            }
            garantir_conta_stub_conn(&mut conn, &chave, agora_s).await?;
            sqlx::query(
                "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em, adicionado_por, notificacoes_ativas) \
                 VALUES (?1, ?2, 'operador', ?3, 'sistema', 1) ON CONFLICT(area_id, pessoa) DO NOTHING",
            )
            .bind(area_id)
            .bind(&chave)
            .bind(agora)
            .execute(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("seed membro da area {area_id}: {e}")))?;
        }
        Ok(())
    }

    /// C-B6: recusa a área `id` em `caminho` (já normalizado) se ela contiver outra
    /// área já cadastrada ou ficar dentro dela, comparando por componente depois de
    /// canonicalizar. A própria área (mesmo `id`) não conta.
    async fn conferir_sem_aninhar(&self, id: &str, caminho: &Path) -> Result<(), Recusa> {
        let rows = sqlx::query("SELECT id, raiz_rel FROM areas")
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler caminhos das areas: {e}")))?;
        for r in rows {
            let outro_id: String = r.try_get("id").unwrap_or_default();
            if outro_id == id {
                continue;
            }
            let outro_rel: String = r.try_get("raiz_rel").unwrap_or_default();
            let outro_str = self.caminho_de_raiz_rel(&outro_id, &outro_rel);
            let outro = normalizar_caminho_area(Path::new(&outro_str));
            if aninhados(caminho, &outro) {
                return Err(Recusa::conflito(format!(
                    "A pasta da área {id} fica dentro da área {outro_id} ou a contém (PS-A1)."
                )));
            }
        }
        Ok(())
    }

    /// Semeia `AreaDefinicao` vindo de `ConfigNucleoDominio::areas` (uso em testes e integração direta).
    pub async fn sincronizar_definicoes(
        &self,
        defs: &[AreaDefinicao],
        agora: i64,
    ) -> Result<(), Recusa> {
        self.recarregar_cache().await?;
        for d in defs {
            if !validar_area_id(&d.id) {
                continue;
            }
            let politica_acesso = if d.membros.is_empty() {
                "todos_membros"
            } else {
                "lista"
            };
            let caminho = normalizar_caminho_area(Path::new(&d.caminho));
            let raiz_rel = self.raiz_rel_de_caminho(&d.id, &caminho);
            let grupo_so = "";
            let etag = calcular_etag_area("", &d.id, &d.nome, "", "azul", false, agora);
            let res = sqlx::query(
                "INSERT INTO areas \
                 (id, nome, descricao, raiz_rel, grupo_so, cor, politica_acesso, dono_pessoa, cota_bytes, \
                  arquivada, arquivada_em, arquivada_por, etag, criado_em, atualizado_em) \
                 VALUES (?1, ?2, '', ?3, ?4, 'azul', ?5, NULL, NULL, 0, NULL, NULL, ?6, ?7, ?7) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&d.id)
            .bind(d.nome.trim())
            .bind(&raiz_rel)
            .bind(grupo_so)
            .bind(politica_acesso)
            .bind(&etag)
            .bind(agora)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("seed definicao area {}: {e}", d.id)))?;

            if res.rows_affected() > 0 {
                self.gravar_membros_seed(&d.id, &d.membros, agora).await?;
            }
        }
        self.recarregar_cache().await?;
        Ok(())
    }

    pub async fn recarregar_cache(&self) -> Result<(), Recusa> {
        let areas_rows = sqlx::query("SELECT id, raiz_rel, arquivada, politica_acesso FROM areas")
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("recarregar cache areas: {e}")))?;

        let mut novo_mapa: HashMap<String, CacheArea> = HashMap::with_capacity(areas_rows.len());
        for r in areas_rows {
            let id: String = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let raiz_rel: String = r.try_get("raiz_rel").unwrap_or_default();
            let arq: i64 = r.try_get("arquivada").unwrap_or(0);
            let politica: String = r.try_get("politica_acesso").unwrap_or_default();
            let caminho = self.caminho_de_raiz_rel(&id, &raiz_rel);
            novo_mapa.insert(
                id,
                CacheArea {
                    membros: HashSet::new(),
                    arquivada: arq != 0,
                    caminho,
                    aberta_legado: politica == "todos_membros",
                    so_admins: politica == "somente_admins",
                },
            );
        }

        let memb_rows = sqlx::query("SELECT area_id, pessoa FROM areas_membros")
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("recarregar cache membros: {e}")))?;
        for r in memb_rows {
            let aid: String = r.try_get("area_id").unwrap_or_default();
            let pes: String = r.try_get("pessoa").unwrap_or_default();
            if let Some(c) = novo_mapa.get_mut(&aid) {
                c.membros.insert(normalizar_pessoa(&pes));
            }
        }

        // C-B1: identidades vêm de `auth_contas` (e-mail real, fora `.invalid`) + `pessoas.usuario`
        // confirmado. Erro de leitura derruba a recarga (o cache anterior fica).
        let id_rows = sqlx::query(
            "SELECT c.pessoa, c.email, COALESCE(p.usuario, '') AS usuario \
             FROM auth_contas c \
             LEFT JOIN pessoas p ON lower(p.email) = lower(c.email)",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("recarregar cache identidades: {e}")))?;
        let mut linhas = Vec::with_capacity(id_rows.len());
        for r in id_rows {
            linhas.push((
                r.try_get::<String, _>("pessoa").unwrap_or_default(),
                r.try_get::<String, _>("email").unwrap_or_default(),
                r.try_get::<String, _>("usuario").unwrap_or_default(),
            ));
        }
        let novo_ids = indexar_identidades(linhas);

        *travar(&self.cache_areas) = novo_mapa;
        *travar(&self.cache_identidades) = novo_ids;
        Ok(())
    }

    /// Verificação síncrona em memória usada pelo filtro de eventos SSE (`/api/v1/fluxo`).
    pub fn eh_membro_sync(&self, pessoa: &str, area_id: &str) -> bool {
        let norm = normalizar_pessoa(pessoa);
        let chaves: Vec<String> = {
            let ids = travar(&self.cache_identidades);
            match ids.get(&norm) {
                Some(EntradaIdentidade::Uma(id)) => id.chaves_normalizadas(),
                Some(EntradaIdentidade::Ambigua) => return false,
                None => vec![norm],
            }
        };
        let mapa = travar(&self.cache_areas);
        let Some(area) = mapa.get(area_id) else {
            return false;
        };
        if area.arquivada || area.so_admins {
            return false;
        }
        // C3-23.1: `todos_membros` abre a área para toda conta, esteja ou não na lista.
        if area.aberta_legado {
            return true;
        }
        chaves.iter().any(|k| area.membros.contains(k))
    }

    /// Confere se `pessoa_casca` e `alvo` são a mesma pessoa: iguais, ou a conta e o
    /// e-mail da mesma linha de `pessoa_identidades` (o `usuario` não entra).
    pub fn mesma_pessoa_sync(&self, pessoa_casca: &str, alvo: &str) -> bool {
        let a = normalizar_pessoa(pessoa_casca);
        let b = normalizar_pessoa(alvo);
        if a == b {
            return true;
        }
        let ids = travar(&self.cache_identidades);
        let casa = |de: &str, com: &str| matches!(ids.get(de), Some(EntradaIdentidade::Uma(id)) if id.chaves_identidade().contains(&com));
        casa(&a, &b) || casa(&b, &a)
    }

    /// Caminho da área em cache (para fallback de filtro de sessões por pasta).
    pub fn caminho_area_sync(&self, area_id: &str) -> Option<String> {
        travar(&self.cache_areas)
            .get(area_id)
            .map(|c| c.caminho.clone())
    }

    /// Raízes de todas as áreas cadastradas (inclusive arquivadas): `(id, caminho)`.
    pub fn raizes_sync(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = travar(&self.cache_areas)
            .iter()
            .map(|(id, c)| (id.clone(), c.caminho.clone()))
            .collect();
        v.sort();
        v
    }

    /// C-B3: a área de uma pasta, quando ela fica dentro da raiz de uma área
    /// (comparação por componente, sem resolver link: o caminho é do nó).
    pub fn area_da_pasta_sync(&self, pasta: &str) -> Option<String> {
        let p = Path::new(pasta);
        if !p.is_absolute() {
            return None;
        }
        let p = normalizar_caminho_area(p);
        self.raizes_sync()
            .into_iter()
            .find(|(_, raiz)| !raiz.is_empty() && p.starts_with(Path::new(raiz)))
            .map(|(id, _)| id)
    }

    /// C-B3: a área de uma sessão da casca. O rótulo `area` vale; sessão antiga sem
    /// rótulo fica na área cuja raiz contém a `pasta` e, sem nenhuma, na área padrão,
    /// em vez de sumir das listas.
    pub fn area_da_sessao_sync(&self, s: &Value) -> String {
        if let Some(a) = s
            .get("area")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|x| !x.is_empty())
        {
            return a.to_owned();
        }
        s.get("pasta")
            .and_then(Value::as_str)
            .and_then(|p| self.area_da_pasta_sync(p))
            .unwrap_or_else(|| self.area_padrao.clone())
    }

    /// Raízes alternativas de cada área em nós ligados (`nos_areas.raiz_no`), deduplicadas e
    /// ordenadas. Falha de leitura (ex.: banco mínimo sem tabela `nos_areas`) cai em mapa vazio.
    pub async fn listar_raizes_nos_por_area(&self) -> HashMap<String, Vec<String>> {
        let Ok(rows) = sqlx::query(
            "SELECT area_id, raiz_no FROM nos_areas ORDER BY area_id ASC, raiz_no ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        else {
            return HashMap::new();
        };
        let mut por_area: HashMap<String, BTreeSet<String>> = HashMap::new();
        for r in rows {
            let area_id: String = r.try_get("area_id").unwrap_or_default();
            let raiz_raw: String = r.try_get("raiz_no").unwrap_or_default();
            let raiz = raiz_raw.trim().trim_end_matches('/');
            if !area_id.is_empty() && !raiz.is_empty() {
                por_area
                    .entry(area_id)
                    .or_default()
                    .insert(raiz.to_owned());
            }
        }
        por_area
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect()
    }

    /// Raízes alternativas de uma área específica em nós ligados (`nos_areas.raiz_no`).
    pub async fn listar_raizes_nos_da_area(&self, area_id: &str) -> Vec<String> {
        let Ok(rows) = sqlx::query(
            "SELECT raiz_no FROM nos_areas WHERE area_id = ?1 ORDER BY raiz_no ASC",
        )
        .bind(area_id)
        .fetch_all(&self.pool_nucleo)
        .await
        else {
            return Vec::new();
        };
        let mut set = BTreeSet::new();
        for r in rows {
            let raiz_raw: String = r.try_get("raiz_no").unwrap_or_default();
            let raiz = raiz_raw.trim().trim_end_matches('/');
            if !raiz.is_empty() {
                set.insert(raiz.to_owned());
            }
        }
        set.into_iter().collect()
    }

    /// Conta permissões ACP pendentes de `pessoa` agrupadas por área, via consulta SQL direta
    /// sobre `servico_permissoes JOIN servico_sessoes` (sem carregar `dados_json` de todas as
    /// sessões em memória).
    pub async fn permissoes_acp_pendentes_por_area(
        &self,
        pool_nucleo: &SqlitePool,
        pessoa: &str,
    ) -> Result<HashMap<String, usize>, String> {
        let rows = sqlx::query(
            "SELECT s.area_id, COALESCE(json_extract(s.dados_json, '$.pasta'), '') AS pasta \
               FROM servico_permissoes p \
               JOIN servico_sessoes s ON s.sessao_id = p.sessao_id \
              WHERE s.dono_sessao = ?1 \
                AND json_extract(p.dados_json, '$.pendente') = 1",
        )
        .bind(pessoa)
        .fetch_all(pool_nucleo)
        .await
        .map_err(|e| format!("contar permissoes pendentes por area: {e}"))?;
        let mut por_area: HashMap<String, usize> = HashMap::new();
        for r in rows {
            let area_col: String = r.try_get("area_id").unwrap_or_default();
            let area_trim = area_col.trim();
            let area = if !area_trim.is_empty() {
                area_trim.to_owned()
            } else {
                let pasta: String = r.try_get("pasta").unwrap_or_default();
                self.area_da_pasta_sync(&pasta)
                    .unwrap_or_else(|| self.area_padrao.clone())
            };
            *por_area.entry(area).or_insert(0) += 1;
        }
        Ok(por_area)
    }

    /// C-B1: quem é a conta (só pelo cache de `pessoa_identidades`, sem SQL por pedido).
    /// Chave ambígua recusa (*fail closed*), sem `LIMIT 1`.
    pub fn resolver_identidade_sync(
        &self,
        pessoa_casca: &str,
    ) -> Result<IdentidadeResolvida, Recusa> {
        let norm = normalizar_pessoa(pessoa_casca);
        if norm.is_empty() {
            return Err(Recusa::nao_autenticado("Identidade vazia."));
        }
        match travar(&self.cache_identidades).get(&norm) {
            Some(EntradaIdentidade::Uma(id)) => Ok(id.clone()),
            Some(EntradaIdentidade::Ambigua) => Err(Recusa::proibido(
                "Esta conta casa com mais de uma pessoa no mapeamento de identidades; \
                 o administrador precisa corrigir antes do acesso.",
            )),
            None => Ok(IdentidadeResolvida::propria(&norm)),
        }
    }

    /// Reconcilia `Conta.pessoa` (ex.: `leo`) com `pessoas.email` (ex.: `leo@exemplo.com`).
    pub async fn resolver_identidade(
        &self,
        pessoa_casca: &str,
    ) -> Result<IdentidadeResolvida, Recusa> {
        self.resolver_identidade_sync(pessoa_casca)
    }

    /// C-B1: a chave gravada em `areas_membros` para um nome de membro: a conta da
    /// casca quando o nome é a conta ou o e-mail de uma linha de `pessoa_identidades`;
    /// senão o próprio nome. Assim a mesma pessoa nunca ocupa duas linhas.
    pub fn chave_canonica_membro(&self, nome: &str) -> String {
        let norm = normalizar_pessoa(nome);
        match travar(&self.cache_identidades).get(&norm) {
            Some(EntradaIdentidade::Uma(id)) => id.pessoa_casca.clone(),
            _ => norm,
        }
    }

    /// Todos os nomes pelos quais o membro `nome` dá acesso (conta, e-mail e o
    /// `usuario` registrado). Quem sai de uma área leva todos eles junto.
    pub fn chaves_de_membro(&self, nome: &str) -> Vec<String> {
        let norm = normalizar_pessoa(nome);
        match travar(&self.cache_identidades).get(&norm) {
            Some(EntradaIdentidade::Uma(id)) => {
                let mut v = id.chaves_normalizadas();
                if !v.contains(&norm) {
                    v.push(norm);
                }
                v
            }
            _ => vec![norm],
        }
    }

    /// C-B2: disparo de fundo (rotina, agendado, gatilho, webhook) em nome de `email`
    /// na área `area_id`: a área existe, não está arquivada e o dono ainda é membro
    /// com escrita. Erro como `Recusa`, para sair pelo mesmo caminho do domínio.
    pub async fn autorizar_disparo(&self, email: &str, area_id: &str) -> Result<(), Recusa> {
        let ator = Ator {
            pessoa: email.to_owned(),
            nome: email.to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Servico,
            escopos: Vec::new(),
        };
        self.autorizar_ativa(&ator, area_id, true)
            .await
            .map(|_| ())
            .map_err(recusa_de_disparo)
    }

    pub async fn registrar_identidade(
        &self,
        pessoa_casca: &str,
        email: &str,
        usuario: Option<&str>,
        agora: i64,
    ) -> Result<(), Recusa> {
        let pc = normalizar_pessoa(pessoa_casca);
        let em = normalizar_pessoa(email);
        if pc.is_empty() || em.is_empty() {
            return Err(Recusa::entrada_invalida(
                "pessoa_casca e email obrigatórios.",
            ));
        }
        if em.len() < 3 || em.len() > 254 || !em.find('@').is_some_and(|i| i > 0) {
            return Err(Recusa::entrada_invalida(
                "email precisa ter formato válido com '@'.",
            ));
        }
        // Sem `usuario` explícito, a própria conta (sem `@`), nunca o começo do e-mail (C-B1).
        let us = usuario
            .map(normalizar_pessoa)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| usuario_da_conta(&pc));
        let agora_s = if agora > 10_000_000_000 {
            agora / 1000
        } else {
            agora.max(1)
        };
        let nome: String = pc.chars().take(120).collect();
        // `UNIQUE(email)` em `auth_contas`: o mesmo e-mail em outra conta é erro, não troca calada.
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?3, 'usuario', 'completo', 'convite_pendente', 'local', NULL, 1, 1, ?4, ?4, NULL) \
             ON CONFLICT(pessoa) DO UPDATE SET email = excluded.email, atualizado_em = excluded.atualizado_em",
        )
        .bind(&pc)
        .bind(&em)
        .bind(&nome)
        .bind(agora_s)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                Recusa::conflito("Este e-mail já está mapeado para outra conta.")
            } else {
                Recusa::erro_interno(format!("gravar auth_contas: {e}"))
            }
        })?;
        if !us.is_empty() {
            sqlx::query(
                "INSERT INTO pessoas (email, nome, usuario, modelo, criado_em, visto_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                 ON CONFLICT(email) DO UPDATE SET usuario = excluded.usuario",
            )
            .bind(&em)
            .bind(&nome)
            .bind(&us)
            .bind(nucleo_regras::fluxo::MODELO_ROTEADOR_PADRAO)
            .bind(agora)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("gravar pessoas.usuario: {e}")))?;
        }
        self.recarregar_cache().await?;
        Ok(())
    }

    pub async fn obter_area(&self, area_id: &str) -> Result<Option<AreaRegistro>, Recusa> {
        let row = sqlx::query("SELECT * FROM areas WHERE id = ?1 LIMIT 1")
            .bind(area_id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("obter area: {e}")))?;
        row.as_ref().map(|r| mapear_area_row(self, r)).transpose()
    }

    pub async fn listar_membros(&self, area_id: &str) -> Result<Vec<MembroArea>, Recusa> {
        let rows = sqlx::query(
            "SELECT pessoa, papel_area, adicionado_em FROM areas_membros \
             WHERE area_id = ?1 ORDER BY pessoa ASC",
        )
        .bind(area_id)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("listar membros area: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(mapear_membro_row(&r)?);
        }
        Ok(out)
    }

    /// Conta `so_apps` em `auth_contas` por alguma das chaves da pessoa: não entra em área nenhuma,
    /// nem `todos_membros` (C3-17.2, C3-23.1). Chave sem conta não é `so_apps`.
    async fn conta_so_apps(&self, chaves: &[String]) -> Result<bool, Recusa> {
        if chaves.is_empty() {
            return Ok(false);
        }
        let json_chaves = serde_json::to_string(chaves).unwrap_or_else(|_| "[]".to_owned());
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_contas WHERE escopo_acesso = 'so_apps' \
               AND (lower(pessoa) IN (SELECT value FROM json_each(?1)) \
                    OR lower(email) IN (SELECT value FROM json_each(?1)))",
        )
        .bind(&json_chaves)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("ler escopo da conta: {e}")))?;
        Ok(n > 0)
    }

    /// C-B9: os membros de todas as áreas numa consulta só (sem uma por área).
    async fn membros_por_area(&self) -> Result<HashMap<String, Vec<MembroArea>>, Recusa> {
        let rows = sqlx::query(
            "SELECT area_id, pessoa, papel_area, adicionado_em FROM areas_membros \
             ORDER BY area_id ASC, pessoa ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("listar membros das areas: {e}")))?;
        let mut out: HashMap<String, Vec<MembroArea>> = HashMap::new();
        for r in rows {
            let aid: String = r
                .try_get("area_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            out.entry(aid).or_default().push(mapear_membro_row(&r)?);
        }
        Ok(out)
    }

    /// Autorização estrita (PS-A4 / PS-C1 / PS-G9):
    /// - Área inexistente: `404` para `administrador`, **`403` sem oráculo** para não-admin.
    /// - Pessoa fora de `areas_membros`: **`403`** (inclusive para administrador).
    #[allow(clippy::result_large_err)]
    pub async fn autorizar(
        &self,
        ator: &Ator,
        area_id: &str,
    ) -> Result<(AreaRegistro, String), ErroApi> {
        let aid = area_id.trim();
        if !validar_area_id(aid) {
            return Err(if ator.admin() {
                ErroApi::invalido("Identificador de área inválido.")
            } else {
                ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Sem permissão para esta área.",
                    false,
                )
            });
        }
        let Some(area) = self.obter_area(aid).await.map_err(erro_recusa)? else {
            return Err(if ator.admin() {
                ErroApi::novo(404, "recurso.nao_encontrado", "Área não encontrada.", false)
            } else {
                ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Sem permissão para esta área.",
                    false,
                )
            });
        };
        let ident = self
            .resolver_identidade(&ator.pessoa)
            .await
            .map_err(erro_recusa)?;
        let chaves = ident.chaves_normalizadas();
        let membros = self.listar_membros(&area.id).await.map_err(erro_recusa)?;
        let encontrado = membros.iter().find(|m| {
            let mp = normalizar_pessoa(&m.pessoa);
            chaves.iter().any(|k| k == &mp)
        });
        let negado = || {
            ErroApi::novo(
                403,
                "acesso.proibido",
                "Sem permissão para esta área.",
                false,
            )
        };
        // Política do caderno (C3-23.1): `lista` só quem está nela (admin fora dela segue
        // recusado, PS-A4); `todos_membros` toda conta `completo`, com o papel da lista se houver;
        // `somente_admins` só administrador, mesmo quem está na lista.
        let papel_area = match area.politica_acesso.as_str() {
            "lista" => encontrado
                .map(|m| m.papel_area.clone())
                .ok_or_else(negado)?,
            "todos_membros" => {
                if self.conta_so_apps(&chaves).await.map_err(erro_recusa)? {
                    return Err(negado());
                }
                encontrado
                    .map(|m| m.papel_area.clone())
                    .unwrap_or_else(papel_operador)
            }
            "somente_admins" if ator.admin() => encontrado
                .map(|m| m.papel_area.clone())
                .unwrap_or_else(|| "administrador".to_owned()),
            _ => return Err(negado()),
        };
        Ok((area, papel_area))
    }

    /// Autoriza área e rejeita se estiver arquivada (`409`) ou somente leitura quando `exigir_escrita`.
    #[allow(clippy::result_large_err)]
    pub async fn autorizar_ativa(
        &self,
        ator: &Ator,
        area_id: &str,
        exigir_escrita: bool,
    ) -> Result<(AreaRegistro, String), ErroApi> {
        let (area, papel) = self.autorizar(ator, area_id).await?;
        if area.arquivada {
            return Err(ErroApi::novo(
                409,
                "recurso.conflito",
                "Esta área está arquivada.",
                false,
            ));
        }
        if exigir_escrita && papel == "somente_leitura" {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Acesso somente leitura nesta área.",
                false,
            ));
        }
        Ok((area, papel))
    }

    /// Lista as áreas onde `ator` é membro (para admin com `incluir_todas = true`, lista todas).
    pub async fn listar_para_ator(
        &self,
        ator: &Ator,
        incluir_arquivadas: bool,
    ) -> Result<Vec<(AreaRegistro, Option<String>, Vec<MembroArea>)>, ErroApi> {
        let ident = self
            .resolver_identidade(&ator.pessoa)
            .await
            .map_err(erro_recusa)?;
        let chaves = ident.chaves_normalizadas();
        let sql = if incluir_arquivadas && ator.admin() {
            "SELECT * FROM areas ORDER BY arquivada ASC, nome ASC"
        } else {
            "SELECT * FROM areas WHERE arquivada = 0 ORDER BY nome ASC"
        };
        let rows = sqlx::query(sql)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| ErroApi::interno(&format!("listar areas: {e}")))?;
        // C-B9: os membros de todas as áreas numa consulta (antes, uma por área).
        let mut membros_todos = self.membros_por_area().await.map_err(erro_recusa)?;
        let so_apps = self.conta_so_apps(&chaves).await.map_err(erro_recusa)?;

        let mut out = Vec::new();
        for r in rows {
            let area = mapear_area_row(self, &r).map_err(erro_recusa)?;
            let membros = membros_todos.remove(&area.id).unwrap_or_default();
            let da_lista = membros
                .iter()
                .find(|m| {
                    let mp = normalizar_pessoa(&m.pessoa);
                    chaves.iter().any(|k| k == &mp)
                })
                .map(|m| m.papel_area.clone());
            // A mesma política de `autorizar` (C3-23.1).
            let papel = match area.politica_acesso.as_str() {
                "lista" => da_lista,
                "todos_membros" if !so_apps => da_lista.or_else(|| Some(papel_operador())),
                "somente_admins" if ator.admin() => {
                    da_lista.or_else(|| Some("administrador".to_owned()))
                }
                _ => None,
            };
            if papel.is_some() || (ator.admin() && incluir_arquivadas) {
                out.push((area, papel, membros));
            }
        }
        Ok(out)
    }

    /// Atualiza `pessoas.area_trabalho` (fonte única para `PUT /api/v1/sessao-web/area-ativa` e `POST /api/orq/area`).
    #[allow(clippy::result_large_err)]
    pub async fn definir_area_ativa(
        &self,
        ator: &Ator,
        area_id: &str,
        agora: i64,
    ) -> Result<AreaRegistro, ErroApi> {
        if ator.tipo_ator != TipoAtor::Pessoa {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Trocar a área ativa exige sessão humana autenticada.",
                false,
            ));
        }
        let (area, _) = self.autorizar_ativa(ator, area_id, false).await?;
        let ident = self
            .resolver_identidade(&ator.pessoa)
            .await
            .map_err(erro_recusa)?;

        // C-B1 (R A-1): o `usuario` só vai quando é o registrado ou a própria conta sem
        // `@`. O começo do e-mail gravado aqui virava chave de pertencimento no domínio.
        sqlx::query(
            "INSERT INTO pessoas (email, nome, usuario, modelo, criado_em, visto_em, area_trabalho) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6) \
             ON CONFLICT(email) DO UPDATE SET area_trabalho = excluded.area_trabalho, visto_em = excluded.visto_em",
        )
        .bind(&ident.email)
        .bind(&ator.nome)
        .bind(ident.usuario_dominio())
        .bind(nucleo_regras::fluxo::MODELO_ROTEADOR_PADRAO)
        .bind(agora)
        .bind(&area.id)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| ErroApi::interno(&format!("atualizar area_trabalho: {e}")))?;

        let _ = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'tela', 'area-ativa', ?2, ?3, ?4)",
        )
        .bind(&ident.email)
        .bind(&area.id)
        .bind(&area.nome)
        .bind(agora)
        .execute(&self.pool_eventos)
        .await;

        Ok(area)
    }

    /// Resolve a área ativa efetiva de uma pessoa (migrando automaticamente se a anterior foi arquivada).
    pub async fn area_ativa_efetiva(
        &self,
        ator: &Ator,
    ) -> Result<(String, Option<String>), ErroApi> {
        let minhas = self.listar_para_ator(ator, false).await?;
        self.area_ativa_da_lista(ator, &minhas).await
    }

    /// `area_ativa_efetiva` com a lista de áreas da pessoa já em mãos.
    async fn area_ativa_da_lista(
        &self,
        ator: &Ator,
        minhas: &[(AreaRegistro, Option<String>, Vec<MembroArea>)],
    ) -> Result<(String, Option<String>), ErroApi> {
        let ident = self
            .resolver_identidade(&ator.pessoa)
            .await
            .map_err(erro_recusa)?;
        // C-B9: sem `lower()` (o e-mail já é gravado em minúsculas): busca pela chave.
        let salva: Option<String> =
            sqlx::query_scalar("SELECT area_trabalho FROM pessoas WHERE email = ?1 LIMIT 1")
                .bind(&ident.email)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| ErroApi::interno(&format!("ler area_trabalho: {e}")))?
                .filter(|s: &String| !s.trim().is_empty());

        let ativas: Vec<&AreaRegistro> = minhas
            .iter()
            .filter(|(a, papel, _)| !a.arquivada && papel.is_some())
            .map(|(a, _, _)| a)
            .collect();

        if let Some(ref s) = salva
            && ativas.iter().any(|a| a.id == *s)
        {
            return Ok((s.clone(), None));
        }

        let proxima = ativas
            .iter()
            .find(|a| a.id == self.area_padrao)
            .or_else(|| ativas.first())
            .map(|a| a.id.clone())
            .unwrap_or_else(|| self.area_padrao.clone());

        let migrada_de = salva.filter(|s| s != &proxima);
        Ok((proxima, migrada_de))
    }

    /// Monta o retrato de áreas + pendências reais para `GET /api/v1/sessao-web/atual`.
    pub async fn estado_sessao_areas(
        &self,
        _srv: &Srv,
        ator: &Ator,
    ) -> Result<EstadoAreasSessao, ErroApi> {
        let ident = self
            .resolver_identidade(&ator.pessoa)
            .await
            .map_err(erro_recusa)?;
        let lista = self.listar_para_ator(ator, false).await?;
        let (area_ativa, area_migrada_de) = self.area_ativa_da_lista(ator, &lista).await?;

        // Contagem de dúvidas abertas por área (no SQLite N2). C-B9: sem `lower()`, pelo
        // índice `(email, estado, area_trabalho)`.
        let mut duv_por_area: HashMap<String, usize> = HashMap::new();
        if let Ok(rows) = sqlx::query(
            // R2 A-1: dúvida de conversa conta na área da conversa.
            "SELECT CASE WHEN d.area_trabalho != '' THEN d.area_trabalho \
                    ELSE COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') END AS area_trabalho, COUNT(*) AS qtd \
             FROM duvidas d LEFT JOIN conversas c ON c.id = d.conversa_id AND c.email = d.email LEFT JOIN conversas mae ON mae.id = c.mae_id \
             WHERE d.email = ?1 AND d.estado = 'aberta' GROUP BY 1",
        )
        .bind(&ident.email)
        .fetch_all(&self.pool_nucleo)
        .await
        {
            for r in rows {
                let area: String = r.try_get("area_trabalho").unwrap_or_default();
                let qtd: i64 = r.try_get("qtd").unwrap_or(0);
                let chave = if area.trim().is_empty() {
                    self.area_padrao.clone()
                } else {
                    area
                };
                *duv_por_area.entry(chave).or_insert(0) += usize::try_from(qtd.max(0)).unwrap_or(0);
            }
        }

        // Contagem de permissões ACP pendentes por área via consulta SQL direta (sem varrer
        // nem desserializar `dados_json` completo de todas as sessões).
        let perm_por_area = self
            .permissoes_acp_pendentes_por_area(&self.pool_nucleo, &ator.pessoa)
            .await
            .unwrap_or_default();

        let mut areas = Vec::with_capacity(lista.len());
        let mut pendencias_outras_areas = 0usize;
        for (a, papel, _) in lista {
            let Some(papel_area) = papel else {
                continue;
            };
            let pend = duv_por_area.get(&a.id).copied().unwrap_or(0)
                + perm_por_area.get(&a.id).copied().unwrap_or(0);
            if a.id != area_ativa {
                pendencias_outras_areas += pend;
            }
            areas.push(ResumoAreaSessao {
                id: a.id,
                nome: a.nome,
                cor: a.cor,
                arquivada: a.arquivada,
                pendencias: pend,
                somente_leitura: papel_area == "somente_leitura",
            });
        }

        Ok(EstadoAreasSessao {
            area_ativa,
            area_migrada_de,
            areas,
            pendencias_outras_areas,
        })
    }

    /// Converte as áreas ativas do banco para `Vec<AreaDefinicao>` consumido por `ServicoRegras`.
    pub async fn areas_definicoes(&self) -> Result<Vec<AreaDefinicao>, Recusa> {
        let rows = sqlx::query("SELECT * FROM areas WHERE arquivada = 0 ORDER BY nome ASC")
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("listar areas definicoes: {e}")))?;
        let mut membros_todos = self.membros_por_area().await?;

        let mut defs = Vec::with_capacity(rows.len());
        for r in rows {
            let area = mapear_area_row(self, &r)?;
            // C-B1: cada membro vale pelos nomes da própria linha de `pessoa_identidades`
            // (conta, e-mail e `usuario` registrado). Os pares de `pessoas` não entram.
            let mut conjunto: HashSet<String> = HashSet::new();
            for m in membros_todos.remove(&area.id).unwrap_or_default() {
                for k in self.chaves_de_membro(&m.pessoa) {
                    conjunto.insert(k);
                }
            }
            let mut lista: Vec<String> = conjunto.into_iter().collect();
            lista.sort();
            defs.push(AreaDefinicao {
                id: area.id,
                nome: area.nome,
                caminho: area.caminho,
                membros: lista,
            });
        }
        Ok(defs)
    }

    async fn anotar(&self, email: &str, acao: &str, alvo: &str, detalhe: &str, agora: i64) {
        let _ = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'tela', ?2, ?3, ?4, ?5)",
        )
        .bind(email)
        .bind(acao)
        .bind(alvo)
        .bind(detalhe)
        .bind(agora)
        .execute(&self.pool_eventos)
        .await;
    }
}

// ------------------------------------------------------------ cascatas dos cadernos (I-2c)

/// Mudança de membros de uma área, para as cascatas (`C3-24.3`, `C6-05.3`). Cada nome é a
/// chave canônica do membro (a conta da casca, `ServicoAreas::chave_canonica_membro`).
#[derive(Debug, Default)]
pub(crate) struct MudancaMembrosArea {
    /// Saíram da área.
    pub removidos: Vec<String>,
    /// Ficaram, mas caíram para `somente_leitura`.
    pub rebaixados: Vec<String>,
    /// Entraram ou voltaram a ter escrita: os itens de agenda suspensos por falta de acesso voltam.
    pub readmitidos: Vec<String>,
}

impl MudancaMembrosArea {
    pub fn vazia(&self) -> bool {
        self.removidos.is_empty() && self.rebaixados.is_empty() && self.readmitidos.is_empty()
    }
}

/// Compara os membros antes e depois (pelo nome canônico) e diz quem saiu, quem foi rebaixado
/// a `somente_leitura` e quem entrou ou voltou a ter escrita.
pub(crate) fn diferenca_membros(
    svc: &ServicoAreas,
    antes: &[MembroArea],
    depois: &[(String, String)],
) -> MudancaMembrosArea {
    let antigos: HashMap<String, String> = antes
        .iter()
        .map(|m| (svc.chave_canonica_membro(&m.pessoa), m.papel_area.clone()))
        .collect();
    let novos: HashMap<String, &str> = depois
        .iter()
        .map(|(p, papel)| (svc.chave_canonica_membro(p), papel.as_str()))
        .collect();
    let mut out = MudancaMembrosArea::default();
    for (pessoa, papel_antigo) in &antigos {
        match novos.get(pessoa) {
            None => out.removidos.push(pessoa.clone()),
            Some(&"somente_leitura") if papel_antigo != "somente_leitura" => {
                out.rebaixados.push(pessoa.clone());
            }
            Some(_) => {}
        }
    }
    for (pessoa, papel) in &novos {
        if *papel == "somente_leitura" {
            continue;
        }
        match antigos.get(pessoa).map(String::as_str) {
            None | Some("somente_leitura") => out.readmitidos.push(pessoa.clone()),
            Some(_) => {}
        }
    }
    out.removidos.sort();
    out.rebaixados.sort();
    out.readmitidos.sort();
    out
}

fn segundos_de_ms(agora_ms: i64) -> i64 {
    agora_ms.div_euclid(1000)
}

/// Pendência de cascata: só a etapa e o código estável do caderno (nunca texto da pessoa).
fn pendencia_cascata(etapa: &str, codigo: &str) -> Value {
    json!({ "etapa": etapa, "codigo": codigo })
}

fn registrar_pendencias(area: &str, pendencias: &[Value]) {
    if !pendencias.is_empty() {
        crate::util::registrar(&format!(
            "cascata da área {area} com {} pendência(s): {}",
            pendencias.len(),
            Value::Array(pendencias.to_vec())
        ));
    }
}

/// Cascata de arquivar/desarquivar (`C3-25.1`, `C3-25.2`, `C6-05.3`). Roda depois do commit da
/// área e da recarga do cache; falha de uma etapa não desfaz o arquivamento, vira pendência.
/// - arquivar: C5 `revogar_sessoes_terminal_area` e C6 `arquivar_area_agenda`;
/// - desarquivar: C6 `desarquivar_area_agenda` (próxima execução recalculada a partir de agora).
///
/// Os fluxos SSE da área já caem em `alternar_arquivamento` (`derrubar_fluxos_da_area`), o que
/// derruba também o fluxo dos terminais PTY de hoje (`terminal.rs`, que a área arquivada recusa).
/// O ajudante (`area_criar_ou_arquivar`) não é chamado: o `servico` não tem cliente dele.
pub(crate) async fn cascata_arquivamento_area(
    srv: &Srv,
    area: &str,
    arquivar: bool,
    agora_ms: i64,
) -> Value {
    let Some(nucleo) = srv.nucleo() else {
        return json!({ "pendencias": [pendencia_cascata("nucleo", "servidor.indisponivel")] });
    };
    let agora_s = segundos_de_ms(agora_ms);
    let mut pendencias = Vec::new();
    let mut out = serde_json::Map::new();
    if arquivar {
        match nucleo.c5.revogar_sessoes_terminal_area(area, agora_s).await {
            Ok(v) => {
                out.insert("terminais_encerrados".to_owned(), json!(v.len()));
            }
            Err(e) => pendencias.push(pendencia_cascata("c5.terminal_area", &e.codigo)),
        }
        // K1 (PLANO-Z): os PTY vivos da área morrem agora, mesmo se o C5 falhou acima (falha
        // fechada: o terminal recusa área arquivada, e o processo não sobrevive à revogação).
        let ptys = crate::terminal::encerrar_ptys_area(srv, area);
        out.insert("ptys_encerrados".to_owned(), json!(ptys));
        match nucleo.c6.arquivar_area_agenda(area, agora_s).await {
            Ok(r) => {
                out.insert(
                    "agenda".to_owned(),
                    json!({
                        "itens_suspensos": r.itens_afetados,
                        "leases_revogados": r.leases_revogados,
                        "execucoes_canceladas": r.execucoes_canceladas.len(),
                        "esperas_canceladas": r.esperas_limite_afetadas + r.esperas_no_afetadas,
                    }),
                );
            }
            Err(e) => pendencias.push(pendencia_cascata("c6.arquivar_area", &e.codigo)),
        }
    } else {
        match nucleo
            .c6
            .desarquivar_area_agenda(area, agora_s, agora_s)
            .await
        {
            Ok(n) => {
                out.insert("agenda".to_owned(), json!({ "itens_reativados": n }));
            }
            Err(e) => pendencias.push(pendencia_cascata("c6.desarquivar_area", &e.codigo)),
        }
    }
    registrar_pendencias(area, &pendencias);
    out.insert("pendencias".to_owned(), Value::Array(pendencias));
    Value::Object(out)
}

/// Cascata de membros (`C3-24.3`, `C6-05.3`), depois do commit e da recarga do cache:
/// - removidos e rebaixados: fluxos SSE da pessoa na área caem na hora (inclui o terminal de
///   hoje) e o C6 `remover_ou_rebaixar_membro_area_agenda` suspende os itens dela na área;
/// - readmitidos: C6 `restaurar_membro_area_agenda` (recusa de titular sem escrita, `403`/`404`/
///   `409`, quer dizer que não há o que restaurar e não vira pendência).
///
/// Fora daqui (pendência fixa, sem operação no caderno): terminal persistente do C5 só da
/// pessoa naquela área (o C5 revoga por pessoa em todas as áreas, ou a área inteira) e o
/// ajudante (`area_aplicar_acessos`).
pub(crate) async fn cascata_membros_area(
    srv: &Srv,
    area: &str,
    mudanca: &MudancaMembrosArea,
    agora_ms: i64,
) -> Value {
    for p in mudanca.removidos.iter().chain(&mudanca.rebaixados) {
        srv.derrubar_fluxos_area(p, area);
    }
    let Some(nucleo) = srv.nucleo() else {
        return json!({ "pendencias": [pendencia_cascata("nucleo", "servidor.indisponivel")] });
    };
    let agora_s = segundos_de_ms(agora_ms);
    let mut pendencias = Vec::new();
    let mut suspensos: u64 = 0;
    let mut restaurados: u64 = 0;
    for p in mudanca.removidos.iter().chain(&mudanca.rebaixados) {
        match nucleo
            .c6
            .remover_ou_rebaixar_membro_area_agenda(area, p, agora_s)
            .await
        {
            Ok(r) => suspensos += r.itens_afetados,
            Err(e) => pendencias.push(pendencia_cascata("c6.remover_membro", &e.codigo)),
        }
    }
    for p in &mudanca.readmitidos {
        match nucleo
            .c6
            .restaurar_membro_area_agenda(area, p, agora_s)
            .await
        {
            Ok(n) => restaurados += n,
            Err(e) if matches!(e.status_http, 403 | 404 | 409) => {}
            Err(e) => pendencias.push(pendencia_cascata("c6.restaurar_membro", &e.codigo)),
        }
    }
    registrar_pendencias(area, &pendencias);
    json!({
        "fluxos_derrubados": mudanca.removidos.len() + mudanca.rebaixados.len(),
        "agenda": { "itens_suspensos": suspensos, "itens_restaurados": restaurados },
        "pendencias": pendencias,
    })
}

// ------------------------------------------------------------ DTOs e rotas HTTP

fn exigir_admin_humano(ator: &Ator) -> Result<(), ErroApi> {
    if ator.tipo_ator != TipoAtor::Pessoa || ator.papel != Papel::Administrador {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Esta operação exige administrador humano autenticado.",
            false,
        ));
    }
    Ok(())
}

pub(crate) fn obter_servico_areas(srv: &Srv) -> Result<Arc<ServicoAreas>, ErroApi> {
    srv.nucleo()
        .map(|n| Arc::clone(&n.areas_srv))
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Serviço de áreas indisponível (domínio N2 desativado).",
                true,
            )
        })
}

pub(crate) fn serializar_area(
    a: &AreaRegistro,
    papel: Option<&str>,
    membros: &[MembroArea],
    eh_admin: bool,
) -> Value {
    let mut obj = json!({
        "id": a.id,
        "nome": a.nome,
        "descricao": a.descricao,
        "cor": a.cor,
        "politica_acesso": a.politica_acesso,
        "dono_pessoa": a.dono_pessoa,
        "arquivada": a.arquivada,
        "arquivada_em": a.arquivada_em,
        "membros_qtd": membros.len(),
        "somente_leitura": papel == Some("somente_leitura"),
        "etag": a.etag,
        "criado_em": a.criado_em,
        "atualizado_em": a.atualizado_em,
    });
    if eh_admin {
        obj["raiz_rel"] = json!(a.raiz_rel);
        obj["caminho"] = json!(a.caminho);
        obj["membros"] = json!(membros);
    }
    obj
}

/// Anexa `raizes_nos` (somente administrador), removendo duplicata da própria raiz do servidor.
pub(crate) fn anexar_raizes_nos(obj: &mut Value, caminho_area: &str, raizes: &[String]) {
    let base_srv = caminho_area.trim().trim_end_matches('/');
    let filtradas: Vec<&str> = raizes
        .iter()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty() && *s != base_srv)
        .collect();
    obj["raizes_nos"] = json!(filtradas);
}

/// `etag_membros` (A4b) só para quem pode fazer o `PUT .../membros`: administrador pessoa. O
/// mesmo critério nos dois `GET` (lista e detalhe); token de serviço não recebe.
pub(crate) fn anexar_etag_membros(obj: &mut Value, membros: &[MembroArea], ator: &Ator) {
    if ator.admin() && ator.humano() {
        obj["etag_membros"] = json!(etag_membros(membros));
    }
}

/// Versão da lista de membros (CAS do `PUT /api/v1/areas/{id}/membros`), a mesma conta que o C3
/// faz dentro da transação (`nucleo_equipe::c3::pessoas_e_areas::etag_membros_area`).
pub(crate) fn etag_membros(membros: &[MembroArea]) -> String {
    nucleo_equipe::c3::pessoas_e_areas::etag_membros_area(
        membros
            .iter()
            .map(|m| (m.pessoa.as_str(), m.papel_area.as_str())),
    )
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EntradaMembro {
    Simples(String),
    Detalhado {
        pessoa: String,
        #[serde(default = "papel_operador")]
        papel_area: String,
    },
}

fn papel_operador() -> String {
    "operador".to_owned()
}

/// Membros do corpo de criar/editar área, cada um pela chave canônica (C-B1): a conta
/// e o e-mail da mesma pessoa viram uma linha só. Repetido fica com o primeiro papel.
fn normalizar_membros(
    svc: &ServicoAreas,
    entrada: &[EntradaMembro],
) -> Result<Vec<(String, String)>, ErroApi> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for item in entrada {
        let (p_raw, papel_raw) = match item {
            EntradaMembro::Simples(s) => (s.as_str(), "operador"),
            EntradaMembro::Detalhado { pessoa, papel_area } => {
                (pessoa.as_str(), papel_area.as_str())
            }
        };
        let p = normalizar_pessoa(p_raw);
        if p.is_empty() || p.len() > 160 || p.chars().any(char::is_control) {
            return Err(ErroApi::invalido("Identificador de membro inválido."));
        }
        let papel = papel_raw.trim();
        if !papel_area_valido(papel) {
            return Err(ErroApi::invalido(
                "papel_area deve ser administrador, operador ou somente_leitura.",
            ));
        }
        let chave = svc.chave_canonica_membro(&p);
        if vistos.insert(chave.clone()) {
            out.push((chave, papel.to_owned()));
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct CorpoCriarArea {
    id: String,
    nome: String,
    #[serde(default)]
    descricao: String,
    #[serde(default = "cor_azul")]
    cor: String,
    #[serde(default = "origem_vazia")]
    origem: String,
    #[serde(default)]
    pasta_relativa: Option<String>,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    repo_url: Option<String>,
    #[serde(default)]
    membros: Vec<EntradaMembro>,
}

fn cor_azul() -> String {
    "azul".to_owned()
}

fn origem_vazia() -> String {
    "vazia".to_owned()
}

#[derive(Deserialize)]
struct CorpoEditarArea {
    #[serde(default)]
    etag_base: Option<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    #[serde(default)]
    cor: Option<String>,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    membros: Option<Vec<EntradaMembro>>,
}

#[derive(Deserialize)]
struct CorpoAreaAtiva {
    area: String,
}

/// `GET /api/v1/areas`
pub async fn listar(
    State(srv): State<Arc<Srv>>,
    Query(q): Query<HashMap<String, String>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    let a = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let svc = match obter_servico_areas(&srv) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let incluir_arq = q
        .get("incluir_arquivadas")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let lista = match svc.listar_para_ator(&a, incluir_arq).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let eh_admin = a.admin();
    let raizes_por_area = if eh_admin {
        svc.listar_raizes_nos_por_area().await
    } else {
        HashMap::new()
    };
    let itens: Vec<Value> = lista
        .iter()
        .map(|(ar, papel, membros)| {
            let mut obj = serializar_area(ar, papel.as_deref(), membros, eh_admin);
            if eh_admin {
                let raizes = raizes_por_area
                    .get(&ar.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                anexar_raizes_nos(&mut obj, &ar.caminho, raizes);
            }
            anexar_etag_membros(&mut obj, membros, &a);
            obj
        })
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "areas": itens })),
    )
        .into_response()
}

/// `POST /api/v1/areas`
pub async fn criar(
    State(srv): State<Arc<Srv>>,
    cabecalhos: axum::http::HeaderMap,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match criar_interno(&srv, &cabecalhos, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn criar_interno(
    srv: &Srv,
    cabecalhos: &axum::http::HeaderMap,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    exigir_admin_humano(&a)?;
    let chave_idem = cabecalhos
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok());
    let corpo_hash = crate::util::sha256_hex(corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) = crate::comandos::verificar_idempotencia_http(
            srv,
            &a.pessoa,
            "POST",
            "/api/v1/areas",
            k,
            &corpo_hash,
        )?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::CREATED);
        return Ok((status, axum::Json(v)).into_response());
    }
    let svc = obter_servico_areas(srv)?;
    let ent: CorpoCriarArea = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido para criar área."))?;

    let id = ent.id.trim().to_owned();
    if !validar_area_id(&id) {
        return Err(ErroApi::invalido(
            "id inválido (1..31 caracteres em [a-z0-9-], iniciando com letra ou dígito).",
        ));
    }
    let nome = ent.nome.trim().to_owned();
    if nome.is_empty() || nome.chars().count() > 60 {
        return Err(ErroApi::invalido("nome deve ter entre 1 e 60 caracteres."));
    }
    let descricao = ent.descricao.trim().to_owned();
    if descricao.chars().count() > 500 {
        return Err(ErroApi::invalido("descricao acima de 500 caracteres."));
    }
    if !validar_cor_area(&ent.cor) {
        return Err(ErroApi::invalido(&format!(
            "cor inválida (use uma de: {}).",
            CORES_AREA.join(", ")
        )));
    }
    if !matches!(
        ent.origem.as_str(),
        "vazia" | "pasta_existente" | "promover_pasta" | "repositorio"
    ) {
        return Err(ErroApi::invalido(
            "origem deve ser vazia, pasta_existente, promover_pasta ou repositorio.",
        ));
    }
    if svc.obter_area(&id).await.map_err(erro_recusa)?.is_some() {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "Já existe uma área com este identificador.",
            false,
        ));
    }

    let raiz_base = svc.raiz_base();
    if caminho_raiz_proibido(&raiz_base) {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz de áreas recusada pela política PS-A1.",
            false,
        ));
    }
    let proibido = |m: &str| ErroApi::novo(403, "acesso.proibido", m, false);
    let conflito_aninhada = |r: Recusa| ErroApi::novo(409, "recurso.conflito", &r.mensagem, false);

    let caminho_alvo: PathBuf = match ent.origem.as_str() {
        "vazia" | "repositorio" => {
            if ent.origem == "repositorio" {
                let repo = ent.repo_url.as_deref().unwrap_or("").trim();
                let parsed = validar_url_sintaxe(repo).map_err(erro_recusa)?;
                if !repo.starts_with("https://") || host_interno(&parsed.host) {
                    return Err(proibido(
                        "URL de repositório precisa ser https:// público (guarda SSRF).",
                    ));
                }
            }
            // C-B6 (G M-02): a pasta nova nasce na raiz real (links já resolvidos) e é o
            // caminho real que se grava, como em `pasta_existente`: a mesma pasta não entra
            // duas vezes com textos diferentes.
            let raiz_real = normalizar_caminho_area(&raiz_base);
            let alvo = raiz_real.join(&id);
            if caminho_raiz_proibido(&alvo) {
                return Err(proibido("Caminho da área recusado pela política PS-A1."));
            }
            svc.conferir_sem_aninhar(&id, &alvo)
                .await
                .map_err(conflito_aninhada)?;
            criar_dir_area(&alvo)?;
            let real = fs::canonicalize(&alvo)
                .map_err(|e| ErroApi::interno(&format!("resolver pasta da área: {e}")))?;
            if !real.starts_with(&raiz_real) || real == raiz_real {
                return Err(proibido("Pasta fora da raiz de áreas autorizada (PS-A1)."));
            }
            real
        }
        "pasta_existente" | "promover_pasta" => {
            // PS-A1: a raiz vem do servidor. Pelo pedido só se registra pasta real
            // dentro da raiz de áreas (`raiz_areas`, ou a pasta de dados).
            let raiz_canon = fs::canonicalize(&raiz_base)
                .map_err(|_| proibido("Raiz de áreas indisponível (PS-A1)."))?;
            let relativo: PathBuf = if let Some(rel) = ent.pasta_relativa.as_deref() {
                validar_relativa_simples(rel)?
            } else if let Some(abs) = ent.caminho.as_deref() {
                let p_abs = PathBuf::from(abs.trim());
                if !p_abs.is_absolute()
                    || p_abs
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                    || caminho_raiz_proibido(&p_abs)
                {
                    return Err(proibido("Caminho recusado pela política PS-A1."));
                }
                // Pela raiz escrita ou pela real; o resto passa pela mesma régua da relativa.
                let resto = p_abs
                    .strip_prefix(&raiz_canon)
                    .or_else(|_| p_abs.strip_prefix(&raiz_base))
                    .map_err(|_| proibido("Pasta fora da raiz de áreas autorizada (PS-A1)."))?;
                let texto = resto.to_string_lossy().into_owned();
                if texto.is_empty() {
                    return Err(proibido("Pasta fora da raiz de áreas autorizada (PS-A1)."));
                }
                validar_relativa_simples(&texto)?
            } else {
                return Err(ErroApi::invalido(
                    "Informe pasta_relativa ou caminho para origem pasta_existente.",
                ));
            };
            let candidato = raiz_canon.join(&relativo);
            // C-B6 (G B-03.4): os links se conferem antes do `canonicalize`, componente
            // por componente; depois dele o caminho já vem resolvido e nunca mostra link.
            conferir_componentes_sem_link(&raiz_canon, &candidato)?;
            let alvo = fs::canonicalize(&candidato)
                .map_err(|_| ErroApi::invalido("Pasta existente informada não foi encontrada."))?;
            if !alvo.starts_with(&raiz_canon) || alvo == raiz_canon {
                return Err(proibido("Pasta fora da raiz de áreas autorizada (PS-A1)."));
            }
            if caminho_raiz_proibido(&alvo) {
                return Err(proibido("Caminho recusado pela política PS-A1."));
            }
            svc.conferir_sem_aninhar(&id, &alvo)
                .await
                .map_err(conflito_aninhada)?;
            alvo
        }
        _ => {
            return Err(ErroApi::invalido(
                "origem deve ser vazia, pasta_existente ou repositorio.",
            ));
        }
    };

    let mut membros_norm = normalizar_membros(&svc, &ent.membros)?;
    if membros_norm.is_empty() {
        membros_norm.push((svc.chave_canonica_membro(&a.pessoa), "operador".to_owned()));
    }

    let agora = agora_ms();
    let agora_s = agora / 1000;
    let raiz_rel = svc.raiz_rel_de_caminho(&id, &caminho_alvo);
    let grupo_so = "";
    let etag = calcular_etag_area("", &id, &nome, &descricao, &ent.cor, false, agora);

    let mut tx = svc
        .pool_nucleo
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx criar area: {e}")))?;

    let ins = sqlx::query(
        "INSERT INTO areas \
         (id, nome, descricao, raiz_rel, grupo_so, cor, politica_acesso, dono_pessoa, cota_bytes, \
          arquivada, arquivada_em, arquivada_por, etag, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'lista', NULL, NULL, 0, NULL, NULL, ?7, ?8, ?8)",
    )
    .bind(&id)
    .bind(&nome)
    .bind(&descricao)
    .bind(&raiz_rel)
    .bind(grupo_so)
    .bind(&ent.cor)
    .bind(&etag)
    .bind(agora)
    .execute(&mut *tx)
    .await;

    if let Err(e) = ins {
        let msg = e.to_string();
        if msg.contains("UNIQUE") {
            return Err(ErroApi::novo(
                409,
                "recurso.conflito",
                "Já existe uma área com este identificador ou caminho.",
                false,
            ));
        }
        return Err(ErroApi::interno(&format!("inserir area: {e}")));
    }

    for (pessoa, papel_area) in &membros_norm {
        garantir_conta_stub_conn(&mut tx, pessoa, agora_s)
            .await
            .map_err(erro_recusa)?;
        sqlx::query(
            "INSERT INTO areas_membros \
             (area_id, pessoa, papel_area, adicionado_em, adicionado_por, notificacoes_ativas) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1)",
        )
        .bind(&id)
        .bind(pessoa)
        .bind(papel_area)
        .bind(agora)
        .bind(&a.pessoa)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("inserir membro area: {e}")))?;
    }

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("commit criar area: {e}")))?;

    svc.recarregar_cache().await.map_err(erro_recusa)?;
    svc.anotar(&a.pessoa, "area-criar", &id, &nome, agora).await;

    let area_reg = svc
        .obter_area(&id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(|| ErroApi::interno("área recém-criada não encontrada"))?;
    let membros_db = svc.listar_membros(&id).await.map_err(erro_recusa)?;

    srv.avisar(
        "area.alterada",
        json!({ "area": id, "acao": "criada" }),
        Publico::Area {
            area: area_reg.id.clone(),
            pessoa: None,
        },
    );

    let resposta_val = json!({
        "ok": true,
        "area": serializar_area(&area_reg, Some("operador"), &membros_db, true),
    });
    if let Some(k) = chave_idem {
        crate::comandos::salvar_idempotencia_http(
            srv,
            &a.pessoa,
            "POST",
            "/api/v1/areas",
            k,
            &corpo_hash,
            StatusCode::CREATED.as_u16(),
            &resposta_val.to_string(),
        );
    }

    Ok((StatusCode::CREATED, axum::Json(resposta_val)).into_response())
}

/// Z6 (N8, decisão Q5 do Leo): Nível 3 em `PATCH`, `arquivar` e `desarquivar` de área (o
/// caderno pede; `C3-25`). Com `[cadernos.c3_admin] areas_exigem_nivel3 = false` (padrão, até
/// existir a tela de confirmação por Passkey) não faz nada e o corpo nem é lido: a tela de hoje
/// segue igual. Ligado, pede `desafio_id` no corpo JSON e confere pela prova central
/// (`i2_comum::exigir_nivel3`), com o `alvo` montado aqui: o corpo sem `desafio_id` mais
/// `"area": id` (no `arquivar`/`desarquivar` sem outros campos, só `{"area": id}`).
async fn nivel3_area(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    acao: &str,
    id: &str,
    corpo: &Bytes,
) -> Result<(), ErroApi> {
    if !srv.cfg.cadernos.c3_admin.areas_exigem_nivel3 {
        return Ok(());
    }
    let (ator, nucleo) = crate::i2_comum::exigir_admin_pessoa(srv, ident)?;
    let mut mapa = match crate::i2_comum::json_corpo::<Value>(corpo)? {
        Value::Object(m) => m,
        _ => return Err(ErroApi::invalido("O corpo deve ser um objeto JSON.")),
    };
    let desafio_id = match mapa.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t),
        Some(_) => return Err(ErroApi::invalido("desafio_id deve ser texto.")),
    };
    mapa.insert("area".to_owned(), Value::String(id.to_owned()));
    crate::i2_comum::exigir_nivel3(
        srv,
        nucleo,
        &ator,
        cred,
        acao,
        &Value::Object(mapa),
        desafio_id.as_deref(),
    )
    .await
    .map(|_| ())
}

/// `PATCH /api/v1/areas/{id}`
pub async fn editar(
    State(srv): State<Arc<Srv>>,
    AxumPath(id): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    corpo: Bytes,
) -> Response {
    match editar_interno(&srv, &id, &ident, &cred, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn editar_interno(
    srv: &Srv,
    id: &str,
    ident: &Identidade,
    cred: &Credencial,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    exigir_admin_humano(&a)?;
    if !validar_area_id(id) {
        return Err(ErroApi::invalido("Identificador de área inválido."));
    }
    let svc = obter_servico_areas(srv)?;
    let atual = svc
        .obter_area(id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(|| {
            ErroApi::novo(404, "recurso.nao_encontrado", "Área não encontrada.", false)
        })?;

    let ent: CorpoEditarArea = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido para editar área."))?;

    if let Some(ref cam) = ent.caminho
        && cam.trim() != atual.caminho
    {
        return Err(ErroApi::invalido(
            "Não é permitido alterar o caminho de uma área após a criação (PS-A1).",
        ));
    }

    // C-B7 (R B-8, G M-02): a etag lida, ou a que o cliente mandou, vai na condição do
    // `UPDATE` abaixo. Duas edições da mesma base não passam juntas: a segunda leva 409.
    let etag_base = ent
        .etag_base
        .clone()
        .or_else(|| ent.etag.clone())
        .unwrap_or_else(|| atual.etag.clone());
    let conflito = || {
        ErroApi::novo(
            409,
            "recurso.conflito",
            "A área foi alterada por outra ação; recarregue antes de salvar.",
            false,
        )
    };
    if etag_base != atual.etag {
        return Err(conflito());
    }

    let novo_nome = match ent.nome {
        Some(n) => {
            let t = n.trim().to_owned();
            if t.is_empty() || t.chars().count() > 60 {
                return Err(ErroApi::invalido("nome deve ter entre 1 e 60 caracteres."));
            }
            t
        }
        None => atual.nome.clone(),
    };
    let nova_desc = match ent.descricao {
        Some(d) => {
            let t = d.trim().to_owned();
            if t.chars().count() > 500 {
                return Err(ErroApi::invalido("descricao acima de 500 caracteres."));
            }
            t
        }
        None => atual.descricao.clone(),
    };
    let nova_cor = match ent.cor {
        Some(c) => {
            if !validar_cor_area(&c) {
                return Err(ErroApi::invalido(&format!(
                    "cor inválida (use uma de: {}).",
                    CORES_AREA.join(", ")
                )));
            }
            c
        }
        None => atual.cor.clone(),
    };

    // Z6 (N8, Q5): Nível 3 só com `[cadernos.c3_admin] areas_exigem_nivel3 = true`, depois de
    // validar a entrada e antes de qualquer efeito.
    nivel3_area(srv, ident, cred, "areas.editar", id, corpo).await?;

    let membros_antigos = svc.listar_membros(id).await.map_err(erro_recusa)?;
    let novos_membros = match ent.membros {
        Some(ref lista) => Some(normalizar_membros(&svc, lista)?),
        None => None,
    };

    // C-B1 (G A-03.3): quem sai leva junto todos os nomes pelos quais dava acesso (conta,
    // e-mail e `usuario` registrado). Sem isso, tirar `ana@x.com` deixava `ana` na lista.
    let mut removidos: Vec<String> = Vec::new();
    let novos_membros: Option<Vec<(String, String)>> = match novos_membros {
        Some(novos) => {
            let conjunto_novo: HashSet<&str> = novos.iter().map(|(p, _)| p.as_str()).collect();
            let mut tirar: HashSet<String> = HashSet::new();
            for m in &membros_antigos {
                let norm = normalizar_pessoa(&m.pessoa);
                // R2 G N-01: a linha antiga vale pela chave canônica. Membro gravado sob o
                // e-mail (antes do mapeamento) e mantido na lista não sai nem perde o fluxo.
                let canon = svc.chave_canonica_membro(&norm);
                if !conjunto_novo.contains(canon.as_str()) {
                    tirar.extend(svc.chaves_de_membro(&norm));
                    removidos.push(norm);
                }
            }
            let mut ficam = Vec::with_capacity(novos.len());
            for (pessoa, papel) in novos {
                if tirar.contains(&pessoa) {
                    if !removidos.contains(&pessoa) {
                        removidos.push(pessoa);
                    }
                } else {
                    ficam.push((pessoa, papel));
                }
            }
            Some(ficam)
        }
        None => None,
    };

    let agora = agora_ms();
    let novo_etag = calcular_etag_area(
        &atual.etag,
        id,
        &novo_nome,
        &nova_desc,
        &nova_cor,
        atual.arquivada,
        agora,
    );

    let mut tx = svc
        .pool_nucleo
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx editar area: {e}")))?;

    let res = sqlx::query(
        "UPDATE areas SET nome = ?1, descricao = ?2, cor = ?3, politica_acesso = 'lista', \
         etag = ?4, atualizado_em = ?5 WHERE id = ?6 AND etag = ?7",
    )
    .bind(&novo_nome)
    .bind(&nova_desc)
    .bind(&nova_cor)
    .bind(&novo_etag)
    .bind(agora)
    .bind(id)
    .bind(&etag_base)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&format!("atualizar area: {e}")))?;
    if res.rows_affected() == 0 {
        // Outra edição (ou o arquivamento) passou na frente: nada desta é gravado.
        return Err(conflito());
    }

    let _ = sqlx::query(
        "DELETE FROM servico_meta WHERE chave = 'area_padrao_sistema' AND valor_json = ?1",
    )
    .bind(json!(id).to_string())
    .execute(&mut *tx)
    .await;

    if let Some(ref novos) = novos_membros {
        let agora_s = agora / 1000;
        sqlx::query("DELETE FROM areas_membros WHERE area_id = ?1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("limpar membros area: {e}")))?;
        for (pessoa, papel_area) in novos {
            garantir_conta_stub_conn(&mut tx, pessoa, agora_s)
                .await
                .map_err(erro_recusa)?;
            sqlx::query(
                "INSERT INTO areas_membros \
                 (area_id, pessoa, papel_area, adicionado_em, adicionado_por, notificacoes_ativas) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            )
            .bind(id)
            .bind(pessoa)
            .bind(papel_area)
            .bind(agora)
            .bind(&a.pessoa)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("gravar membro area: {e}")))?;
        }
    }

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("commit editar area: {e}")))?;

    svc.recarregar_cache().await.map_err(erro_recusa)?;
    // PS-C1 / PS-G9 (G B-01): os fluxos SSE de quem saiu caem logo depois do commit e da
    // recarga do cache, antes de qualquer outra escrita (a trilha vem depois).
    for pes_rem in &removidos {
        srv.derrubar_fluxos_area(pes_rem, id);
    }
    // I-2c: cascatas dos cadernos (C6) para quem saiu, foi rebaixado ou voltou a ter escrita.
    let cascata = match novos_membros {
        Some(ref novos) => {
            let mudanca = diferenca_membros(&svc, &membros_antigos, novos);
            if mudanca.vazia() {
                Value::Null
            } else {
                cascata_membros_area(srv, id, &mudanca, agora).await
            }
        }
        None => Value::Null,
    };
    svc.anotar(&a.pessoa, "area-editar", id, &novo_nome, agora)
        .await;

    let atualizada = svc
        .obter_area(id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(|| ErroApi::interno("área não encontrada após atualização"))?;
    let membros_db = svc.listar_membros(id).await.map_err(erro_recusa)?;

    srv.avisar(
        "area.alterada",
        json!({ "area": id, "acao": "atualizada" }),
        Publico::Area {
            area: id.to_owned(),
            pessoa: None,
        },
    );

    let mut corpo = json!({
        "ok": true,
        "area": serializar_area(&atualizada, Some("operador"), &membros_db, true),
    });
    if !cascata.is_null() {
        corpo["cascata"] = cascata;
    }
    Ok((StatusCode::OK, axum::Json(corpo)).into_response())
}

/// `POST /api/v1/areas/{id}/arquivar`
pub async fn arquivar(
    State(srv): State<Arc<Srv>>,
    AxumPath(id): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    corpo: Bytes,
) -> Response {
    match alternar_arquivamento(&srv, &id, &ident, &cred, &corpo, true).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/areas/{id}/desarquivar`
pub async fn desarquivar(
    State(srv): State<Arc<Srv>>,
    AxumPath(id): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    corpo: Bytes,
) -> Response {
    match alternar_arquivamento(&srv, &id, &ident, &cred, &corpo, false).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn alternar_arquivamento(
    srv: &Srv,
    id: &str,
    ident: &Identidade,
    cred: &Credencial,
    corpo: &Bytes,
    arquivar: bool,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    exigir_admin_humano(&a)?;
    if !validar_area_id(id) {
        return Err(ErroApi::invalido("Identificador de área inválido."));
    }
    let svc = obter_servico_areas(srv)?;
    let atual = svc
        .obter_area(id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(|| {
            ErroApi::novo(404, "recurso.nao_encontrado", "Área não encontrada.", false)
        })?;

    let ultima_ativa = || {
        ErroApi::novo(
            409,
            "recurso.conflito",
            "Não é possível arquivar a última área ativa.",
            false,
        )
    };
    if arquivar && !atual.arquivada {
        let ativas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM areas WHERE arquivada = 0")
            .fetch_one(&svc.pool_nucleo)
            .await
            .map_err(|e| ErroApi::interno(&format!("contar areas ativas: {e}")))?;
        if ativas <= 1 {
            return Err(ultima_ativa());
        }
    }

    // Z6 (N8, Q5): Nível 3 só com `[cadernos.c3_admin] areas_exigem_nivel3 = true`.
    let acao = if arquivar {
        "areas.arquivar"
    } else {
        "areas.desarquivar"
    };
    nivel3_area(srv, ident, cred, acao, id, corpo).await?;

    let agora = agora_ms();
    let novo_etag = calcular_etag_area(
        &atual.etag,
        id,
        &atual.nome,
        &atual.descricao,
        &atual.cor,
        arquivar,
        agora,
    );
    // A contagem vai na mesma instrução: dois arquivamentos ao mesmo tempo não
    // deixam a casa sem nenhuma área ativa (o SQLite tem um escritor por vez).
    let res = sqlx::query(
        "UPDATE areas SET arquivada = ?1, arquivada_em = ?2, arquivada_por = ?3, etag = ?4, atualizado_em = ?5 \
         WHERE id = ?6 AND (?1 = 0 OR arquivada = 1 \
           OR (SELECT COUNT(*) FROM areas WHERE arquivada = 0) > 1)",
    )
    .bind(if arquivar { 1i64 } else { 0i64 })
    .bind(if arquivar { Some(agora) } else { None })
    .bind(if arquivar { Some(a.pessoa.as_str()) } else { None })
    .bind(&novo_etag)
    .bind(agora)
    .bind(id)
    .execute(&svc.pool_nucleo)
    .await
    .map_err(|e| ErroApi::interno(&format!("atualizar arquivada: {e}")))?;
    if res.rows_affected() == 0 {
        return Err(ultima_ativa());
    }

    svc.recarregar_cache().await.map_err(erro_recusa)?;
    // PS-C1 (G B-01): arquivar derruba os fluxos SSE da área logo depois do commit e da
    // recarga do cache, antes da trilha.
    if arquivar {
        srv.derrubar_fluxos_da_area(id);
    }
    // I-2c: terminais persistentes (C5) e agenda (C6) da área.
    let cascata = cascata_arquivamento_area(srv, id, arquivar, agora).await;
    svc.anotar(
        &a.pessoa,
        if arquivar {
            "area-arquivar"
        } else {
            "area-desarquivar"
        },
        id,
        &atual.nome,
        agora,
    )
    .await;

    let atualizada = svc
        .obter_area(id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(|| ErroApi::interno("área sumiu após arquivamento"))?;
    let membros_db = svc.listar_membros(id).await.map_err(erro_recusa)?;

    srv.avisar(
        "area.alterada",
        json!({
            "area": id,
            "acao": if arquivar { "arquivada" } else { "desarquivada" },
        }),
        Publico::Area {
            area: id.to_owned(),
            pessoa: None,
        },
    );

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "area": serializar_area(&atualizada, Some("operador"), &membros_db, true),
            "cascata": cascata,
        })),
    )
        .into_response())
}

/// `PUT /api/v1/sessao-web/area-ativa` (unificado com `POST /api/orq/area`)
pub async fn definir_area_ativa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    corpo: Bytes,
) -> Response {
    match definir_area_ativa_interno(&srv, &ident, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn definir_area_ativa_interno(
    srv: &Srv,
    ident: &Identidade,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    let svc = obter_servico_areas(srv)?;
    let ent: CorpoAreaAtiva = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido; informe { \"area\": \"...\" }."))?;
    let area = svc.definir_area_ativa(&a, &ent.area, agora_ms()).await?;

    srv.avisar(
        "area.ativa",
        json!({ "area_ativa": area.id, "nome": area.nome, "cor": area.cor }),
        Publico::Pessoa(a.pessoa.clone()),
    );

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "area_ativa": area.id,
            "area": {
                "id": area.id,
                "nome": area.nome,
                "cor": area.cor,
                "arquivada": area.arquivada,
            },
        })),
    )
        .into_response())
}
