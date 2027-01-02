//! Base reutilizável de controle administrativo pelo chat/Caixa (Fase 1).
//!
//! - Verifica que a chamada vem de conversa local de **administrador ativo**
//!   (nunca MCP externo nem rotina).
//! - Resolve segredos por referência (`senha_cofre`, `senha_env_arquivo`+`senha_env_chave`)
//!   ou literal opcional (`Zeroizing<String>`), sem nunca ecoar o valor.
//! - Quando `roteador.admin_chat_direto` está `false` (padrão), retém a mutação em
//!   `admin_chat_pedidos` (cifrada com `Cofre::cifrar_no_escopo` + `resumo_hmac` S-24)
//!   e exibe em **Por ti › Envios** para confirmação em 1 clique.
//! - Quando `admin_chat_direto` está `true`, executa imediatamente (mantendo bloqueio
//!   para rotinas e MCP externo).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_mcp::mcp::ContextoChamadaMcp;
use serde_json::{Value, json};
use sqlx::Row;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::config_sistema;
use crate::nucleo::{NucleoDominio, recusa_para_erro};
use crate::{Publico, Srv, util};

pub const PREFIXO_PEDIDO_ADMIN_CHAT: &str = "ac_";
/// Sem expiração curta (10 anos): pedidos administrativos ficam disponíveis até decisão humana.
pub const TTL_PEDIDO_ADMIN_CHAT_S: i64 = 10 * 365 * 86_400;
const ESCOPO_COFRE_ADMIN_CHAT: &str = "admin_chat_pedido";
const MAX_ENV_ARQUIVO_BYTES: u64 = 65_536;
const MAX_SENHA_CHARS: usize = 256;
const TETO_LISTA_ENVIO: i64 = 100;
const TETO_PENDENTES_OPERAR_CONVERSA: i64 = 10;
const TETO_PENDENTES_OPERAR_EMAIL: i64 = 30;

pub fn eh_pedido_admin_chat(id: &str) -> bool {
    id.starts_with(PREFIXO_PEDIDO_ADMIN_CHAT)
}

fn escopo_pedido(id: &str) -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: ESCOPO_COFRE_ADMIN_CHAT.to_owned(),
        id: id.to_owned(),
    }
}

fn iguais_ct(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn agora_s() -> i64 {
    util::agora_unix()
}

fn novo_pedido_id() -> Result<String, Recusa> {
    let mut buf = [0u8; 12];
    getrandom::fill(&mut buf)
        .map_err(|_| Recusa::erro_interno("Falha ao gerar identificador de pedido admin."))?;
    let mut out = String::with_capacity(PREFIXO_PEDIDO_ADMIN_CHAT.len() + buf.len() * 2);
    out.push_str(PREFIXO_PEDIDO_ADMIN_CHAT);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub(crate) struct ChamadorAdminChat {
    pub pessoa: String,
    pub email: String,
    pub conversa_id: i64,
    pub agente: String,
    pub area_trabalho: String,
    pub eh_rotina: bool,
}

#[allow(clippy::too_many_arguments)]
fn calcular_resumo(
    id: &str,
    dominio: &str,
    acao: &str,
    titulo: &str,
    previa: &str,
    parametros_json: &str,
    vence_em: i64,
    email: &str,
) -> String {
    let base = format!(
        "ac24\0{id}\0{dominio}\0{acao}\0{titulo}\0{previa}\0{parametros_json}\0{vence_em}\0{email}"
    );
    let h = util::sha256_hex(base.as_bytes());
    let curto = h.get(..16).unwrap_or(h.as_str());
    format!("ac24 {id} · {curto}")
}

/// Garante que a chamada veio de uma conversa local de administrador ativo (nunca MCP externo).
/// Se `permitir_rotina` for `false`, bloqueia conversas iniciadas por rotinas automáticas.
async fn verificar_chamador_admin_chat_interno(
    srv: &Srv,
    ctx: &ContextoChamadaMcp,
    permitir_rotina: bool,
) -> Result<ChamadorAdminChat, Recusa> {
    if ctx.externo.is_some() {
        return Err(Recusa::proibido(
            "Ações administrativas pelo chat não são permitidas via MCP externo.",
        ));
    }
    if ctx.conversa_id <= 0 {
        return Err(Recusa::entrada_invalida(
            "Conversa chamadora obrigatória para alterações administrativas.",
        ));
    }
    let email = ctx.email.trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err(Recusa::nao_autenticado("Titular da chamada ausente."));
    }
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    let pool = nucleo.pool_nucleo();

    let conta = sqlx::query(
        "SELECT pessoa, email, papel, escopo_acesso, estado \
         FROM auth_contas WHERE lower(email) = ?1 LIMIT 1",
    )
    .bind(&email)
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("admin_chat auth_contas: {e}")))?
    .ok_or_else(|| Recusa::nao_autenticado("Conta do titular não encontrada."))?;

    let pessoa: String = conta.try_get("pessoa").unwrap_or_default();
    let papel: String = conta.try_get("papel").unwrap_or_default();
    let escopo_acesso: String = conta.try_get("escopo_acesso").unwrap_or_default();
    let estado: String = conta.try_get("estado").unwrap_or_default();
    if estado != "ativa" {
        return Err(Recusa::proibido("Conta do titular não está ativa."));
    }
    if escopo_acesso == "so_apps" {
        return Err(Recusa::proibido(
            "Conta com acesso apenas a apps não executa alterações administrativas.",
        ));
    }
    if papel != "administrador" {
        return Err(Recusa::proibido(
            "Apenas administradores podem executar alterações administrativas pelo chat.",
        ));
    }

    let conv = sqlx::query(
        "SELECT email, agente, area_trabalho, mae_id \
         FROM conversas WHERE id = ?1 LIMIT 1",
    )
    .bind(ctx.conversa_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("admin_chat conversas: {e}")))?
    .ok_or_else(|| Recusa::nao_encontrado("Conversa chamadora não encontrada."))?;

    let conv_email: String = conv.try_get("email").unwrap_or_default();
    if conv_email.trim().to_ascii_lowercase() != email {
        return Err(Recusa::proibido(
            "A conversa chamadora não pertence ao titular informado.",
        ));
    }
    let agente: String = conv.try_get("agente").unwrap_or_default();
    let area_raw: String = conv.try_get("area_trabalho").unwrap_or_default();
    let mae_id: Option<i64> = conv.try_get("mae_id").ok().flatten();
    let area_trabalho = if area_raw.trim().is_empty() {
        nucleo.area_casa.clone()
    } else {
        area_raw
    };

    let eh_rotina = match mae_id {
        Some(mid) => sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM rotinas_so WHERE conversa_id = ?1 OR conversa_id = ?2 LIMIT 1",
        )
        .bind(ctx.conversa_id)
        .bind(mid)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("admin_chat rotinas_so: {e}")))?
        .is_some(),
        None => {
            sqlx::query_scalar::<_, i64>("SELECT 1 FROM rotinas_so WHERE conversa_id = ?1 LIMIT 1")
                .bind(ctx.conversa_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| Recusa::erro_interno(format!("admin_chat rotinas_so: {e}")))?
                .is_some()
        }
    };

    if eh_rotina && !permitir_rotina {
        return Err(Recusa::proibido(
            "Rotinas automáticas não podem executar alterações administrativas pelo chat.",
        ));
    }

    Ok(ChamadorAdminChat {
        pessoa,
        email,
        conversa_id: ctx.conversa_id,
        agente,
        area_trabalho,
        eh_rotina,
    })
}

/// Garante que a chamada veio de uma conversa local de administrador ativo (nunca MCP externo nem rotina).
pub(crate) async fn verificar_chamador_admin_chat(
    srv: &Srv,
    ctx: &ContextoChamadaMcp,
) -> Result<ChamadorAdminChat, Recusa> {
    verificar_chamador_admin_chat_interno(srv, ctx, false).await
}

/// Garante que a chamada veio de uma conversa local de administrador ativo (inclusive conversa
/// iniciada por rotina, nunca MCP externo), usada apenas por `orq_operar_propor` que SEMPRE
/// exige confirmação humana em 1 clique (`S-24`) e nunca executa diretamente.
pub(crate) async fn verificar_chamador_operar_propor(
    srv: &Srv,
    ctx: &ContextoChamadaMcp,
) -> Result<ChamadorAdminChat, Recusa> {
    verificar_chamador_admin_chat_interno(srv, ctx, true).await
}

pub(crate) enum FonteSegredoChat {
    Cofre(String),
    EnvArquivo { caminho: String, chave: String },
    Literal(Zeroizing<String>),
}

fn nome_env_valido(chave: &str) -> bool {
    if chave.is_empty() || chave.len() > 128 {
        return false;
    }
    let mut chars = chave.bytes();
    match chars.next() {
        Some(b) if b.is_ascii_alphabetic() || b == b'_' => {}
        _ => return false,
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validar_valor_segredo(v: &str) -> Result<(), Recusa> {
    if v.is_empty() || v.chars().count() > MAX_SENHA_CHARS {
        return Err(Recusa::entrada_invalida(format!(
            "Segredo deve ter entre 1 e {MAX_SENHA_CHARS} caracteres."
        )));
    }
    if v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(Recusa::entrada_invalida(
            "Segredo não pode conter quebras de linha nem byte nulo.",
        ));
    }
    Ok(())
}

async fn raizes_env_permitidas(nucleo: &NucleoDominio) -> Vec<PathBuf> {
    let mut raizes = Vec::new();
    if let Ok(defs) = nucleo.areas_srv.areas_definicoes().await {
        for d in defs {
            let p = Path::new(d.caminho.trim());
            if let Ok(c) = fs::canonicalize(p) {
                raizes.push(c);
            }
        }
    }
    if let Ok(c) = fs::canonicalize(&nucleo.pasta_dados) {
        raizes.push(c);
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = Path::new(&home).join(".config").join("corppane");
        if let Ok(c) = fs::canonicalize(p) {
            raizes.push(c);
        }
    }
    raizes
}

fn ler_chave_em_env_texto(conteudo: &str, chave: &str) -> Option<Zeroizing<String>> {
    for raw in conteudo.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != chave {
            continue;
        }
        let mut val = v.trim().trim_end_matches('\r');
        if val.len() >= 2 {
            let b = val.as_bytes();
            if (b[0] == b'"' && b[b.len() - 1] == b'"')
                || (b[0] == b'\'' && b[b.len() - 1] == b'\'')
            {
                val = &val[1..val.len() - 1];
            }
        }
        return Some(Zeroizing::new(val.to_owned()));
    }
    None
}

/// Resolve um segredo de `cofre`, `env_arquivo+env_chave` ou literal, devolvendo
/// `(segredo, rotulo_sanitizado)` para prévia sem jamais expor o valor.
pub(crate) async fn resolver_segredo_chat(
    srv: &Srv,
    chamador: &ChamadorAdminChat,
    fonte: &FonteSegredoChat,
) -> Result<(Zeroizing<String>, String), Recusa> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    match fonte {
        FonteSegredoChat::Cofre(nome) => {
            let n = nome.trim();
            if n.is_empty() || n.len() > 128 {
                return Err(Recusa::entrada_invalida("Nome da chave no cofre inválido."));
            }
            let resolvida = nucleo
                .c5
                .resolver_chave_por_nome(
                    &chamador.pessoa,
                    PapelConta::Administrador,
                    EscopoAcessoConta::Completo,
                    &nucleo.cofre,
                    n,
                    agora_s(),
                )
                .await
                .map_err(|e| {
                    Recusa::nova(
                        e.status,
                        format!("Falha ao ler chave '{n}' do cofre: {}", e.codigo),
                    )
                })?;
            let val = Zeroizing::new(resolvida.valor_aberto);
            validar_valor_segredo(val.as_str())?;
            Ok((val, format!("cofre:{n}")))
        }
        FonteSegredoChat::EnvArquivo { caminho, chave } => {
            let k = chave.trim();
            if !nome_env_valido(k) {
                return Err(Recusa::entrada_invalida("Nome de variável env inválido."));
            }
            let p_raw = caminho.trim();
            if p_raw.is_empty() || p_raw.len() > 512 {
                return Err(Recusa::entrada_invalida("Caminho de arquivo env inválido."));
            }
            let canon = fs::canonicalize(p_raw).map_err(|_| {
                Recusa::nao_encontrado("Arquivo env não encontrado ou inacessível.")
            })?;
            let raizes = raizes_env_permitidas(nucleo).await;
            if !raizes.iter().any(|r| canon.starts_with(r)) {
                return Err(Recusa::proibido(
                    "Caminho fora das áreas autorizadas para leitura de segredo.",
                ));
            }
            let meta = fs::metadata(&canon).map_err(|_| {
                Recusa::nao_encontrado("Não foi possível ler metadados do arquivo.")
            })?;
            if !meta.is_file() || meta.len() > MAX_ENV_ARQUIVO_BYTES {
                return Err(Recusa::entrada_invalida(
                    "Arquivo env deve ser arquivo regular com até 64 KB.",
                ));
            }
            let txt = Zeroizing::new(
                fs::read_to_string(&canon)
                    .map_err(|_| Recusa::entrada_invalida("Arquivo env não é UTF-8 válido."))?,
            );
            let val = ler_chave_em_env_texto(txt.as_str(), k).ok_or_else(|| {
                Recusa::nao_encontrado(format!("Variável '{k}' não encontrada no arquivo."))
            })?;
            validar_valor_segredo(val.as_str())?;
            let nome_arq = canon.file_name().and_then(|s| s.to_str()).unwrap_or("env");
            Ok((val, format!("arquivo:{nome_arq}#{k}")))
        }
        FonteSegredoChat::Literal(s) => {
            validar_valor_segredo(s.as_str())?;
            Ok((s.clone(), "literal (redigida)".to_owned()))
        }
    }
}

async fn executar_carga(
    srv: &Srv,
    chamador: &ChamadorAdminChat,
    dominio: &str,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    match dominio {
        "proxies" => {
            crate::proxies_rotas::executar_mutacao_admin_chat(srv, chamador, acao, carga).await
        }
        "servidores" => {
            crate::servidores_rotas::executar_mutacao_admin_chat(srv, chamador, acao, carga).await
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Domínio administrativo desconhecido: \"{outro}\"."
        ))),
    }
}

async fn executar_carga_com_arc(
    srv: &Arc<Srv>,
    chamador: &ChamadorAdminChat,
    dominio: &str,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    if dominio == crate::operar_propor::DOMINIO_OPERAR {
        return crate::operar_propor::executar_mutacao_admin_chat(srv, chamador, acao, carga).await;
    }
    executar_carga(srv, chamador, dominio, acao, carga).await
}

/// Registra um lote de operações do operador (`dominio = "operar"`) em `admin_chat_pedidos`
/// SEMPRE como pendente `S-24` (nunca `modo_direto`), com teto de pendentes por conversa e titular.
pub(crate) async fn despachar_mutacao_operar(
    srv: &Srv,
    chamador: &ChamadorAdminChat,
    titulo: &str,
    previa: &str,
    parametros_sanitizados: &Value,
    carga: &Value,
) -> Result<Value, Recusa> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    let pool = nucleo.pool_nucleo();
    let agora = agora_s();
    expirar_vencidos(pool, agora).await;

    let pend_conv: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM admin_chat_pedidos \
         WHERE dominio = ?1 AND conversa_id = ?2 AND estado = 'pendente' AND vence_em >= ?3",
    )
    .bind(crate::operar_propor::DOMINIO_OPERAR)
    .bind(chamador.conversa_id)
    .bind(agora)
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("admin_chat contar operar conv: {e}")))?;
    if pend_conv >= TETO_PENDENTES_OPERAR_CONVERSA {
        return Err(Recusa::conflito(format!(
            "Esta conversa já tem {pend_conv} propostas de operação pendentes (teto {TETO_PENDENTES_OPERAR_CONVERSA}); aguarde a decisão antes de abrir novas."
        )));
    }
    let pend_email: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM admin_chat_pedidos \
         WHERE dominio = ?1 AND solicitante_email = ?2 AND estado = 'pendente' AND vence_em >= ?3",
    )
    .bind(crate::operar_propor::DOMINIO_OPERAR)
    .bind(&chamador.email)
    .bind(agora)
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("admin_chat contar operar email: {e}")))?;
    if pend_email >= TETO_PENDENTES_OPERAR_EMAIL {
        return Err(Recusa::conflito(format!(
            "Já existem {pend_email} propostas de operação pendentes em Por ti (teto {TETO_PENDENTES_OPERAR_EMAIL}); aprove ou recuse antes de criar mais."
        )));
    }

    enfileirar_pedido_s24(
        srv,
        nucleo,
        chamador,
        crate::operar_propor::DOMINIO_OPERAR,
        "lote",
        titulo,
        previa,
        parametros_sanitizados,
        carga,
        agora,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn enfileirar_pedido_s24(
    srv: &Srv,
    nucleo: &NucleoDominio,
    chamador: &ChamadorAdminChat,
    dominio: &str,
    acao: &str,
    titulo: &str,
    previa: &str,
    parametros_sanitizados: &Value,
    carga: &Value,
    agora: i64,
) -> Result<Value, Recusa> {
    let id = novo_pedido_id()?;
    let vence_em = agora + TTL_PEDIDO_ADMIN_CHAT_S;
    let params_str =
        serde_json::to_string(parametros_sanitizados).unwrap_or_else(|_| "{}".to_owned());
    let carga_str = Zeroizing::new(
        serde_json::to_string(carga)
            .map_err(|e| Recusa::erro_interno(format!("serializar carga admin_chat: {e}")))?,
    );
    let carga_cifrada = nucleo
        .cofre
        .cifrar_no_escopo(&escopo_pedido(&id), carga_str.as_str())?;
    let resumo = calcular_resumo(
        &id,
        dominio,
        acao,
        titulo,
        previa,
        &params_str,
        vence_em,
        &chamador.email,
    );

    sqlx::query(
        "INSERT INTO admin_chat_pedidos \
         (id, dominio, acao, titulo, previa, parametros_json, carga_cifrada, resumo_hmac, \
          solicitante_email, solicitante_pessoa, agente, conversa_id, area_trabalho, estado, \
          criado_em, vence_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pendente', ?14, ?15)",
    )
    .bind(&id)
    .bind(dominio)
    .bind(acao)
    .bind(titulo)
    .bind(previa)
    .bind(&params_str)
    .bind(&carga_cifrada)
    .bind(&resumo)
    .bind(&chamador.email)
    .bind(&chamador.pessoa)
    .bind(&chamador.agente)
    .bind(chamador.conversa_id)
    .bind(&chamador.area_trabalho)
    .bind(agora)
    .bind(vence_em)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| Recusa::erro_interno(format!("admin_chat insert: {e}")))?;

    srv.avisar(
        "por_ti.envio",
        json!({ "tipo": "pendente", "id": id }),
        Publico::Pessoa(chamador.pessoa.clone()),
    );

    Ok(json!({
        "ok": true,
        "pendente": true,
        "modo": "por_ti_s24",
        "pedido_id": id,
        "dominio": dominio,
        "acao": acao,
        "vence_em": vence_em,
        "mensagem": "Pedido registrado em Por ti › Envios e vinculado à Dúvida aguardando sua confirmação em 1 clique.",
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn despachar_mutacao_admin(
    srv: &Srv,
    chamador: &ChamadorAdminChat,
    dominio: &str,
    acao: &str,
    titulo: &str,
    previa: &str,
    parametros_sanitizados: &Value,
    carga: &Value,
) -> Result<Value, Recusa> {
    let modo_direto = config_sistema::admin_chat_direto_ativo(srv).await && !chamador.eh_rotina;
    if modo_direto {
        let resultado = executar_carga(srv, chamador, dominio, acao, carga).await?;
        return Ok(json!({
            "ok": true,
            "executado": true,
            "modo": "direto",
            "dominio": dominio,
            "acao": acao,
            "resultado": resultado,
        }));
    }

    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    enfileirar_pedido_s24(
        srv,
        nucleo,
        chamador,
        dominio,
        acao,
        titulo,
        previa,
        parametros_sanitizados,
        carga,
        agora_s(),
    )
    .await
}

async fn expirar_vencidos(pool: &sqlx::SqlitePool, agora: i64) {
    let _ = sqlx::query(
        "UPDATE admin_chat_pedidos SET estado = 'expirado' \
         WHERE estado = 'pendente' AND vence_em < ?1",
    )
    .bind(agora)
    .execute(pool)
    .await;
}

/// Lista os pedidos S-24 pendentes de `admin_chat_pedidos` no mesmo formato de `GET /api/v1/por-ti/envios`.
pub(crate) async fn listar_envios_admin_chat(
    nucleo: &NucleoDominio,
    email: &str,
    papel: &str,
    aparelho_leitura: bool,
    areas: &HashMap<String, bool>,
    filtro_area: Option<&str>,
) -> Result<Vec<Value>, ErroApi> {
    if papel != "administrador" {
        return Ok(Vec::new());
    }
    let pool = nucleo.pool_nucleo();
    let agora = agora_s();
    expirar_vencidos(pool, agora).await;

    let rows = sqlx::query(
        "SELECT id, dominio, acao, titulo, previa, parametros_json, resumo_hmac, \
                agente, conversa_id, area_trabalho, criado_em \
         FROM admin_chat_pedidos \
         WHERE solicitante_email = ?1 AND estado = 'pendente' AND vence_em >= ?2 \
         ORDER BY criado_em DESC LIMIT ?3",
    )
    .bind(email)
    .bind(agora)
    .bind(TETO_LISTA_ENVIO)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("admin_chat listar: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let a_raw: String = r.try_get("area_trabalho").unwrap_or_default();
        let area = if a_raw.trim().is_empty() {
            nucleo.area_casa.clone()
        } else {
            a_raw
        };
        let Some(&escreve) = areas.get(&area) else {
            continue;
        };
        if filtro_area.is_some_and(|f| f != area) {
            continue;
        }
        let id: String = r.try_get("id").unwrap_or_default();
        let dominio: String = r.try_get("dominio").unwrap_or_default();
        let acao: String = r.try_get("acao").unwrap_or_default();
        let titulo: String = r.try_get("titulo").unwrap_or_default();
        let previa: String = r.try_get("previa").unwrap_or_default();
        let params_raw: String = r.try_get("parametros_json").unwrap_or_default();
        let parametros: Value = serde_json::from_str(&params_raw).unwrap_or_else(|_| json!({}));
        let resumo: String = r.try_get("resumo_hmac").unwrap_or_default();
        let agente: String = r.try_get("agente").unwrap_or_default();
        let conversa_id: Option<i64> = r.try_get("conversa_id").ok().flatten();
        let criado_em: i64 = r.try_get("criado_em").unwrap_or(0);

        out.push(json!({
            "id": id,
            "titulo": titulo,
            "canal": "admin_chat",
            "destino": dominio,
            "acao": acao,
            "previa": previa,
            "parametros": parametros,
            "agente": agente,
            "conversa_id": conversa_id,
            "area": area,
            "criado_em": criado_em,
            "situacao": "pendente",
            "resumo": resumo,
            "pode_responder": escreve && !aparelho_leitura,
        }));
    }
    Ok(out)
}

/// Conta pedidos `admin_chat` pendentes não vencidos por área para `GET /api/orq/por-ti/resumo`.
pub(crate) async fn contar_pendentes_por_area(
    nucleo: &NucleoDominio,
    email: &str,
) -> Result<Vec<(String, usize)>, ErroApi> {
    let pool = nucleo.pool_nucleo();
    let agora = agora_s();
    let rows = sqlx::query(
        "SELECT area_trabalho, COUNT(*) AS qtd \
         FROM admin_chat_pedidos \
         WHERE solicitante_email = ?1 AND estado = 'pendente' AND vence_em >= ?2 \
         GROUP BY 1",
    )
    .bind(email)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("admin_chat contar: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let a_raw: String = r.try_get("area_trabalho").unwrap_or_default();
        let aid = if a_raw.trim().is_empty() {
            nucleo.area_casa.clone()
        } else {
            a_raw
        };
        let qtd = usize::try_from(r.try_get::<i64, _>("qtd").unwrap_or(0).max(0)).unwrap_or(0);
        if qtd > 0 {
            out.push((aid, qtd));
        }
    }
    Ok(out)
}

/// Decide (`confirmar` ou `cancelar`) um pedido `ac_...` via `POST /api/v1/por-ti/envios/{id}/responder`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn responder_pedido_admin_chat(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    pessoa: &str,
    email: &str,
    _nome: &str,
    papel: &str,
    id: &str,
    confirmar: bool,
    resumo: &str,
    motivo: Option<&str>,
) -> Result<Value, ErroApi> {
    if papel != "administrador" {
        return Err(ErroApi::novo(
            403,
            "acesso.admin_obrigatorio",
            "Apenas administrador confirma alterações administrativas.",
            false,
        ));
    }
    let pool = nucleo.pool_nucleo();
    let row = sqlx::query(
        "SELECT id, dominio, acao, titulo, previa, parametros_json, carga_cifrada, resumo_hmac, \
                solicitante_email, solicitante_pessoa, agente, conversa_id, area_trabalho, estado, vence_em \
         FROM admin_chat_pedidos WHERE id = ?1 AND solicitante_email = ?2 LIMIT 1",
    )
    .bind(id)
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("admin_chat ler pedido: {e}")))?
    .ok_or_else(|| ErroApi::novo(404, "envio.nao_encontrado", "Envio não encontrado.", false))?;

    let estado: String = row.try_get("estado").unwrap_or_default();
    let vence_em: i64 = row.try_get("vence_em").unwrap_or(0);
    let agora = agora_s();
    if estado != "pendente" {
        return Err(ErroApi::novo(
            409,
            "envio.ja_decidido",
            "Esse pedido administrativo já foi decidido.",
            false,
        ));
    }
    if vence_em < agora {
        let _ = sqlx::query(
            "UPDATE admin_chat_pedidos SET estado = 'expirado' WHERE id = ?1 AND estado = 'pendente'",
        )
        .bind(id)
        .execute(pool)
        .await;
        return Err(ErroApi::novo(
            409,
            "envio.vencido",
            "Esse pedido administrativo expirou (TTL de 15 min).",
            false,
        ));
    }
    let resumo_esperado: String = row.try_get("resumo_hmac").unwrap_or_default();
    if !iguais_ct(&resumo_esperado, resumo) {
        return Err(ErroApi::novo(
            409,
            "envio.resumo_divergente",
            "O pedido não é mais o que a tela mostrou: recarregue e confira antes de confirmar.",
            false,
        ));
    }

    if !confirmar {
        sqlx::query(
            "UPDATE admin_chat_pedidos \
             SET estado = 'negado', decidido_em = ?1, decidido_por = ?2, motivo_negacao = ?3 \
             WHERE id = ?4 AND estado = 'pendente'",
        )
        .bind(agora)
        .bind(pessoa)
        .bind(motivo)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("admin_chat negar: {e}")))?;

        srv.avisar(
            "por_ti.envio",
            json!({ "tipo": "cancelado", "id": id }),
            Publico::Pessoa(pessoa.to_owned()),
        );
        return Ok(json!({
            "ok": true,
            "envio": {
                "id": id,
                "situacao": "cancelado",
                "estado": "negado",
                "entregue": false,
            },
        }));
    }

    let dominio: String = row.try_get("dominio").unwrap_or_default();
    let acao: String = row.try_get("acao").unwrap_or_default();
    let carga_cifrada: String = row.try_get("carga_cifrada").unwrap_or_default();
    let agente: String = row.try_get("agente").unwrap_or_default();
    let conversa_id: i64 = row
        .try_get::<Option<i64>, _>("conversa_id")
        .ok()
        .flatten()
        .unwrap_or(0);
    let area_trabalho: String = row.try_get("area_trabalho").unwrap_or_default();

    let carga_txt = nucleo
        .cofre
        .abrir_no_escopo(&escopo_pedido(id), &carga_cifrada)
        .ok_or_else(|| ErroApi::interno("Falha ao decifrar carga do pedido administrativo."))?;
    let carga_txt = Zeroizing::new(carga_txt);
    let carga: Value = serde_json::from_str(carga_txt.as_str())
        .map_err(|_| ErroApi::interno("Carga cifrada do pedido administrativo inválida."))?;

    let chamador = ChamadorAdminChat {
        pessoa: pessoa.to_owned(),
        email: email.to_owned(),
        conversa_id,
        agente,
        area_trabalho,
        eh_rotina: false,
    };

    match executar_carga_com_arc(srv, &chamador, &dominio, &acao, &carga).await {
        Ok(res) => {
            let res_txt = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned());
            sqlx::query(
                "UPDATE admin_chat_pedidos \
                 SET estado = 'aprovado', decidido_em = ?1, decidido_por = ?2, resultado_json = ?3 \
                 WHERE id = ?4 AND estado = 'pendente'",
            )
            .bind(agora)
            .bind(pessoa)
            .bind(&res_txt)
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("admin_chat aprovar: {e}")))?;

            srv.avisar(
                "por_ti.envio",
                json!({ "tipo": "confirmado", "id": id }),
                Publico::Pessoa(pessoa.to_owned()),
            );
            Ok(json!({
                "ok": true,
                "envio": {
                    "id": id,
                    "situacao": "confirmado",
                    "estado": "executado",
                    "entregue": true,
                    "resultado": res,
                },
            }))
        }
        Err(rec) => {
            let err_txt = serde_json::to_string(&json!({ "erro": rec.mensagem }))
                .unwrap_or_else(|_| "{}".to_owned());
            let _ = sqlx::query(
                "UPDATE admin_chat_pedidos \
                 SET estado = 'erro', decidido_em = ?1, decidido_por = ?2, resultado_json = ?3 \
                 WHERE id = ?4 AND estado = 'pendente'",
            )
            .bind(agora)
            .bind(pessoa)
            .bind(&err_txt)
            .bind(id)
            .execute(pool)
            .await;
            Err(recusa_para_erro(rec))
        }
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn ler_chave_env_remove_aspas_e_ignora_comentarios() {
        let txt = "\
# comentario
OUTRA=abc
FARM_NODE_PASS=\"segredo-forte-123\"
SINGLE='valor-simples'
";
        assert_eq!(
            ler_chave_em_env_texto(txt, "FARM_NODE_PASS")
                .as_deref()
                .map(String::as_str),
            Some("segredo-forte-123")
        );
        assert_eq!(
            ler_chave_em_env_texto(txt, "SINGLE")
                .as_deref()
                .map(String::as_str),
            Some("valor-simples")
        );
        assert!(ler_chave_em_env_texto(txt, "NAO_EXISTE").is_none());
    }

    #[test]
    fn validacao_nome_env_e_resumo() {
        assert!(nome_env_valido("FARM_NODE_PASS"));
        assert!(!nome_env_valido("1INVALIDO"));
        assert!(!nome_env_valido("A;rm -rf"));
        let r1 = calcular_resumo(
            "ac_1",
            "proxies",
            "atualizar",
            "T",
            "P",
            "{}",
            100,
            "a@b.com",
        );
        let r2 = calcular_resumo(
            "ac_1",
            "proxies",
            "atualizar",
            "T",
            "P",
            "{}",
            101,
            "a@b.com",
        );
        assert!(r1.starts_with("ac24 ac_1 · "));
        assert_ne!(r1, r2);
    }
}
