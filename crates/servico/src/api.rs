//! Interface de consumo (S-39, S-41 a S-44), sob autenticação (S-5) e
//! autorização (S-8, S-12, S-14, S-21 a S-24). Erros num formato único
//! (S-44): `{ "ok": false, "erro": { codigo, mensagem, pode_repetir,
//! regra?, detalhes? } }`.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::autenticacao::Ator;
use crate::banco::{self, CODIGOS, NOS, PERMISSOES, SESSOES, TENTATIVAS};
use crate::canal::{Codigo, No, Tentativa, resumo_codigo};
use crate::comandos::{self, Resultado};
use crate::seguranca::{self, Identidade};
use crate::{Decisao, Saida, Srv, projecao, travar, util};

// ------------------------------------------------------------ erros

#[derive(Debug, Clone)]
pub struct ErroApi {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    pub regra: Option<Box<Value>>,
    pub detalhes: Option<Box<Value>>,
}

impl ErroApi {
    pub fn novo(status: u16, codigo: &str, mensagem: &str, pode_repetir: bool) -> ErroApi {
        ErroApi {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            regra: None,
            detalhes: None,
        }
    }
    pub fn interno(oque: &str) -> ErroApi {
        util::registrar(&format!("erro interno: {oque}"));
        ErroApi::novo(503, "servidor.interno", "Falha interna do servidor.", true)
    }
    pub(crate) fn proibido(m: &str) -> ErroApi {
        ErroApi::novo(403, "acesso.proibido", m, false)
    }
    pub(crate) fn nao_encontrado(m: &str) -> ErroApi {
        ErroApi::novo(404, "recurso.nao_encontrado", m, false)
    }
    pub(crate) fn invalido(m: &str) -> ErroApi {
        ErroApi::novo(400, "pedido.invalido", m, false)
    }
    pub fn com_detalhes(mut self, detalhes: Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }
    pub(crate) fn do_no_pub(erro: &Value) -> ErroApi {
        Self::do_no(erro)
    }
    /// Erro que veio do nó: o código estável do contrato fica (S-44).
    fn do_no(erro: &Value) -> ErroApi {
        let codigo = erro["codigo"].as_str().unwrap_or("no.interno");
        let status = if codigo.starts_with("politica.") {
            403
        } else if codigo == "perfil.sonda_frequente" {
            429
        } else if matches!(
            codigo,
            "perfil.importacao_recusada" | "agente.recurso_nao_suportado"
        ) {
            422
        } else if matches!(
            codigo,
            "agente.nao_instalado" | "cli.integridade_violada" | "agente.indisponivel"
        ) {
            503
        } else if codigo.ends_with("nao_encontrada") || codigo.ends_with("nao_encontrado") {
            404
        } else if codigo == "contrato.conflito_idempotencia" {
            409
        } else if codigo.starts_with("contrato.") {
            400
        } else if codigo.starts_with("no.") {
            502
        } else {
            409
        };
        ErroApi {
            status,
            codigo: codigo.into(),
            mensagem: erro["mensagem"].as_str().unwrap_or_default().into(),
            pode_repetir: erro["pode_repetir"].as_bool().unwrap_or(false),
            regra: erro.get("regra").cloned().map(Box::new),
            detalhes: erro.get("detalhes").cloned().map(Box::new),
        }
    }
}

impl IntoResponse for ErroApi {
    fn into_response(self) -> Response {
        let mut e = json!({"codigo": self.codigo, "mensagem": self.mensagem, "pode_repetir": self.pode_repetir});
        if let Some(r) = self.regra {
            e["regra"] = *r;
        }
        if let Some(d) = self.detalhes {
            e["detalhes"] = *d;
        }
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        // Z1 (F11): `429` com `detalhes.retry_after_s` leva também o cabeçalho `Retry-After`.
        let espera = if status == StatusCode::TOO_MANY_REQUESTS {
            e["detalhes"]["retry_after_s"].as_u64()
        } else {
            None
        };
        let retry_after =
            espera.and_then(|s| axum::http::HeaderValue::from_str(&s.max(1).to_string()).ok());
        let mut r = (status, axum::Json(json!({"ok": false, "erro": e}))).into_response();
        if let Some(v) = retry_after {
            r.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
        }
        r
    }
}

pub(crate) type R = Result<Response, ErroApi>;

fn ok(v: Value) -> R {
    Ok((StatusCode::OK, axum::Json(v)).into_response())
}

/// Linha do journal de um bilhete recusado (Leo): só o tipo, o slug limpo, o
/// status e o código; nada de bilhete, sessão ou pessoa.
pub(crate) fn texto_recusa_bilhete(tipo: &str, slug: &str, e: &ErroApi) -> String {
    let slug: String = slug
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    let codigo: String = e
        .codigo
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .take(64)
        .collect();
    format!(
        "bilhete de {tipo} recusado: slug={slug} status={} codigo={codigo}",
        e.status
    )
}

/// Registra a recusa de um bilhete (app ou publicado) para a próxima falha ter rastro.
pub(crate) fn registrar_recusa_bilhete(tipo: &str, slug: &str, e: &ErroApi) {
    util::registrar(&texto_recusa_bilhete(tipo, slug, e));
}

// ------------------------------------------------------------ rotas

pub fn rotas(srv: Arc<Srv>) -> Router {
    Router::new()
        .route("/saude", get(saude))
        .route("/v1/eu", get(eu))
        .route("/v1/pareamentos/codigo", post(gerar_codigo))
        .route("/v1/pareamentos", get(listar_pareamentos))
        .route("/v1/pareamentos/{id}/confirmar", post(confirmar_pareamento))
        .route("/v1/pareamentos/{id}/recusar", post(recusar_pareamento))
        .route("/v1/nos", get(listar_nos))
        .route("/v1/nos/{no}/revogar", post(revogar_no))
        .route("/v1/nos/{no}/autorizados", put(autorizados))
        .route("/v1/nos/{no}/estado", get(estado_no))
        .route("/v1/nos/{no}/sondar", post(sondar))
        .route("/v1/nos/{no}/sessoes", post(abrir_sessao))
        .route("/v1/sessoes", get(listar_sessoes))
        .route("/v1/sessoes/{s}", get(ler_sessao))
        .route("/v1/sessoes/{s}/eventos", get(historico))
        .route("/v1/sessoes/{s}/fila", get(listar_fila))
        .route("/v1/sessoes/{s}/fila/{acao}", post(comando_fila))
        .route("/v1/sessoes/{s}/{acao}", post(comando_sessao))
        .route("/v1/permissoes", get(listar_permissoes))
        .route(
            "/v1/permissoes/{pedido}/responder",
            post(responder_permissao),
        )
        .route("/v1/fluxo", get(fluxo))
        .route("/v1/admin/limpeza", post(limpeza))
        .route(
            "/interno/credenciais/introspeccao",
            post(crate::ferramentas::introspeccao),
        )
        .merge(crate::api_v1::rotas())
        // C-6: ativos, HTML da aplicação ou `404` JSON (S-44).
        .fallback(crate::web::fallback)
        .layer(DefaultBodyLimit::disable())
        .layer(axum::middleware::from_fn_with_state(
            srv.clone(),
            seguranca::filtro,
        ))
        .with_state(srv)
}

pub(crate) fn corpo(b: &Bytes) -> Result<Value, ErroApi> {
    if b.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(b)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| ErroApi::invalido("Corpo JSON inválido."))
}

pub(crate) fn consulta(uri: &Uri) -> Vec<(String, String)> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decodificar(k), decodificar(v))
        })
        .collect()
}

fn decodificar(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
                {
                    Ok(x) => {
                        out.push(x);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            x => out.push(x),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn param<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

pub(crate) fn ler_no(srv: &Srv, no: &str) -> Result<No, ErroApi> {
    srv.banco
        .ler::<No>(NOS, no)
        .map_err(|e| ErroApi::interno(&e))?
        .ok_or_else(|| ErroApi::nao_encontrado("Nó desconhecido."))
}

/// S-22: dono ou autorizado.
pub(crate) fn pode_usar_no(a: &Ator, n: &No) -> bool {
    n.dono == a.pessoa || n.autorizados.iter().any(|p| p == &a.pessoa)
}

pub(crate) fn no_utilizavel(srv: &Srv, a: &Ator, no: &str) -> Result<No, ErroApi> {
    let n = ler_no(srv, no)?;
    if !pode_usar_no(a, &n) {
        return Err(ErroApi::proibido("Sem acesso a este nó."));
    }
    if n.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó foi revogado.",
            false,
        ));
    }
    Ok(n)
}

/// Escolhe um nó ativo e conectado utilizável pelo ator (S-22) para entrega automática da Caixa
/// quando a distribuição (D5) está desligada ou quando a pessoa fixou uma máquina em "Onde".
/// - Com `pedido` preenchido: valida estritamente por S-22 (`no_utilizavel`) e exige conectado.
/// - Sem `pedido`: segue a regra da casa (`nucleo_despachante.rs`), aceitando apenas o único nó
///   próprio (`reg.dono == a.pessoa`) ativo e conectado — nunca escolhe máquina de outro dono nem
///   sorteia por ordem alfabética.
pub(crate) fn escolher_no_para_caixa(
    srv: &Srv,
    a: &Ator,
    pedido: Option<&str>,
) -> Result<String, ErroApi> {
    if let Some(p) = pedido.map(str::trim).filter(|s| !s.is_empty()) {
        let n = no_utilizavel(srv, a, p)?;
        if !srv.conectado(&n.no) {
            return Err(ErroApi::novo(
                503,
                "no.desconectado",
                "A máquina escolhida não está conectada no momento.",
                true,
            ));
        }
        return Ok(n.no);
    }
    let nos: Vec<(String, No)> = srv
        .banco
        .listar(NOS)
        .map_err(|e| ErroApi::interno(&format!("listar nós para Caixa: {e}")))?;
    let mut proprios: Vec<String> = nos
        .into_iter()
        .map(|(_, reg)| reg)
        .filter(|reg| reg.dono == a.pessoa && reg.estado == "ativo" && srv.conectado(&reg.no))
        .map(|reg| reg.no)
        .collect();
    match proprios.len() {
        1 => Ok(proprios.remove(0)),
        0 => Err(ErroApi::novo(
            503,
            "no.desconectado",
            "Nenhum servidor seu está conectado para abrir a conversa.",
            true,
        )),
        n => Err(ErroApi::novo(
            409,
            "no.ambiguo",
            &format!(
                "{n} servidores seus estão conectados: escolha a máquina na Caixa ou ative a distribuição."
            ),
            false,
        )),
    }
}

/// S-23: só o dono da sessão (e ainda com acesso ao nó, S-22).
pub(crate) fn sessao_minha(srv: &Srv, a: &Ator, s: &str) -> Result<Value, ErroApi> {
    if !util::id_valido(s) {
        return Err(ErroApi::invalido("Identificador de sessão inválido."));
    }
    let sess: Value = srv
        .banco
        .ler(SESSOES, s)
        .map_err(|e| ErroApi::interno(&e))?
        .ok_or_else(|| ErroApi::nao_encontrado("Sessão desconhecida."))?;
    if sess["dono_sessao"].as_str() != Some(a.pessoa.as_str()) {
        return Err(ErroApi::proibido("Só o dono da sessão pode fazer isso."));
    }
    let n = ler_no(srv, sess["no"].as_str().unwrap_or_default())?;
    if !pode_usar_no(a, &n) {
        return Err(ErroApi::proibido("Sem acesso ao nó desta sessão."));
    }
    Ok(sess)
}

/// C-B2 (R A-2b, G B-02): `sessao_minha` mais a área da sessão. Com o núcleo ligado,
/// leitura pede ser membro da área e comando (`escrita`) pede a área ativa com escrita:
/// quem saiu da área, foi rebaixado ou teve a área arquivada para aqui, mesmo na sessão
/// que já existia. Sessão sem rótulo vale pela área derivada (raiz pela pasta ou padrão).
pub(crate) async fn sessao_autorizada(
    srv: &Srv,
    a: &Ator,
    s: &str,
    escrita: bool,
) -> Result<Value, ErroApi> {
    let sess = sessao_minha(srv, a, s)?;
    if let Some(n) = srv.nucleo() {
        let area = n.areas_srv.area_da_sessao_sync(&sess);
        if escrita {
            n.areas_srv.autorizar_ativa(a, &area, true).await?;
        } else {
            n.areas_srv.autorizar(a, &area).await?;
        }
    }
    Ok(sess)
}

/// C-B3: a sessão é da área `aid`? Com o núcleo, pela área derivada (rótulo, raiz pela
/// pasta ou padrão); sem ele, só pelo rótulo.
pub(crate) fn sessao_na_area(srv: &Srv, s: &Value, aid: &str) -> bool {
    match srv.nucleo() {
        Some(n) => n.areas_srv.area_da_sessao_sync(s) == aid,
        None => s.get("area").and_then(Value::as_str) == Some(aid),
    }
}

/// C-B2: sem `?area=`, as listas de sessão e permissão mostram só o que é de área que a
/// pessoa vê agora (membro, área não arquivada). Sem o núcleo, tudo.
pub(crate) fn sessao_visivel(srv: &Srv, a: &Ator, s: &Value) -> bool {
    match srv.nucleo() {
        Some(n) => n
            .areas_srv
            .eh_membro_sync(&a.pessoa, &n.areas_srv.area_da_sessao_sync(s)),
        None => true,
    }
}

/// Caminho no formato do Windows (`C:\…`, `C:/…` ou `\\servidor\…`): é de um nó remoto.
pub(crate) fn pasta_windows(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

/// M-5 (C-B3 e regra estrita do cartão `nucleo-m5-pasta-estrita-no-area-20261130`): a
/// `pasta` da sessão presa à área pelo caminho, sem perguntar nada ao nó (o servidor não sabe
/// qual nó é o da VPS sem um comando a mais antes do `sessao.abrir`; desvio documentado no
/// `PROVENANCE.md`, que esta regra mantém). Função pura, para a rota e os testes.
///
/// - `raizes`: `(área, raiz)` com a raiz já normalizada (`config::normalizar_caminho_area`);
/// - `arvore`: a pasta de áreas (`raiz_areas`), normalizada do mesmo jeito;
/// - `empresa_toda`: a conta é administradora. Só ela abre sessão fora da árvore de áreas.
///
/// Devolve `Ok(Some(raiz))` quando a pasta não veio e a área tem raiz (o nó exige `pasta`:
/// a raiz da área vira a pasta da sessão), `Ok(None)` quando a pedida segue como veio e
/// `Err(motivo)` para a recusa (403). Regras, nesta ordem:
/// - pasta do Windows (`C:\…`, `\\…`): nó remoto (o PC), que não tem a raiz da VPS; só o
///   rótulo (no nó Linux da VPS esse texto nem é caminho absoluto, e o nó recusa);
/// - relativa ou com `..`: recusa;
/// - a área de um caminho é a da raiz **mais funda** que o contém, comparando por componente
///   (`trabalho2` não está em `trabalho`), lido de dois jeitos: como foi escrito e real
///   (links resolvidos até onde existe). Qualquer dos dois em **outra** área: recusa;
/// - o real dentro da raiz da própria área, e a pasta existindo: segue;
/// - tocando a árvore de áreas de qualquer outro jeito (pasta inexistente, link que sai da
///   área, pasta solta entre as áreas): recusa, *fail closed*;
/// - fora da árvore de áreas nos dois jeitos: a conta da empresa toda segue só com o rótulo
///   (worktree, nó Linux remoto; valem `pastas_permitidas` e a S-22 no nó); a conta restrita
///   é recusada (portão da N4e).
pub fn conferir_pasta_da_area(
    raizes: &[(String, std::path::PathBuf)],
    arvore: &std::path::Path,
    area: &str,
    pedida: Option<&str>,
    empresa_toda: bool,
) -> Result<Option<String>, &'static str> {
    use std::path::Path as Caminho;
    let Some(p) = pedida.filter(|p| !p.trim().is_empty()) else {
        return Ok(raizes
            .iter()
            .find(|(id, _)| id == area)
            .map(|(_, raiz)| raiz.to_string_lossy().into_owned()));
    };
    if pasta_windows(p) {
        return Ok(None);
    }
    let Some(lexico) = crate::config::normalizar_lexico(Caminho::new(p)) else {
        return Err("Pasta inválida: relativa ou com `..` (PS-A1).");
    };
    // `canonicalize` exige que a pasta exista; sem ela, o ancestral existente mais fundo
    // resolvido (só para saber em que área o caminho cairia).
    let existente = std::fs::canonicalize(&lexico).ok();
    let real = existente
        .clone()
        .unwrap_or_else(|| crate::config::normalizar_caminho_area(&lexico));
    let dona_lexico = area_dona(raizes, &lexico);
    let dona_real = area_dona(raizes, &real);
    if [dona_lexico, dona_real]
        .into_iter()
        .flatten()
        .any(|d| d != area)
    {
        return Err("A pasta pertence a outra área (PS-A1).");
    }
    if existente.is_some() && dona_real == Some(area) {
        return Ok(None);
    }
    let na_arvore = |c: &Caminho| c.starts_with(arvore) || area_dona(raizes, c).is_some();
    if na_arvore(lexico.as_path()) || na_arvore(real.as_path()) {
        return Err(if existente.is_none() {
            "A pasta não existe (ou não é acessível) dentro da pasta de áreas (PS-A1)."
        } else if dona_lexico == Some(area) {
            "A pasta sai da área por um link (PS-A1)."
        } else {
            "A pasta da sessão fica na pasta de áreas, mas fora da pasta desta área (PS-A1)."
        });
    }
    if empresa_toda {
        return Ok(None);
    }
    Err("Conta restrita: a pasta da sessão tem que ficar dentro da pasta da área (M-5).")
}

/// M-5: a área cuja raiz mais funda contém `c` (comparação por componente).
fn area_dona<'r>(
    raizes: &'r [(String, std::path::PathBuf)],
    c: &std::path::Path,
) -> Option<&'r str> {
    raizes
        .iter()
        .filter(|(_, r)| !r.as_os_str().is_empty() && c.starts_with(r))
        .max_by_key(|(_, r)| r.components().count())
        .map(|(id, _)| id.as_str())
}

/// M-5: aplica `conferir_pasta_da_area` ao corpo do `sessao.abrir`, antes de qualquer
/// escrita e de tocar no nó. Sem `pasta`, grava a raiz da área em `dados["pasta"]`.
fn prender_pasta_na_area(
    srv: &Srv,
    a: &Ator,
    area: &str,
    dados: &mut Value,
) -> Result<(), ErroApi> {
    let Some(n) = srv.nucleo() else {
        return Ok(());
    };
    let pedida = match dados.get("pasta") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(ErroApi::invalido("pasta inválida.")),
    };
    let raizes: Vec<(String, std::path::PathBuf)> = n
        .areas_srv
        .raizes_sync()
        .into_iter()
        .filter(|(_, r)| !r.is_empty())
        .map(|(id, r)| {
            let raiz = crate::config::normalizar_caminho_area(std::path::Path::new(&r));
            (id, raiz)
        })
        .collect();
    let arvore = crate::config::normalizar_caminho_area(&n.areas_srv.raiz_base());
    match conferir_pasta_da_area(&raizes, &arvore, area, pedida.as_deref(), a.admin()) {
        Ok(Some(raiz)) => {
            dados["pasta"] = json!(raiz);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(m) => Err(ErroApi::novo(403, "acesso.proibido", m, false)),
    }
}

/// M-5 com a distribuição (D5, 3.3 item 3;, achados 3 e 6), para o nó `no`:
/// - a pasta presa à área no servidor ([`prender_pasta_na_area`]), como sempre;
/// - se essa conferência recusa, mas a pasta já é um caminho da área **no nó** (subchat de mãe
///   aberta lá, ou quem manda o caminho do nó) e fica fora da árvore de áreas do servidor,
///   ela vale como a pasta da área naquele nó;
/// - no nó ligado à área com raiz própria, a pasta vai pela raiz dele (pelo caminho real no
///   servidor, que resolve o link da raiz), e nunca sai dela.
///
/// Com a distribuição desligada (ou o nó sem raiz para a área), é só `prender_pasta_na_area`.
async fn prender_pasta_distribuida(
    srv: &Srv,
    a: &Ator,
    no: &str,
    area: &str,
    dados: &mut Value,
) -> Result<(), ErroApi> {
    let raiz_no = if srv.cfg.distribuicao.ligada && srv.nucleo().is_some() {
        crate::distribuicao_abertura::raiz_no_da_area(srv, no, area)
            .await
            .map_err(|e| ErroApi::interno(&e))?
    } else {
        None
    };
    let Some(raiz_no) = raiz_no else {
        return prender_pasta_na_area(srv, a, area, dados);
    };
    if let Err(e) = prender_pasta_na_area(srv, a, area, dados) {
        let no_no = dados["pasta"]
            .as_str()
            .filter(|p| fora_da_arvore_de_areas(srv, p))
            .and_then(|p| crate::distribuicao_abertura::pasta_na_raiz_do_no(p, &raiz_no));
        match no_no {
            Some(limpa) => dados["pasta"] = json!(limpa),
            None => return Err(e),
        }
    }
    if let Some(pasta) = dados["pasta"].as_str().map(str::to_owned) {
        let raiz_srv = crate::distribuicao_abertura::raiz_srv_da_area(srv, area);
        let efetiva = crate::distribuicao_abertura::pasta_efetiva(
            Some(&raiz_no),
            raiz_srv.as_deref(),
            &pasta,
        )
        .map_err(|m| ErroApi::novo(403, "acesso.proibido", m, false))?;
        if efetiva != pasta {
            dados["pasta"] = json!(efetiva);
        }
    }
    Ok(())
}

/// O caminho fica fora da árvore de áreas do servidor (nem na pasta de áreas nem sob a raiz de
/// área nenhuma), pelo caminho escrito e pelo real. Caminho Windows sempre fica fora.
fn fora_da_arvore_de_areas(srv: &Srv, p: &str) -> bool {
    if pasta_windows(p) {
        return true;
    }
    let Some(n) = srv.nucleo() else {
        return false;
    };
    let Some(lexico) = crate::config::normalizar_lexico(std::path::Path::new(p)) else {
        return false;
    };
    let real = crate::config::normalizar_caminho_area(&lexico);
    let raizes: Vec<(String, std::path::PathBuf)> = n
        .areas_srv
        .raizes_sync()
        .into_iter()
        .filter(|(_, r)| !r.is_empty())
        .map(|(id, r)| {
            let raiz = crate::config::normalizar_caminho_area(std::path::Path::new(&r));
            (id, raiz)
        })
        .collect();
    let arvore = crate::config::normalizar_caminho_area(&n.areas_srv.raiz_base());
    ![lexico.as_path(), real.as_path()]
        .into_iter()
        .any(|c| c.starts_with(&arvore) || area_dona(&raizes, c).is_some())
}

fn prazo(srv: &Srv, nome: &str) -> Duration {
    Duration::from_secs(if nome == "sessao.abrir" {
        srv.cfg.prazo_abrir_s
    } else {
        srv.cfg.prazo_comando_s
    })
}

/// Prefixo do cursor público global versionado (`CM-29`).
pub const PREFIXO_CURSOR_GLOBAL: &str = "g1:";

/// TTL máximo da fila offline do cliente (24 h, `CM-31 F-3`).
pub const TTL_FILA_OFFLINE_S: i64 = 24 * 3600;

/// Formata `seq_global` no cursor público versionado (`g1:<n>`).
pub fn formatar_cursor_global(seq: u64) -> String {
    format!("{PREFIXO_CURSOR_GLOBAL}{seq}")
}

/// Analisa cursor público versionado `g1:<n>` (`CM-29`).
/// Devolve `None` para valores sem versão (`"42"`) ou versão desconhecida (`"g2:1"`).
pub fn parsear_cursor_global(s: &str) -> Option<u64> {
    let t = s.trim();
    let resto = t.strip_prefix(PREFIXO_CURSOR_GLOBAL)?;
    if resto.is_empty() || !resto.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    resto.parse::<u64>().ok()
}

/// CM-28 / CM-31 F-3: valida `visto_ate_evento_id` (opcional; quando presente exige cursor
/// versionado `g1:<n>` já entregue ao cliente) e `origem_entrada == "fila_offline"` (TTL 24 h).
#[allow(clippy::result_large_err)]
pub(crate) fn validar_visto_ate(srv: &Srv, a: &Ator, d: &Value) -> Result<(), ErroApi> {
    let origem_offline = d
        .get("origem_entrada")
        .and_then(Value::as_str)
        .is_some_and(|s| s == "fila_offline");
    let Some(val) = d.get("visto_ate_evento_id").filter(|v| !v.is_null()) else {
        if origem_offline {
            return Err(ErroApi::novo(
                409,
                "contrato.cursor_sem_versao",
                "origem_entrada=fila_offline exige visto_ate_evento_id versionado (g1:<n>).",
                false,
            ));
        }
        return Ok(());
    };
    let Some(seq) = val.as_str().and_then(parsear_cursor_global) else {
        return Err(ErroApi::novo(
            409,
            "contrato.cursor_sem_versao",
            "visto_ate_evento_id exige cursor versionado no formato g1:<n>.",
            false,
        ));
    };
    let ult_global = srv.banco.ultimo_seq_global().unwrap_or(0);
    let ult_entregue = srv.ultimo_seq_entregue(&a.pessoa);
    let teto = if ult_entregue > 0 {
        ult_entregue.min(ult_global)
    } else {
        ult_global
    };
    if seq > teto {
        return Err(ErroApi::novo(
            409,
            "contrato.cursor_invalido",
            "visto_ate_evento_id está adiante do último evento entregue.",
            false,
        ));
    }
    if origem_offline {
        let hora_ev = srv
            .banco
            .hora_do_evento_global(seq)
            .map_err(|e| ErroApi::interno(&e))?;
        let agora = util::agora_unix();
        let vencida = match hora_ev {
            Some(ts) => agora.saturating_sub(ts) > TTL_FILA_OFFLINE_S,
            None => true,
        };
        if vencida {
            return Err(ErroApi::novo(
                409,
                "fila.vencida",
                "A fila offline venceu (mais de 24 horas desde o último evento visto); ressincronize antes de enviar.",
                false,
            ));
        }
    }
    Ok(())
}

/// Encaminha e traduz para HTTP (S-31: `202` se o nó já recebeu; CM-31: cache em `idempotencia_http`).
async fn executar(
    srv: &Arc<Srv>,
    a: &Ator,
    rota: &str,
    c: &HeaderMap,
    no: &str,
    nome: &str,
    dados: Value,
) -> Result<Value, Box<Response>> {
    executar_com_visto_ate(srv, a, rota, c, no, nome, dados, None).await
}

/// Igual a `executar`, mas valida `visto_ate_evento_id` / `fila_offline` somente após
/// confirmar que não se trata de replay já concluído em `idempotencia_http` (CM-31 F-4).
#[allow(clippy::too_many_arguments)]
async fn executar_com_visto_ate(
    srv: &Arc<Srv>,
    a: &Ator,
    rota: &str,
    c: &HeaderMap,
    no: &str,
    nome: &str,
    dados: Value,
    corpo_visto: Option<&Value>,
) -> Result<Value, Box<Response>> {
    let cliente = c.get("idempotency-key").and_then(|v| v.to_str().ok());
    let corpo_sha256 = util::sha256_hex(dados.to_string().as_bytes());
    let chave = if motor_contrato::contrato::comando(nome).is_some_and(|x| x.muda_estado) {
        let k = comandos::chave(srv, &a.pessoa, rota, cliente, no, nome)
            .map_err(|e| Box::new(e.into_response()))?;
        if cliente.is_some()
            && let Some((_, resp_json)) = comandos::verificar_idempotencia_http(
                srv,
                &a.pessoa,
                "POST",
                rota,
                &k,
                &corpo_sha256,
            )
            .map_err(|e| Box::new(e.into_response()))?
            && let Ok(mut v) = serde_json::from_str::<Value>(&resp_json)
        {
            v["repetida"] = json!(true);
            return Ok(v);
        }
        Some(k)
    } else {
        None
    };
    if let Some(cv) = corpo_visto {
        validar_visto_ate(srv, a, cv).map_err(|e| Box::new(e.into_response()))?;
    }
    let resp = executar_com_chave(srv, no, nome, dados, chave.clone(), None).await?;
    if cliente.is_some()
        && let Some(ref k) = chave
    {
        comandos::salvar_idempotencia_http(
            srv,
            &a.pessoa,
            "POST",
            rota,
            k,
            &corpo_sha256,
            200,
            &resp.to_string(),
        );
    }
    Ok(resp)
}

/// R2: quando o servidor envia `sessao.abrir` sem `/perfil` (nenhuma conta registrada para
/// o provedor no núcleo) e o motor recusa com `contrato.campo_invalido` em `/perfil`, traduz para
/// `422 conta.nenhuma_elegivel` com mensagem clara ao usuário em vez do detalhe interno `/perfil`.
async fn traduzir_erro_sem_perfil(resp: Response, agente: &str, sem_perfil: bool) -> Response {
    if !sem_perfil || agente.is_empty() || resp.status() != StatusCode::BAD_REQUEST {
        return resp;
    }
    let msg_sem_conta = format!(
        "Sem conta disponível para o agente '{agente}'. Conecte uma conta nas Configurações."
    );
    let (partes, corpo) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(corpo, 64 * 1024).await else {
        return ErroApi::novo(422, "conta.nenhuma_elegivel", &msg_sem_conta, false).into_response();
    };
    let eh_perfil_ausente = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .is_some_and(|v| {
            let cod = v["erro"]["codigo"].as_str().unwrap_or_default();
            let campo = v["erro"]["detalhes"]["campo"].as_str().unwrap_or_default();
            let msg = v["erro"]["mensagem"].as_str().unwrap_or_default();
            cod == "contrato.campo_invalido" && (campo == "/perfil" || msg.contains("/perfil"))
        });
    if eh_perfil_ausente {
        return ErroApi::novo(422, "conta.nenhuma_elegivel", &msg_sem_conta, false).into_response();
    }
    Response::from_parts(partes, axum::body::Body::from(bytes))
}

enum ErroAberturaNo {
    /// O próprio motor respondeu `ok: false` para esta chave de idempotência.
    RecusaDoNo { codigo: String, resp: Box<Response> },
    /// O motor confirmou `recebido`, mas o prazo estourou (`202 Accepted`).
    EmAndamento(Box<Response>),
    /// Falha local/transporte antes de resposta do motor (`503`, `504`, `429`, etc.).
    Local(Box<Response>),
}

async fn executar_abertura_com_chave(
    srv: &Arc<Srv>,
    no: &str,
    dados: Value,
    chave: Option<String>,
    abertura_id: Option<u64>,
) -> Result<Value, ErroAberturaNo> {
    match comandos::encaminhar_com_abertura(
        srv,
        no,
        "sessao.abrir",
        dados,
        chave,
        prazo(srv, "sessao.abrir"),
        abertura_id,
    )
    .await
    {
        Ok(Resultado::Resposta(v)) => {
            if v["ok"] == true {
                Ok(v)
            } else {
                let err = ErroApi::do_no(&v["erro"]);
                let codigo = err.codigo.clone();
                Err(ErroAberturaNo::RecusaDoNo {
                    codigo,
                    resp: Box::new(err.into_response()),
                })
            }
        }
        Ok(Resultado::EmAndamento { chave }) => Err(ErroAberturaNo::EmAndamento(Box::new(
            (
                StatusCode::ACCEPTED,
                axum::Json(json!({"ok": true, "situacao": "em_andamento", "chave": chave})),
            )
                .into_response(),
        ))),
        Err(e) => Err(ErroAberturaNo::Local(Box::new(e.into_response()))),
    }
}

/// Guarda RAII que limpa ou arquiva `srv.em_voo[no]` se `abrir_sessao_com_impl` for cancelada
/// no meio de um `.await` (ex.: timeout de 15 s da entrega da Caixa ou queda do cliente HTTP),
/// preservando S-23 / Sonda H sem deixar abertura zumbi bloqueando o nó.
struct GuardaAberturaEmVoo {
    srv: Arc<Srv>,
    no: String,
    abertura_id: u64,
    abertura_anterior: Option<crate::AberturaEmVoo>,
    ativa: bool,
}

impl GuardaAberturaEmVoo {
    fn desarmar(&mut self) -> Option<crate::AberturaEmVoo> {
        self.ativa = false;
        self.abertura_anterior.take()
    }
}

impl Drop for GuardaAberturaEmVoo {
    fn drop(&mut self) {
        if !self.ativa {
            return;
        }
        let mut notificar = false;
        {
            let mut mapa = travar(&self.srv.em_voo);
            if mapa
                .get(&self.no)
                .is_some_and(|cur| cur.id == self.abertura_id)
            {
                if let Some(mut orig) = self.abertura_anterior.take() {
                    if let Some(atual) = mapa.get(&self.no) {
                        for cid in &atual.cmd_ids {
                            if !orig.cmd_ids.contains(cid) {
                                orig.cmd_ids.push(cid.clone());
                            }
                        }
                    }
                    if self
                        .srv
                        .conexao(&self.no)
                        .is_some_and(|c| c.geracao != orig.geracao_conexao)
                    {
                        orig.reconectou_em
                            .get_or_insert_with(std::time::Instant::now);
                    }
                    mapa.insert(self.no.clone(), orig);
                } else if let Some(removida) = mapa.remove(&self.no) {
                    self.srv.arquivar_abertura_tardia(&self.no, removida);
                    notificar = true;
                }
            }
        }
        {
            let mut fvoo = travar(&self.srv.ferramentas_em_voo);
            if fvoo.get(&self.no).is_some_and(|f| f.sessao.is_none()) {
                fvoo.remove(&self.no);
            }
        }
        if notificar {
            self.srv.notificar_abertura(&self.no);
        }
    }
}

async fn executar_com_chave(
    srv: &Arc<Srv>,
    no: &str,
    nome: &str,
    dados: Value,
    chave: Option<String>,
    abertura_id: Option<u64>,
) -> Result<Value, Box<Response>> {
    match comandos::encaminhar_com_abertura(
        srv,
        no,
        nome,
        dados,
        chave,
        prazo(srv, nome),
        abertura_id,
    )
    .await
    {
        Ok(Resultado::Resposta(v)) => {
            if v["ok"] == true {
                Ok(v)
            } else {
                Err(Box::new(ErroApi::do_no(&v["erro"]).into_response()))
            }
        }
        Ok(Resultado::EmAndamento { chave }) => Err(Box::new(
            (
                StatusCode::ACCEPTED,
                axum::Json(json!({"ok": true, "situacao": "em_andamento", "chave": chave})),
            )
                .into_response(),
        )),
        Err(e) => Err(Box::new(e.into_response())),
    }
}

fn resposta_ok(v: &Value) -> Response {
    let mut r = json!({"ok": true, "resultado": v["resultado"]});
    if v["repetida"] == true {
        r["repetida"] = json!(true);
    }
    (StatusCode::OK, axum::Json(r)).into_response()
}

// ------------------------------------------------------------ saúde

async fn saude(State(srv): State<Arc<Srv>>) -> Response {
    match srv.banco.saude() {
        Ok(()) => (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({"ok": false})),
        )
            .into_response(),
    }
}

pub(crate) async fn eu(
    State(_srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    ok(
        json!({"ok": true, "pessoa": a.pessoa, "nome": a.nome, "papel": a.papel, "tipo_ator": a.tipo_ator}),
    )
}

// ------------------------------------------------------------ pareamento

/// M14: impede que conta `so_apps` (ou ator com escopo `so_apps`) acesse pareamento e gestão de nós.
async fn exigir_nao_so_apps(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta só de apps não tem acesso a pareamento e gestão de nós.",
            false,
        ));
    }
    let pessoa_norm = ator.pessoa.trim().to_ascii_lowercase();
    let conta: Option<(String, String)> = sqlx::query_as(
        "SELECT escopo_acesso, estado FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler auth_contas: {e}")))?;
    match conta {
        Some((escopo, _)) if escopo == "so_apps" => Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta só de apps não tem acesso a pareamento e gestão de nós.",
            false,
        )),
        Some((escopo, estado))
            if escopo == "completo"
                && (estado == "ativa"
                    || (estado == "convite_pendente"
                        && srv.cfg.token_pessoa_teste_permitido())) =>
        {
            Ok(())
        }
        Some((_, estado)) if estado != "ativa" => Err(ErroApi::proibido("Conta sem acesso ativo.")),
        Some(_) => Err(ErroApi::proibido("Esta rota exige acesso completo.")),
        None if !ator.humano() || srv.cfg.token_pessoa_teste_permitido() => Ok(()),
        None => Err(ErroApi::proibido("Conta sem acesso ativo.")),
    }
}

/// Alfabeto sem letras ambíguas (Crockford): 32 símbolos, 5 bits cada.
const ALFABETO: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// S-12: 12 símbolos de 5 bits = 60 bits, em grupos `XXXX-XXXX-XXXX`.
fn novo_codigo() -> Result<String, String> {
    let b = util::aleatorio::<12>()?;
    let s: Vec<u8> = b.iter().map(|x| ALFABETO[usize::from(x & 31)]).collect();
    let s = String::from_utf8_lossy(&s).into_owned();
    Ok(format!("{}-{}-{}", &s[0..4], &s[4..8], &s[8..12]))
}

pub(crate) async fn gerar_codigo(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    if !a.humano() {
        return Err(ErroApi::proibido("Só pessoa pede código de pareamento."));
    }
    let codigo = novo_codigo().map_err(|e| ErroApi::interno(&e))?;
    let expira = util::agora_unix() + i64::try_from(srv.cfg.validade_codigo_s).unwrap_or(600);
    let expira_em = time::OffsetDateTime::from_unix_timestamp(expira)
        .map(util::hora_de)
        .unwrap_or_default();
    let resumo = resumo_codigo(&codigo);
    let reg = Codigo {
        resumo: resumo.clone(),
        criador: a.pessoa.clone(),
        expira_unix: expira,
        expira_em: expira_em.clone(),
        usado: false,
    };
    srv.banco
        .gravar(CODIGOS, &resumo, &reg)
        .map_err(|e| ErroApi::interno(&e))?;
    srv.banco.auditar(
        json!({"tipo": "pareamento.codigo_criado", "pessoa": a.pessoa, "expira_em": expira_em}),
    );
    // O código em claro só sai nesta resposta (e no convite, que o leva junto: I3).
    let endereco = srv.endereco_publico();
    let convite = crate::convite::formatar(
        &endereco,
        &codigo,
        &srv.chave.publica(),
        srv.raiz_tls_nos.as_deref(),
    );
    ok(
        json!({"ok": true, "codigo": codigo, "expira_em": expira_em, "endereco": endereco, "convite": convite}),
    )
}

pub(crate) async fn listar_pareamentos(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    let ts: Vec<(String, Tentativa)> = srv
        .banco
        .listar(TENTATIVAS)
        .map_err(|e| ErroApi::interno(&e))?;
    let agora = util::agora_unix();
    let lista: Vec<Value> = ts
        .into_iter()
        .map(|(_, t)| t)
        .filter(|t| t.estado == "aguardando_confirmacao" && t.expira_unix > agora && (t.criador == a.pessoa || a.admin()))
        .filter(|t| travar(&srv.esperas).contains_key(&t.tentativa))
        .map(|t| {
            let expira_em = time::OffsetDateTime::from_unix_timestamp(t.expira_unix)
                .map(util::hora_de)
                .unwrap_or_default();
            json!({"tentativa": t.tentativa, "impressao_digital": t.impressao_digital, "maquina": t.maquina, "usuario": t.usuario, "motor": t.motor, "criador": t.criador, "criada_em": t.criada_em, "expira_em": expira_em})
        })
        .collect();
    ok(json!({"ok": true, "pareamentos": lista}))
}

async fn tentativa_decidivel(srv: &Srv, a: &Ator, id: &str) -> Result<Tentativa, ErroApi> {
    exigir_nao_so_apps(srv, a).await?;
    if !a.humano() {
        return Err(ErroApi::proibido("Só pessoa confirma pareamento."));
    }
    let t: Tentativa = srv
        .banco
        .ler(TENTATIVAS, id)
        .map_err(|e| ErroApi::interno(&e))?
        .ok_or_else(|| ErroApi::nao_encontrado("Tentativa desconhecida."))?;
    if t.criador != a.pessoa && !a.admin() {
        return Err(ErroApi::proibido(
            "Só quem criou o código (ou administrador) decide.",
        ));
    }
    if t.estado != "aguardando_confirmacao" || !travar(&srv.esperas).contains_key(id) {
        return Err(ErroApi::novo(
            409,
            "pareamento.nao_pendente",
            "A tentativa não está mais aguardando confirmação.",
            false,
        ));
    }
    Ok(t)
}

/// S-14: confirmação com a impressão digital exata, em tempo constante;
/// código consumido e nó gravado numa transação só.
pub(crate) async fn confirmar_pareamento(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    let d = corpo(&b)?;
    let t = tentativa_decidivel(&srv, &a, &id).await?;
    let Some(impressao) = d["impressao_digital"].as_str() else {
        return Err(ErroApi::invalido("Falta impressao_digital."));
    };
    if !util::iguais(impressao.as_bytes(), t.impressao_digital.as_bytes()) {
        srv.banco.auditar(
            json!({"tipo": "pareamento.impressao_divergente", "tentativa": id, "pessoa": a.pessoa}),
        );
        return Err(ErroApi::novo(
            409,
            "pareamento.impressao_divergente",
            "A impressão digital não confere.",
            false,
        ));
    }
    let no = util::novo_id("no").map_err(|e| ErroApi::interno(&e))?;
    let registro = No {
        no: no.clone(),
        chave_publica: t.chave_publica.clone(),
        impressao_digital: t.impressao_digital.clone(),
        dono: t.criador.clone(),
        autorizados: Vec::new(),
        estado: "ativo".into(),
        maquina: t.maquina.clone(),
        nome: None,
        usuario: t.usuario.clone(),
        motor: Some(t.motor.clone()),
        ultimo_seq: 0,
        epoca: None,
        versao_incompativel: false,
        ultimo_no_estado: None,
        sinal_de_vida: None,
        criado_em: util::agora(),
    };
    let quem = a.pessoa.clone();
    let cod_resumo = t.codigo_resumo.clone();
    let id_tx = id.clone();
    let no_tx = no.clone();
    srv.banco
        .transacao(move |tx| {
            let mut cod: Codigo = banco::ler(tx, CODIGOS, &cod_resumo)?.ok_or("código sumiu")?;
            if cod.usado || cod.expira_unix <= util::agora_unix() {
                return Err("código já usado ou vencido".into());
            }
            cod.usado = true;
            banco::gravar(tx, CODIGOS, &cod_resumo, &cod)?;
            let mut tt: Tentativa = banco::ler(tx, TENTATIVAS, &id_tx)?.ok_or("tentativa sumiu")?;
            if tt.estado != "aguardando_confirmacao" {
                return Err("tentativa não pendente".into());
            }
            tt.estado = "confirmada".into();
            tt.no = Some(no_tx.clone());
            banco::gravar(tx, TENTATIVAS, &id_tx, &tt)?;
            banco::gravar(tx, NOS, &no_tx, &registro)?;
            banco::auditar(tx, &json!({"tipo": "pareamento.confirmado", "tentativa": id_tx, "no": no_tx, "dono": registro.dono, "por": quem}))
        })
        .map_err(|_| ErroApi::novo(409, "pareamento.nao_pendente", "O código já foi usado ou venceu.", false))?;
    if let Some(e) = travar(&srv.esperas).remove(&id) {
        let _ = e.decisao.send(Decisao::Confirmada { no: no.clone() });
    }
    let _ = crate::agentes_contas::garantir_no_em_nos_usuarios_so(&srv, &no).await;
    ok(json!({"ok": true, "no": no}))
}

pub(crate) async fn recusar_pareamento(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    tentativa_decidivel(&srv, &a, &id).await?;
    if let Some(e) = travar(&srv.esperas).remove(&id) {
        let _ = e.decisao.send(Decisao::Recusada);
    }
    srv.banco
        .auditar(json!({"tipo": "pareamento.recusado", "tentativa": id, "por": a.pessoa}));
    ok(json!({"ok": true}))
}

// ------------------------------------------------------------ nós

pub(crate) async fn listar_nos(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    let nos: Vec<(String, No)> = srv.banco.listar(NOS).map_err(|e| ErroApi::interno(&e))?;
    let mut lista = Vec::new();
    for (_, n) in nos {
        let usa = pode_usar_no(&a, &n);
        if !usa && !a.admin() {
            continue;
        }
        let conectado = srv.conexao(&n.no).is_some_and(|c| !*c.fechada.borrow());
        let estado_conexao = if n.estado != "ativo" {
            "revogado"
        } else if n.versao_incompativel && conectado {
            "versao_incompativel"
        } else if conectado {
            "conectado"
        } else {
            "desconectado"
        };
        let mut v = json!({"no": n.no, "dono": n.dono, "maquina": n.maquina, "nome": n.nome, "usuario": n.usuario, "estado": n.estado,
            "estado_conexao": estado_conexao, "versao_incompativel": n.versao_incompativel, "impressao_digital": n.impressao_digital,
            "motor": n.motor, "sinal_de_vida": n.sinal_de_vida});
        if usa {
            v["ultimo_no_estado"] = n.ultimo_no_estado.clone().unwrap_or(Value::Null);
            v["ultimo_seq"] = json!(n.ultimo_seq);
            v["epoca"] = json!(n.epoca);
        }
        if n.dono == a.pessoa || a.admin() {
            v["autorizados"] = json!(n.autorizados);
        }
        lista.push(v);
    }
    ok(json!({"ok": true, "nos": lista}))
}

/// S-19: grava `revogado`, manda `recusado` assinado e derruba o canal.
pub(crate) async fn revogar_no(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    if !a.humano() {
        return Err(ErroApi::proibido("Só pessoa revoga nó."));
    }
    let n = ler_no(&srv, &no)?;
    if n.dono != a.pessoa && !a.admin() {
        return Err(ErroApi::proibido(
            "Só o dono do nó ou administrador revoga.",
        ));
    }
    let no_tx = no.clone();
    let por_tx = a.pessoa.clone();
    srv.banco
        .transacao(move |tx| {
            let mut n: No = banco::ler(tx, NOS, &no_tx)?.ok_or("nó sumiu")?;
            n.estado = "revogado".into();
            banco::gravar(tx, NOS, &no_tx, &n)?;
            banco::auditar(
                tx,
                &json!({"tipo": "no.revogado", "no": no_tx, "por": por_tx}),
            )
        })
        .map_err(|e| ErroApi::interno(&e))?;
    // C10-19.6 / TC10-14 + H13: marca revogado_em em `nos_usuarios_so` (gatilho marca perfis
    // `ausente` e cancela logins) e recomputa o estado das contas afetadas neste nó.
    let pool = srv.banco.pool_nucleo();
    let contas_no: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT conta_id FROM agentes_contas_perfis WHERE no_id = ?1")
            .bind(&no)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let _ = sqlx::query(
        "UPDATE nos_usuarios_so SET revogado_em = COALESCE(revogado_em, ?1) WHERE no_id = ?2",
    )
    .bind(util::agora_unix())
    .bind(&no)
    .execute(pool)
    .await;
    for cid in contas_no {
        let _ = crate::agentes_contas::recomputar_estado_conta(&srv, &cid).await;
    }
    // S-19, S-28: as credenciais de ferramentas das sessões do nó caem.
    let no_rev = no.clone();
    crate::ferramentas::revogar(&srv, "no.revogado", move |c| c.no == no_rev);
    let mut derrubada = false;
    if let Some(con) = srv.conexao(&no) {
        derrubada = con.saida.send(Saida::Revogar).is_ok();
        let mut f = con.fechada.clone();
        let _ = tokio::time::timeout(Duration::from_secs(5), f.wait_for(|x| *x)).await;
    }
    ok(json!({"ok": true, "no": no, "estado": "revogado", "conexao_derrubada": derrubada}))
}

/// Leo: teto do nome de exibição da máquina, em caracteres.
pub(crate) const TETO_NOME_NO: usize = 40;

/// Leo: `nome` do corpo de `PATCH /api/v1/nos/{no}`. `null` ou texto vazio limpam (a tela
/// volta ao hostname); o resto tem de ser texto de `1..=40` caracteres depois do `trim`, sem
/// controle nem marca invisível (M-73).
pub(crate) fn nome_no_do_corpo(d: &Value) -> Result<Option<String>, ErroApi> {
    let invalido = || {
        ErroApi::invalido(&format!(
            "nome: texto de 1 a {TETO_NOME_NO} caracteres, sem caractere de controle nem invisível, ou null para voltar ao hostname."
        ))
    };
    match d.get("nome") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.chars().count() > TETO_NOME_NO
                || s.chars().any(char::is_control)
                || crate::agentes_url::contem_char_proibido_m73(s)
            {
                return Err(invalido());
            }
            Ok(Some(s.to_owned()))
        }
        _ => Err(invalido()),
    }
}

/// Leo: só pessoa, e só o dono do nó ou administrador, muda o nome de exibição.
pub(crate) async fn renomear_no(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    if !a.humano() {
        return Err(ErroApi::proibido("Só pessoa renomeia máquina."));
    }
    let nome = nome_no_do_corpo(&corpo(&b)?)?;
    let n = ler_no(&srv, &no)?;
    if n.dono != a.pessoa && !a.admin() {
        return Err(ErroApi::proibido(
            "Só o dono da máquina ou administrador muda o nome dela.",
        ));
    }
    ok(efetivar_renomear_no(
        &srv, &no, nome, &a.pessoa, None, false,
    )?)
}

/// Miolo de `PATCH /api/v1/nos/{no}` depois de conferir quem pede (Leo), também usado por
/// `servico operar no renomear`, com `origem` na auditoria. `ensaiar` só lê e diz o que
/// mudaria.
pub(crate) fn efetivar_renomear_no(
    srv: &Srv,
    no: &str,
    nome: Option<String>,
    por: &str,
    origem: Option<&str>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let n = ler_no(srv, no)?;
    if ensaiar {
        return Ok(json!({
            "ok": true, "ensaio": true, "no": no, "antes": n.nome, "nome": nome,
            "maquina": n.maquina,
        }));
    }
    let no_tx = no.to_owned();
    let por_tx = por.to_owned();
    let nome_tx = nome.clone();
    let origem_tx = origem.map(str::to_owned);
    srv.banco
        .transacao(move |tx| {
            let mut n: No = banco::ler(tx, NOS, &no_tx)?.ok_or("nó sumiu")?;
            let antes = n.nome.take();
            n.nome = nome_tx.clone();
            banco::gravar(tx, NOS, &no_tx, &n)?;
            let mut reg = json!({"tipo": "no.renomeado", "no": no_tx, "por": por_tx, "antes": antes, "nome": nome_tx});
            if let Some(o) = &origem_tx {
                reg["origem"] = Value::String(o.clone());
            }
            banco::auditar(tx, &reg)
        })
        .map_err(|e| ErroApi::interno(&e))?;
    Ok(json!({"ok": true, "no": no, "nome": nome, "maquina": n.maquina}))
}

/// S-21: só o dono ou administrador muda `autorizados`.
pub(crate) async fn autorizados(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    if !a.humano() {
        return Err(ErroApi::proibido("Só pessoa muda autorizados."));
    }
    let d = corpo(&b)?;
    let lista = parsear_autorizados(&d)?;
    let n = ler_no(&srv, &no)?;
    if n.dono != a.pessoa && !a.admin() {
        return Err(ErroApi::proibido(
            "Só o dono do nó ou administrador muda autorizados.",
        ));
    }
    // CM-4.1: o usuário do SO fixado no pareamento mora em `nos_usuarios_so` (espelho do nó).
    let _ = crate::agentes_contas::garantir_no_em_nos_usuarios_so(&srv, &no).await?;
    let mut lista_unica: Vec<String> = Vec::with_capacity(lista.len());
    for p in &lista {
        if !lista_unica.contains(p) {
            lista_unica.push(p.clone());
        }
    }
    let lista_json =
        serde_json::to_string(&lista_unica).map_err(|e| ErroApi::interno(&e.to_string()))?;
    let no_tx = no.clone();
    let por_tx = a.pessoa.clone();
    let lista_tx = lista_unica.clone();
    let r = srv.banco.transacao(move |tx| {
        let mut n: No = banco::ler(tx, NOS, &no_tx)?.ok_or("nó sumiu")?;
        {
            let (conn, rt) = tx.conexao();
            if let Some(quem) = rt.block_on(autorizado_fora_do_usuario_so(
                conn,
                &no_tx,
                &n.dono,
                &lista_json,
            ))? {
                return Ok(Err(quem));
            }
            rt.block_on(espelhar_autorizados_so(conn, &no_tx, &por_tx, &lista_json))?;
        }
        n.autorizados = lista_tx.clone();
        banco::gravar(tx, NOS, &no_tx, &n)?;
        banco::auditar(
            tx,
            &json!({"tipo": "no.autorizados", "no": no_tx, "por": por_tx, "autorizados": lista_tx}),
        )?;
        Ok(Ok(()))
    });
    match r {
        Ok(Ok(())) => ok(json!({"ok": true, "autorizados": lista_unica})),
        Ok(Err(quem)) => {
            srv.banco.auditar(json!({"tipo": "no.autorizados_recusado", "no": no, "por": a.pessoa, "pessoa": quem, "motivo": "no.isolamento_usuario_so"}));
            Err(ErroApi::novo(
                403,
                "no.isolamento_usuario_so",
                "O usuário do sistema operacional deste nó pertence a outra pessoa; só ela ou o dono podem usá-lo.",
                false,
            ))
        }
        Err(e) => Err(ErroApi::interno(&e)),
    }
}

/// `CM-4.2`/`CM-4.3` (A7): a lista de quais usuários do SO pertencem a cada pessoa é a coluna
/// `auth_contas.usuario_so`, gravada só pela administração (`/api/v1/config/pessoas`). Devolve a
/// primeira pessoa da lista (fora o dono) que NÃO pode ser autorizada no nó.
///
/// Servidor compartilhado = há ao menos uma conta com `usuario_so` na configuração do
/// administrador. Nele, só passa quem é dono do nó ou a conta (`completo`, `ativa`) cujo
/// `usuario_so` é o fixado no pareamento: autorizar outra pessoa num nó cujo usuário pertence a
/// outro dono (ou a ninguém) é `403`, e nó sem espelho em `nos_usuarios_so` também (falha fechada).
/// Sem nenhuma conta com `usuario_so` (servidor de uma pessoa só ou modo de teste com tokens de
/// configuração), a regra não tem lista contra o que conferir e segue a S-22 do Caderno 1.
async fn autorizado_fora_do_usuario_so(
    conn: &mut sqlx::SqliteConnection,
    no: &str,
    dono: &str,
    lista_json: &str,
) -> Result<Option<String>, String> {
    let compartilhado: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth_contas WHERE usuario_so IS NOT NULL LIMIT 1)",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    if compartilhado == 0 {
        return Ok(None);
    }
    let fixado: Option<String> = sqlx::query_scalar(
        "SELECT usuario_so_fixado FROM nos_usuarios_so WHERE no_id = ?1 AND revogado_em IS NULL LIMIT 1",
    )
    .bind(no)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let Some(fixado) = fixado else {
        // Sem usuário fixado conhecido não há como provar o isolamento: só o dono passa.
        let outro: Option<String> =
            sqlx::query_scalar("SELECT value FROM json_each(?1) WHERE value != ?2 LIMIT 1")
                .bind(lista_json)
                .bind(dono)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
        return Ok(outro);
    };
    sqlx::query_scalar(
        "SELECT j.value FROM json_each(?1) j \
          WHERE j.value != ?2 \
            AND NOT EXISTS ( \
                SELECT 1 FROM auth_contas c \
                 WHERE c.pessoa = j.value \
                   AND c.usuario_so = ?3 \
                   AND c.escopo_acesso = 'completo' \
                   AND c.estado = 'ativa' \
            ) \
          LIMIT 1",
    )
    .bind(lista_json)
    .bind(dono)
    .bind(&fixado)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())
}

/// Espelha a lista em `nos_autorizados_so` (os gatilhos A7 de navegador e contas de agente leem
/// dali). Só entra quem os gatilhos da `049` aceitam; quem sai da lista sai do espelho.
async fn espelhar_autorizados_so(
    conn: &mut sqlx::SqliteConnection,
    no: &str,
    por: &str,
    lista_json: &str,
) -> Result<(), String> {
    let existe: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM nos_usuarios_so WHERE no_id = ?1 LIMIT 1")
            .bind(no)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
    if existe.is_none() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM nos_autorizados_so \
          WHERE no_id = ?1 AND pessoa NOT IN (SELECT value FROM json_each(?2))",
    )
    .bind(no)
    .bind(lista_json)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO nos_autorizados_so (no_id, pessoa, autorizado_por, autorizado_em) \
         SELECT ?1, j.value, ?3, ?4 FROM json_each(?2) j \
          WHERE EXISTS ( \
                SELECT 1 FROM nos_usuarios_so n \
                  JOIN auth_contas c ON c.pessoa = j.value \
                 WHERE n.no_id = ?1 \
                   AND c.escopo_acesso = 'completo' \
                   AND (j.value = n.dono_pessoa \
                        OR (c.usuario_so IS NOT NULL AND c.usuario_so = n.usuario_so_fixado)) \
          ) \
         ON CONFLICT(no_id, pessoa) DO NOTHING",
    )
    .bind(no)
    .bind(lista_json)
    .bind(por)
    .bind(util::agora_unix())
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) async fn estado_no(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    no_utilizavel(&srv, &a, &no)?;
    match executar(&srv, &a, "no.estado", &c, &no, "no.estado", json!({})).await {
        Ok(v) => {
            guardar_retrato_completo(&srv, &no, &v["resultado"]);
            crate::nos_metricas::registrar_de_no_estado(&srv, &no, &v["resultado"]).await;
            crate::distribuicao_rotas::vincular_areas_padrao_do_no(&srv, &no, &v["resultado"]).await;
            crate::distribuicao_rotas::conferir_prontidao_distribuicao_no(&srv, &no, &v["resultado"]).await;
            Ok(resposta_ok(&v))
        }
        Err(r) => Ok(*r),
    }
}

/// Teto do retrato completo guardado no registro do nó (a política tem listas de pastas).
const TETO_RETRATO_NO: usize = 256 * 1024;

/// O retrato completo só chega pelo comando `no.estado` (o evento de 30 s é o reduzido):
/// guarda-o no registro do nó, junto do último sinal de vida, sem mexer em `sinal_de_vida`
/// (que é hora de evento) nem em `ultimo_seq`. Falha só registra: a resposta já saiu do nó.
pub(crate) fn guardar_retrato_completo(srv: &Srv, no: &str, retrato: &Value) {
    if !retrato.is_object() || retrato.to_string().len() > TETO_RETRATO_NO {
        return;
    }
    let no_tx = no.to_owned();
    let retrato_tx = retrato.clone();
    if let Err(e) = srv.banco.transacao(move |tx| {
        let Some(mut n) = banco::ler::<No>(tx, NOS, &no_tx)? else {
            return Ok(());
        };
        n.ultimo_no_estado = Some(projecao::mesclar_retrato_no(
            n.ultimo_no_estado.as_ref(),
            &retrato_tx,
        ));
        banco::gravar(tx, NOS, &no_tx, &n)
    }) {
        util::registrar(&format!(
            "nó {no}: falha ao guardar o retrato completo: {e}"
        ));
    }
}

struct GuardaSondaEmVoo {
    srv: Arc<Srv>,
    chave: (String, String),
}

impl Drop for GuardaSondaEmVoo {
    fn drop(&mut self) {
        travar(&self.srv.sondas_em_voo).remove(&self.chave);
    }
}

async fn sondar_coalescida(srv: &Arc<Srv>, no: &str, agente: &str) -> Result<Value, ErroApi> {
    let chave = (no.to_owned(), agente.to_owned());
    let mut rx = {
        let mut mapa = travar(&srv.sondas_em_voo);
        if let Some(existente) = mapa.get(&chave) {
            existente.clone()
        } else {
            let (tx, rx) = tokio::sync::watch::channel(None);
            mapa.insert(chave.clone(), rx.clone());
            let srv_t = srv.clone();
            let no_t = no.to_owned();
            let ag_t = agente.to_owned();
            let chave_t = chave.clone();
            tokio::spawn(async move {
                let guarda = GuardaSondaEmVoo {
                    srv: srv_t.clone(),
                    chave: chave_t,
                };
                let res = match comandos::encaminhar(
                    &srv_t,
                    &no_t,
                    "agente.sondar",
                    json!({"agente": ag_t}),
                    None,
                    prazo(&srv_t, "agente.sondar"),
                )
                .await
                {
                    Ok(Resultado::Resposta(v)) => {
                        if v["ok"] == true {
                            Ok(v)
                        } else {
                            Err(ErroApi::do_no(&v["erro"]))
                        }
                    }
                    Ok(Resultado::EmAndamento { .. }) => Err(ErroApi::novo(
                        503,
                        "no_desconectado",
                        "O nó não respondeu dentro do prazo.",
                        true,
                    )),
                    Err(e) => Err(e),
                };
                drop(guarda);
                let _ = tx.send(Some(res));
            });
            rx
        }
    };
    match rx.wait_for(|v| v.is_some()).await {
        Ok(v) => match v.as_ref() {
            Some(res) => res.clone(),
            None => Err(ErroApi::interno("sondagem sem resultado")),
        },
        Err(_) => Err(ErroApi::interno("sondagem interrompida")),
    }
}

pub(crate) async fn sondar(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    exigir_nao_so_apps(&srv, &a).await?;
    let d = corpo(&b)?;
    no_utilizavel(&srv, &a, &no)?;
    let Some(agente) = d["agente"].as_str().filter(|s| util::id_valido(s)) else {
        return Err(ErroApi::invalido("Falta agente."));
    };
    match sondar_coalescida(&srv, &no, agente).await {
        Ok(v) => Ok(resposta_ok(&v)),
        Err(e) => Err(e),
    }
}

// ------------------------------------------------------------ sessões

/// S-8: com pessoa, a origem é sempre `pessoa`; com serviço, `pessoa` é
/// recusada e só `aplicativo`, `colega` ou `rotina` passam.
fn origem(a: &Ator, pedido: &mut Value) -> Result<(), ErroApi> {
    if a.humano() {
        pedido["origem"] = json!("pessoa");
        return Ok(());
    }
    match pedido["origem"].as_str() {
        Some("aplicativo" | "colega" | "rotina") => Ok(()),
        Some("pessoa") => Err(ErroApi::proibido(
            "Credencial de serviço não fala como pessoa (M-20).",
        )),
        _ => Err(ErroApi::invalido("origem: aplicativo, colega ou rotina.")),
    }
}

/// Abertura com `primeiro_pedido.anexos_ids` (a Caixa com anexo). O `primeiro_pedido` normal
/// vai dentro do `sessao.abrir`, mas o anexo só pode ser gravado no nó para uma sessão que já
/// existe. Então: (1) abre a sessão sem o pedido, pela mesma `abrir_sessao_com`; (2) manda o
/// pedido pela mesma `enviar_na_sessao` da rota de mensagens, que entrega os anexos ao nó.
///
/// A resposta é a da abertura, com `primeiro_pedido: {situacao, resultado?}`. Se o envio
/// falhar, a resposta é o erro do envio: a sessão fica aberta sem pedido e a pessoa manda de
/// novo. Com a mesma `Idempotency-Key`, a repetição reencontra a mesma sessão (a abertura é
/// idempotente) e o envio também (o nó guarda o resultado pela chave).
/// Cabeçalho da resposta de erro de [`abrir_com_anexos`] quando a sessão abriu e só o envio do
/// primeiro pedido falhou: traz o id da sessão que ficou aberta.
pub const CABECALHO_SESSAO_ABERTA: &str = "x-orq-sessao-aberta";

async fn abrir_com_anexos(srv: Arc<Srv>, a: Ator, c: HeaderMap, no: String, mut d: Value) -> R {
    texto_no_limite(&srv, &d["primeiro_pedido"])?;
    if !a.humano() {
        return Err(ErroApi::proibido(
            "Só uma pessoa manda anexo por referência.",
        ));
    }
    let mut primeiro = d
        .as_object_mut()
        .and_then(|o| o.remove("primeiro_pedido"))
        .unwrap_or(Value::Null);
    // A forma dos ids é conferida antes de abrir: pedido malformado não deixa sessão vazia.
    let ids_ok = primeiro["anexos_ids"].as_array().is_some_and(|l| {
        l.len() <= crate::m1_midias::MAX_ANEXOS_POR_PEDIDO && l.iter().all(Value::is_string)
    });
    if !primeiro.is_object() || !ids_ok {
        return Err(ErroApi::invalido(
            "anexos_ids deve ser uma lista de até 10 ids de anexo.",
        ));
    }
    // Pedido só com anexo: o nó exige `texto`, mesmo vazio.
    if primeiro.get("texto").is_none_or(Value::is_null) {
        primeiro["texto"] = json!("");
    }
    let aberta = abrir_sessao_com(srv.clone(), a.clone(), c.clone(), no, d).await?;
    if aberta.status() != StatusCode::OK {
        // `202`: a abertura ainda não assentou. Sem sessão não há para onde mandar o pedido;
        // a repetição com a mesma chave continua daqui.
        return Ok(aberta);
    }
    let (mut partes, corpo) = aberta.into_parts();
    let bytes = axum::body::to_bytes(corpo, 4 * 1024 * 1024)
        .await
        .map_err(|_| ErroApi::interno("abrir_com_anexos: corpo da abertura"))?;
    let mut v: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ErroApi::interno("abrir_com_anexos: resposta da abertura"))?;
    let sessao = v["resultado"]["sessao"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if !util::id_valido(&sessao) {
        return Err(ErroApi::interno("abrir_com_anexos: abertura sem sessão"));
    }
    match enviar_na_sessao(&srv, &a, &sessao, &primeiro, &c).await {
        Ok(env) => {
            v["primeiro_pedido"] = json!({"situacao": "enviado", "resultado": env["resultado"]});
        }
        Err(r) if r.status() == StatusCode::ACCEPTED => {
            v["primeiro_pedido"] = json!({"situacao": "em_andamento"});
        }
        Err(mut r) => {
            // A sessão já abriu: o erro do envio segue como resposta (código e corpo), e o
            // cabeçalho diz qual sessão ficou aberta, para quem chama não a deixar órfã (o
            // entregador da Caixa vincula a conversa e reenvia o pedido; R2).
            if let Ok(valor) = axum::http::HeaderValue::from_str(&sessao) {
                r.headers_mut().insert(CABECALHO_SESSAO_ABERTA, valor);
            }
            return Ok(*r);
        }
    }
    partes.headers.remove(axum::http::header::CONTENT_LENGTH);
    Ok(Response::from_parts(
        partes,
        axum::body::Body::from(v.to_string()),
    ))
}

const CAMPOS_ABRIR: &[&str] = &[
    "agente",
    "perfil",
    "pasta",
    "modo",
    "modelo",
    "esforco",
    "instrucoes",
    "primeiro_pedido",
    "reserva",
    "carregar_config_pessoal",
    "carregar_config_do_projeto",
];

pub(crate) async fn abrir_sessao(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = corpo(&b)?;
    abrir_sessao_da_rota(srv, a, c, no, d).await
}

/// Entrada das duas rotas de abertura (`/v1/nos/{no}/sessoes` e `/api/v1/sessoes`). Com
/// `primeiro_pedido.anexos_ids` (a Caixa com anexo) o arquivo só pode ser entregue a uma sessão
/// que já existe: abre sem o pedido, entrega e envia (`abrir_com_anexos`). Sem isso, é a
/// `abrir_sessao_com` de sempre. O despachante da equipe chama `abrir_sessao_com` direto: ator
/// de serviço não manda anexo por referência.
pub(crate) async fn abrir_sessao_da_rota(
    srv: Arc<Srv>,
    a: Ator,
    c: HeaderMap,
    no: String,
    d: Value,
) -> R {
    if d["primeiro_pedido"]
        .get("anexos_ids")
        .is_some_and(|v| !v.is_null())
    {
        return abrir_com_anexos(srv, a, c, no, d).await;
    }
    abrir_sessao_com(srv, a, c, no, d).await
}

/// Somente o adaptador ACP do Claude anuncia `sessionCapabilities.systemPrompt`;
/// outros agentes (antigravity, opencode, codex, grok, gemini) recusam `instrucoes`
/// anexadas com `agente.recurso_nao_suportado` na abertura da sessão.
fn agente_aceita_instrucoes_automaticas(agente: &str) -> bool {
    agente.trim().eq_ignore_ascii_case("claude")
}

/// Corpo de `POST /api/nos/{no}/sessoes`, reusável fora da rota (Fatia R, despachante da
/// equipe). Todas as conferências moram aqui e valem para qualquer chamador: área ativa (PS-C1),
/// nó autorizado ao ator (S-22), mãe/delegação, pasta presa na área, conta e uma abertura em voo
/// por nó (C-25). Quem chama só fornece o ator já resolvido e o corpo JSON já lido.
///
/// **A função confia no `Ator` recebido.** Ele só pode vir de: (a) a identidade autenticada
/// da rota (`Identidade::ator`), ou (b) o ator de serviço do adaptador da equipe
/// (`nucleo::despachante`), resolvido por `resolver_identidade_sync` a partir do dono do
/// pedido, agindo como esse dono (`pessoa_casca` dele) com `TipoAtor::Servico` e papel nunca
/// maior que o dele (hoje `Usuario` fixo: menor ou igual a qualquer dono). Nunca um
/// `Administrador` montado à mão nem um ator de outra pessoa.
pub(crate) async fn abrir_sessao_com(
    srv: Arc<Srv>,
    a: Ator,
    c: HeaderMap,
    no: String,
    d: Value,
) -> R {
    abrir_sessao_com_impl(srv, a, c, no, d, None).await
}

/// Abertura interna de sessão no failover cross-motor (`agentes_limites`): usa `TipoAtor::Servico`
/// (preserva `origem = "colega"` / never `"pessoa"`) mantendo todas as travas da rota e usando a
/// conta já selecionada pela fila/contingência (`permitir_conta_interna = true`).
pub(crate) async fn abrir_sessao_failover_servidor(
    srv: Arc<Srv>,
    pessoa: &str,
    c: HeaderMap,
    no: String,
    d: Value,
    conta_id: &str,
) -> R {
    abrir_sessao_interna_servidor(srv, pessoa, c, no, d, Some(conta_id)).await
}

/// Abertura interna de sessão pelo servidor (usada pelo failover cross-motor e pela troca inline
/// de agente, com `conta_id` opcional quando o provedor roda sem módulo de contas ativo).
pub(crate) async fn abrir_sessao_interna_servidor(
    srv: Arc<Srv>,
    pessoa: &str,
    c: HeaderMap,
    no: String,
    d: Value,
    conta_id: Option<&str>,
) -> R {
    let a = Ator {
        pessoa: pessoa.to_owned(),
        nome: String::new(),
        papel: crate::config::Papel::Usuario,
        tipo_ator: crate::config::TipoAtor::Servico,
        escopos: Vec::new(),
    };
    abrir_sessao_com_impl(srv, a, c, no, d, conta_id).await
}

/// Calcula o resumo de conteúdo usado na idempotência de `sessao.abrir`.
/// Quando o chamador não fixou `conta_id` nem `perfil`, o `perfil` resolvido
/// automaticamente pelo servidor não entra no hash, evitando falso `409` caso
/// uma conta rotacione entre retentativas com a mesma `Idempotency-Key`.
#[allow(clippy::too_many_arguments)]
fn resumo_conteudo_abertura(
    no: &str,
    dados: &Value,
    conta_id_efetiva: Option<&str>,
    perfil_req: Option<&str>,
    area: Option<&str>,
    sessao_mae: Option<&str>,
    delegacao: Option<&Value>,
    tarefa_id: Option<&str>,
    item_id: Option<i64>,
) -> String {
    let mut dados_resumo = dados.clone();
    if conta_id_efetiva.is_none()
        && perfil_req.is_none()
        && let Some(o) = dados_resumo.as_object_mut()
    {
        o.remove("perfil");
    }
    util::sha256_hex(
        serde_json::to_string(&json!([
            no,
            &dados_resumo,
            conta_id_efetiva,
            area,
            sessao_mae,
            delegacao,
            tarefa_id,
            item_id
        ]))
        .unwrap_or_default()
        .as_bytes(),
    )
}

async fn abrir_sessao_com_impl(
    srv: Arc<Srv>,
    a: Ator,
    c: HeaderMap,
    no: String,
    d: Value,
    conta_failover_interna: Option<&str>,
) -> R {
    texto_no_limite(&srv, &d["primeiro_pedido"])?;
    // PS-C1: área opcional validada estritamente antes de tocar no nó.
    let area = match d.get("area").filter(|x| !x.is_null()) {
        Some(v) => {
            let aid = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ErroApi::invalido("area inválida."))?;
            if let Some(n) = srv.nucleo() {
                let (reg, _) = n.areas_srv.autorizar_ativa(&a, aid, true).await?;
                Some(reg.id)
            } else if crate::config::validar_area_id(aid) {
                Some(aid.to_owned())
            } else {
                return Err(ErroApi::invalido("area inválida."));
            }
        }
        // C-B3 (R A-4): com o núcleo ligado, sessão sem `area` nasce na área ativa da
        // pessoa (com escrita), ou é recusada; nunca sem rótulo.
        None => match srv.nucleo() {
            Some(n) => {
                let (ativa, _) = n.areas_srv.area_ativa_efetiva(&a).await?;
                let (reg, _) = n.areas_srv.autorizar_ativa(&a, &ativa, true).await?;
                Some(reg.id)
            }
            None => None,
        },
    };
    // S-22: o administrador também precisa estar em `autorizados`.
    let no_reg = no_utilizavel(&srv, &a, &no)?;
    // Vínculo multi-agente (opcional, só projeção do serviço — nunca vai ao motor).
    let sessao_mae_info = match d.get("sessao_mae").filter(|x| !x.is_null()) {
        Some(v) => {
            let mae = v
                .as_str()
                .filter(|s| util::id_valido(s))
                .ok_or_else(|| ErroApi::invalido("sessao_mae inválido."))?;
            // S-22 / S-23: só o dono da sessão mãe (com acesso ao nó dela) pode vincular
            // filha; C-B2: e com escrita na área dela.
            let mae_sess = sessao_autorizada(&srv, &a, mae, true).await?;
            Some((mae.to_owned(), mae_sess))
        }
        None => None,
    };
    let sessao_mae = sessao_mae_info.as_ref().map(|(id, _)| id.clone());
    let delegacao = crate::equipe::validar_delegacao(d.get("delegacao"), sessao_mae.is_some())?;
    let tarefa_id = match d.get("tarefa_id").filter(|x| !x.is_null()) {
        Some(v) => {
            let tid = v
                .as_str()
                .map(str::trim)
                .filter(|s| nucleo_arquivos_eventos::tarefas::id_tarefa_valido(s))
                .ok_or_else(|| ErroApi::invalido("tarefa_id inválido."))?;
            Some(tid.to_owned())
        }
        None => None,
    };
    let item_id = match d.get("item_id").filter(|x| !x.is_null()) {
        Some(v) => {
            let iid = v
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(|| ErroApi::invalido("item_id inválido."))?;
            Some(iid)
        }
        None => None,
    };
    //  C2: as `orq_*` do próprio Orquestrador em toda abertura com o núcleo (rota e
    // despachante da equipe), pela credencial da sessão; conferidas pela S-25 logo abaixo.
    let mut d = d;
    crate::ferramentas::injetar_orquestrador(&srv, &mut d);
    // S-25: lista branca, só https:// e ferramentas não vazia, antes do nó.
    let servidores = match d.get("servidores_ferramentas").filter(|x| !x.is_null()) {
        Some(x) => Some(crate::ferramentas::conferir_abertura(&srv, x)?),
        None => None,
    };
    let mut dados = json!({});
    if let Some(l) = &servidores {
        dados["servidores_ferramentas"] = json!(l);
    }
    for k in CAMPOS_ABRIR {
        if let Some(v) = d.get(*k) {
            dados[*k] = v.clone();
        }
    }
    if dados
        .get("modelo")
        .and_then(Value::as_str)
        .is_some_and(|m| m.trim().to_ascii_lowercase().starts_with("lyber/"))
        && dados
            .get("agente")
            .and_then(Value::as_str)
            .is_none_or(|ag| {
                let t = ag.trim();
                t.is_empty() || t.eq_ignore_ascii_case("lyber")
            })
    {
        dados["agente"] = json!("opencode");
    }
    let origem_bruta = d
        .get("primeiro_pedido")
        .and_then(|p| p.get("origem"))
        .and_then(Value::as_str)
        .or_else(|| d.get("origem").and_then(Value::as_str))
        .map(str::to_owned);
    if dados.get("primeiro_pedido").is_some_and(Value::is_object) {
        origem(&a, &mut dados["primeiro_pedido"])?;
        texto_no_limite(&srv, &dados["primeiro_pedido"])?;
    }
    // Frente B (P0): herança segura de modo para sessões filhas (`sessao_mae`), aplicando as
    // 4 travas obrigatórias (monotonicidade, mesma pessoa + mesma área, bloqueio aplicativo/plugin,
    // descarte de P-22 transitório) e garantindo `/modo` válido enviado ao motor.
    let mut modo_herdado_de: Option<crate::nucleo::despachante::ModoHerdadoDe> = None;
    let mut filha_origem_bloqueada = false;
    let mut modo_rebaixado_filha: Option<Value> = None;
    if let Some((ref mae_id, ref mae_sess)) = sessao_mae_info {
        use crate::nucleo::despachante::{
            EntradaModoFilha, MotivoRecusaModo, classe_do_modo_valor,
            modo_efetivo_e_base_da_sessao, normalizar_modo_valor, origem_bloqueada_para_heranca,
            resolver_modo_filha,
        };
        let area_mae = area_da_sessao_para_modo(&srv, mae_sess);
        let mesma_area = match (&area, &area_mae) {
            (Some(af), Some(am)) => af == am,
            (None, None) => srv.cfg.area.is_empty(),
            _ => false,
        };
        let mesma_pessoa = mae_sess["dono_sessao"].as_str() == Some(a.pessoa.as_str());
        let agente_filha = dados["agente"].as_str().unwrap_or_default().to_owned();
        let agente_mae = mae_sess["agente"].as_str().unwrap_or_default();
        let modo_explicito = dados.get("modo").filter(|m| !m.is_null());
        let modo_pedido = match modo_explicito {
            Some(m) => {
                let cls = classe_do_modo_valor(m, &agente_filha);
                if !a.humano()
                    && (cls.is_none() || modo_tem_classe_ou_id_incompativel(m, &agente_filha))
                {
                    return Err(ErroApi::novo(
                        403,
                        "acesso.escalada_modo",
                        "Modo desconhecido ou inválido recusado para chamada de serviço em sessão filha.",
                        false,
                    ));
                }
                cls
            }
            None => None,
        };
        let pediu_herdar = d
            .get("herdar_modo")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || modo_pedido.is_none();
        let origem_bloqueada_bruta = origem_bruta
            .as_deref()
            .is_some_and(origem_bloqueada_para_heranca);
        let origem_para_modo = if origem_bloqueada_bruta {
            origem_bruta.as_deref()
        } else {
            dados
                .get("primeiro_pedido")
                .and_then(|p| p.get("origem"))
                .and_then(Value::as_str)
                .or(origem_bruta.as_deref())
        };
        let (modo_mae, modo_mae_antes_p22) = modo_efetivo_e_base_da_sessao(&srv, mae_sess).await;
        let res_modo = resolver_modo_filha(&EntradaModoFilha {
            modo_mae,
            modo_mae_antes_p22,
            agente_mae,
            agente_destino: &agente_filha,
            modo_pedido,
            origem: origem_para_modo,
            mesma_pessoa,
            mesma_area,
            ator_humano: a.humano(),
            herdar: pediu_herdar,
        })
        .map_err(|MotivoRecusaModo::EscaladaAcimaDaMae| {
            ErroApi::novo(
                403,
                "acesso.escalada_modo",
                "Chamada de serviço não pode abrir sessão filha com modo acima do modo base da sessão mãe.",
                false,
            )
        })?;
        filha_origem_bloqueada =
            res_modo.bloqueado_por == Some("origem_aplicativo") || origem_bloqueada_bruta;
        // : aviso de rebaixamento quando a filha (ou a troca de agente) caiu de classe só
        // porque o agente não tem a classe herdada ou pedida.
        let base_mae = match (modo_mae_antes_p22, modo_mae) {
            (Some(b), Some(m)) => Some(b.min(m)),
            (b, m) => b.or(m),
        };
        let original = if pediu_herdar {
            base_mae.or(modo_pedido)
        } else {
            modo_pedido
        };
        modo_rebaixado_filha = original.and_then(|p| {
            crate::nucleo::despachante::registro_rebaixamento(p, res_modo.classe, &agente_filha)
        });
        if res_modo.bloqueado_por.is_some()
            || modo_pedido.is_none()
            || modo_pedido != Some(res_modo.classe)
        {
            dados["modo"] = json!({ "classe": res_modo.classe.as_str() });
        } else if let Some(m) = dados.get_mut("modo") {
            normalizar_modo_valor(m, &agente_filha);
        }
        if res_modo.herdado {
            modo_herdado_de = Some(montar_modo_herdado_de(&srv, mae_id, mae_sess).await);
        }
    } else if a.humano()
        && dados.get("modo").is_none_or(Value::is_null)
        && let Some(cls) = crate::config_sistema::classe_modo_padrao_empresa(&srv).await
    {
        let mut cand = dados.clone();
        cand["modo"] = json!({ "classe": cls });
        if encaixar_modo_de_dados(&mut cand).is_ok() {
            let pol_ok = no_reg.ultimo_no_estado.as_ref().is_none_or(|estado_no| {
                crate::nucleo::despachante::conferir_modo_na_politica_do_no(
                    &cand["modo"],
                    cand["agente"].as_str().unwrap_or_default(),
                    estado_no,
                    &no,
                    None,
                )
                .is_ok()
            });
            if pol_ok {
                dados["modo"] = json!({ "classe": cls });
            }
        }
    }
    if srv.nucleo().is_some()
        && servidores.as_ref().is_some_and(|l| {
            l.iter()
                .any(|p| p.nome == crate::ferramentas::SERVIDOR_ORQUESTRADOR)
        })
        && dados
            .get("agente")
            .and_then(Value::as_str)
            .is_some_and(agente_aceita_instrucoes_automaticas)
        && dados
            .get("instrucoes")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
    {
        dados["instrucoes"] = json!(
            "Você tem acesso às ferramentas MCP do servidor \"orquestrador\" (como orq_regras, orq_conversas, orq_mandar, orq_ler, orq_perguntar, orq_conectores, orq_chrome, orq_desktop, orq_proxies e orq_entregar). Sempre que precisar consultar regras, coordenar outros agentes, operar o Chrome da extensão (orq_chrome, não em orq_conectores) ou o PC (orq_desktop), verificar conectores/proxies ou registrar entregas, use as ferramentas orq_* diretamente em vez de responder que estão ausentes. Ao usar orq_chrome/orq_muse, opere em 2º plano (`ativa: false`) e só foque a aba do usuário (`ativar_aba`/`ativa: true`/`focar_janela: true`) quando for estritamente necessário."
        );
    }
    // : a classe pedida (da pessoa, da área, herdada ou da troca de agente) cai para a
    // maior classe que o agente oferece abaixo dela, antes de ir ao motor (que segue recusando
    // classe fora da tabela, como defesa). Sem nenhuma compatível, recusa legível aqui.
    let modo_rebaixado = encaixar_modo_de_dados(&mut dados)?.or(modo_rebaixado_filha);
    // : a classe efetiva tem de estar liberada na política do nó (retrato), senão a
    // recusa sai aqui com nó, classe e o que liberar, em vez da frase genérica do motor.
    if let Some(estado_no) = &no_reg.ultimo_no_estado
        && let Err((codigo, msg)) = crate::nucleo::despachante::conferir_modo_na_politica_do_no(
            &dados["modo"],
            dados["agente"].as_str().unwrap_or_default(),
            estado_no,
            &no,
            modo_rebaixado.as_ref(),
        )
    {
        return Err(ErroApi::novo(403, codigo, &msg, false));
    }
    // M-5 (C-B3): a pasta presa à área pelo caminho, antes de resolver conta, de gravar
    // qualquer coisa e de tocar no nó; sem `pasta`, a raiz da área (entra no resumo C-25).
    if let Some(ar) = &area {
        prender_pasta_distribuida(&srv, &a, &no, ar, &mut dados).await?;
    }
    if dados
        .get("carregar_config_do_projeto")
        .is_none_or(Value::is_null)
        && area.is_some()
        && crate::config_sistema::carregar_config_do_projeto_ativo(&srv).await
    {
        dados["carregar_config_do_projeto"] = json!(true);
    }
    // C10-21 / EP10-09 / C12-04.3: resolução determinística de conta (ou validação de conta_id/perfil).
    let conta_id_pedida = match d.get("conta_id").filter(|x| !x.is_null()) {
        Some(v) => {
            let cid = v
                .as_str()
                .filter(|s| util::id_valido(s))
                .ok_or_else(|| ErroApi::invalido("conta_id inválido."))?;
            Some(cid.to_owned())
        }
        None => None,
    };
    let (conta_id_efetiva, permitir_conta_interna) = match conta_failover_interna {
        Some(cid) => (Some(cid.to_owned()), true),
        None => (conta_id_pedida.clone(), false),
    };
    let agente_req = dados["agente"].as_str().unwrap_or_default().to_owned();
    let perfil_req = dados["perfil"].as_str().map(str::to_owned);
    let origem_req = dados
        .get("primeiro_pedido")
        .and_then(|p| p.get("origem"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let modelo_req = dados["modelo"].as_str().map(str::to_owned);
    let conta_resolvida = if !agente_req.is_empty() {
        crate::agentes_contas::resolver_conta_para_abertura_com(
            &srv,
            &a,
            &no,
            &agente_req,
            conta_id_efetiva.as_deref(),
            perfil_req.as_deref(),
            origem_req.as_deref(),
            modelo_req.as_deref(),
            permitir_conta_interna,
        )
        .await?
    } else {
        None
    };
    if let Some(ref cr) = conta_resolvida
        && !cr.conta_id.is_empty()
    {
        crate::agentes_concessoes::verificar_area_concessao(
            &srv,
            &a.pessoa,
            &cr.conta_id,
            area.as_deref().unwrap_or(""),
        )
        .await?;
        crate::agentes_concessoes::verificar_teto_pessoa(&srv, &a.pessoa, &cr.conta_id).await?;
    }
    if let Some(ref cr) = conta_resolvida
        && !cr.perfil_nome.is_empty()
    {
        dados["perfil"] = json!(cr.perfil_nome);
    } else if dados
        .get("perfil")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
        && let Some((_, ref mae_sess)) = sessao_mae_info
        && mae_sess["agente"].as_str() == Some(agente_req.as_str())
        && let Some(perf_mae) = mae_sess["perfil"]
            .as_str()
            .or_else(|| mae_sess["perfil"]["nome"].as_str())
            .filter(|s| !s.trim().is_empty())
    {
        dados["perfil"] = json!(perf_mae);
    }
    let cliente_chave = c.get("idempotency-key").and_then(|v| v.to_str().ok());
    let chave_cliente = match cliente_chave {
        Some(_) => Some(comandos::chave(
            &srv,
            &a.pessoa,
            "sessao.abrir",
            cliente_chave,
            &no,
            "sessao.abrir",
        )?),
        None => None,
    };
    let resumo_conteudo = resumo_conteudo_abertura(
        &no,
        &dados,
        conta_id_efetiva.as_deref(),
        perfil_req.as_deref(),
        area.as_deref(),
        sessao_mae.as_deref(),
        delegacao.as_ref(),
        tarefa_id.as_deref(),
        item_id,
    );
    if let Some(ref k) = chave_cliente
        && let Some((_, resp_json)) = comandos::verificar_idempotencia_http(
            &srv,
            &a.pessoa,
            "POST",
            "sessao.abrir",
            k,
            &resumo_conteudo,
        )?
        && let Ok(mut v) = serde_json::from_str::<Value>(&resp_json)
    {
        v["repetida"] = json!(true);
        return Ok(resposta_ok(&v));
    }
    validar_visto_ate(&srv, &a, &d)?;
    if !srv.conectado(&no) {
        return Err(comandos::desconectado());
    }
    // Uma abertura em voo por nó: a `sessao.aberta` inédita que chegar é desta pessoa.
    // - Se uma abertura anterior voltou 202 e ainda não assentou na mesma conexão,
    //   esperamos a conclusão dela (com prazo) sem sobrescrevê-la (fecha leque e S-23).
    // - Repetição C-25 da mesma pessoa com a mesma `Idempotency-Key` e mesmo conteúdo
    //   é a mesma abertura lógica e passa imediatamente herdando os `cmd_ids`; se o
    //   conteúdo divergir, encaminhamos ao nó sem tocar no `em_voo` original (para o nó
    //   responder `contrato.conflito_idempotencia` sem deixar a original órfã).
    // - Se o nó caiu e reconectou em outra geração após 202, aguardamos uma janela curta
    //   (`GRACA_RECONEXAO`) para reenvio imediato de `sessao.aberta` após `aceito` e,
    //   passando a janela, arquivamos os `cmd_ids` e liberamos o nó (evita 409 preso).
    const GRACA_RECONEXAO: Duration = Duration::from_millis(150);
    let ttl_ativo = Duration::from_secs(srv.cfg.prazo_abrir_s.saturating_mul(5).max(300));
    let trava = srv.trava_de_abertura(&no);
    let mut guarda = trava.lock().await;
    let sinal = srv.sinal_de_abertura(&no);
    let limite_espera = tokio::time::Instant::now() + prazo(&srv, "sessao.abrir");
    let mut cmd_ids_herdados: Vec<String> = Vec::new();
    let mut abertura_anterior: Option<crate::AberturaEmVoo> = None;
    let mut conflito_c25 = false;
    let geracao_atual: u64 = loop {
        let notificar = sinal.notified();
        tokio::pin!(notificar);
        notificar.as_mut().enable();
        let Some(con_atual) = srv
            .conexao(&no)
            .filter(|x| x.compativel && !*x.fechada.borrow())
        else {
            return Err(comandos::desconectado());
        };
        let esperar_ate: Option<tokio::time::Instant> = {
            let mut arquivar: Option<crate::AberturaEmVoo> = None;
            let mut mapa = travar(&srv.em_voo);
            let esperar = match mapa.get_mut(&no) {
                None => None,
                Some(ab) => {
                    if ab.pessoa == a.pessoa && chave_cliente.is_some() && ab.chave == chave_cliente
                    {
                        if ab.resumo_conteudo == resumo_conteudo {
                            if let Some(antiga) = mapa.remove(&no) {
                                // Se o perfil foi escolhido automaticamente pelo servidor, preserva
                                // o perfil já enviado na abertura em voo para não disparar 409
                                // `contrato.conflito_idempotencia` no motor durante a retentativa.
                                if conta_id_efetiva.is_none()
                                    && perfil_req.is_none()
                                    && let Some(p_ant) = antiga
                                        .dados
                                        .get("perfil")
                                        .filter(|v| !v.is_null())
                                {
                                    dados["perfil"] = p_ant.clone();
                                }
                                abertura_anterior = Some(antiga.clone());
                                cmd_ids_herdados = antiga.cmd_ids;
                                if cmd_ids_herdados.len() > 32 {
                                    let cortar = cmd_ids_herdados.len() - 32;
                                    cmd_ids_herdados.drain(..cortar);
                                }
                            }
                        } else {
                            // Mesma chave com outro conteúdo: preserva `em_voo` original intacto
                            // e deixa o nó responder `contrato.conflito_idempotencia`.
                            conflito_c25 = true;
                        }
                        None
                    } else if ab.criada_em.elapsed() >= ttl_ativo {
                        // TTL ativo sempre prevalece (nunca pode ser sombreado por troca de geração).
                        arquivar = mapa.remove(&no);
                        None
                    } else if ab.geracao_conexao != con_atual.geracao {
                        // Persiste `reconectou_em` se ainda estiver `None`, garantindo que a
                        // janela de graça sempre expire em vez de reiniciar a cada iteração.
                        let inicio = *ab.reconectou_em.get_or_insert_with(std::time::Instant::now);
                        let fim_graca = inicio + GRACA_RECONEXAO;
                        let agora = std::time::Instant::now();
                        if agora >= fim_graca {
                            arquivar = mapa.remove(&no);
                            None
                        } else {
                            let restante = fim_graca.saturating_duration_since(agora);
                            Some(std::cmp::min(
                                limite_espera,
                                tokio::time::Instant::now() + restante,
                            ))
                        }
                    } else {
                        Some(limite_espera)
                    }
                }
            };
            // : arquiva com a trava de `em_voo` ainda tomada (ver `liberar_abertura`).
            if let Some(antiga) = arquivar.take() {
                srv.arquivar_abertura_tardia(&no, antiga);
            }
            esperar
        };
        let Some(esperar_ate) = esperar_ate else {
            break con_atual.geracao;
        };
        if tokio::time::timeout_at(esperar_ate, notificar)
            .await
            .is_err()
        {
            if tokio::time::Instant::now() < limite_espera {
                continue;
            }
            let con_now = srv
                .conexao(&no)
                .filter(|x| x.compativel && !*x.fechada.borrow());
            let liberou_geracao = if let Some(con_now) = con_now {
                let mut mapa = travar(&srv.em_voo);
                if mapa.get(&no).is_some_and(|ab| {
                    ab.criada_em.elapsed() >= ttl_ativo
                        || (ab.geracao_conexao != con_now.geracao
                            && ab
                                .reconectou_em
                                .is_some_and(|i| i.elapsed() >= GRACA_RECONEXAO))
                }) {
                    // : arquiva com a trava de `em_voo` tomada (ver `liberar_abertura`).
                    if let Some(antiga) = mapa.remove(&no) {
                        srv.arquivar_abertura_tardia(&no, antiga);
                    }
                    Some(con_now.geracao)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(g) = liberou_geracao {
                break g;
            }
            return Err(ErroApi::novo(
                409,
                "sessao.abertura_em_andamento",
                "Já existe uma abertura de sessão em andamento neste nó; aguarde concluir e tente novamente.",
                true,
            ));
        }
    };
    let chave = match chave_cliente {
        Some(k) => k,
        None => comandos::chave(&srv, &a.pessoa, "sessao.abrir", None, &no, "sessao.abrir")?,
    };
    if conflito_c25 {
        let r =
            executar_com_chave(&srv, &no, "sessao.abrir", dados.clone(), Some(chave), None).await;
        let resposta = match r {
            Ok(v) => resposta_ok(&v),
            Err(resp) => *resp,
        };
        return Ok(resposta);
    }
    let resumo_dados = json!({
        "agente": dados.get("agente"),
        "perfil": dados.get("perfil"),
        "pasta": dados.get("pasta"),
        "modo": dados.get("modo"),
        "modelo": dados.get("modelo"),
        "esforco": dados.get("esforco"),
        "reserva": dados.get("reserva"),
    });
    *guarda = Some(a.pessoa.clone());
    let abertura_id = srv
        .geracao
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let chave_para_cache = chave.clone();
    let resumo_para_cache = resumo_conteudo.clone();
    travar(&srv.em_voo).insert(
        no.clone(),
        crate::AberturaEmVoo {
            id: abertura_id,
            pessoa: a.pessoa.clone(),
            area: area.clone(),
            sessao_mae: sessao_mae.clone(),
            delegacao: delegacao.clone(),
            tarefa_id: tarefa_id.clone(),
            item_id,
            dados: resumo_dados,
            conta_resolvida: conta_resolvida.clone().map(|cr| (agente_req.clone(), cr)),
            chave: Some(chave.clone()),
            resumo_conteudo,
            geracao_conexao: geracao_atual,
            criada_em: std::time::Instant::now(),
            reconectou_em: None,
            cmd_ids: cmd_ids_herdados,
        },
    );
    let mut guarda_em_voo = GuardaAberturaEmVoo {
        srv: srv.clone(),
        no: no.clone(),
        abertura_id,
        abertura_anterior,
        ativa: true,
    };
    travar(&srv.ferramentas_em_voo).remove(&no);
    if let Some(l) = &servidores {
        // S-25, item 2: registrada antes de o comando ir ao nó.
        travar(&srv.ferramentas_em_voo).insert(
            no.clone(),
            crate::ferramentas::EmVoo {
                pessoa: a.pessoa.clone(),
                servidores: l.clone(),
                sessao: None,
                agente: agente_req.clone(),
            },
        );
    }
    // C3 (revisão R1): guarda RAII chaveada por `(no_id, perfil_nome)` com dono explícito.
    let _guarda_chave = conta_resolvida
        .as_ref()
        .filter(|cr| cr.tipo == "chave_api" && !cr.perfil_nome.is_empty())
        .map(|cr| {
            crate::agentes_contas::GuardaAberturaChaveEmVoo::entrar(
                srv.agentes.clone(),
                &no,
                &cr.perfil_nome,
                &cr.conta_id,
                &a.pessoa,
            )
        });
    let r = executar_abertura_com_chave(&srv, &no, dados.clone(), Some(chave), Some(abertura_id))
        .await;
    drop(_guarda_chave);
    let abertura_anterior = guarda_em_voo.desarmar();
    let resposta = match r {
        Ok(mut v) => {
            if let Some(m) = v["resultado"].get_mut("modo") {
                crate::nucleo::despachante::normalizar_modo_valor(m, &agente_req);
            }
            if let Some(mr) = &modo_rebaixado
                && v["resultado"].is_object()
            {
                v["resultado"]["modo_rebaixado"] = mr.clone();
            }
            let sessao = v["resultado"]["sessao"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if util::id_valido(&sessao) {
                let pessoa = a.pessoa.clone();
                let sessao_tx = sessao.clone();
                let no_tx = no.clone();
                let dados_tx = dados.clone();
                let servidores_tx = servidores.clone();
                let area_tx = area.clone();
                let sessao_mae_tx = sessao_mae.clone();
                let delegacao_tx = delegacao.clone();
                let tarefa_id_tx = tarefa_id.clone();
                let modo_res_tx = v["resultado"].get("modo").cloned();
                let modo_herdado_de_tx = modo_herdado_de.clone();
                let filha_origem_bloqueada_tx = filha_origem_bloqueada;
                let modo_rebaixado_tx = modo_rebaixado.clone();
                let res = srv.banco.transacao(move |tx| {
                    let mut s: Value = banco::ler(tx, SESSOES, &sessao_tx)?.unwrap_or_else(|| {
                        projecao::sessao_nova(&sessao_tx, &no_tx, Some(&pessoa), &dados_tx)
                    });
                    if s["no"] != no_tx.as_str() {
                        return Err("sessão de outro nó".into());
                    }
                    if s["dono_sessao"].is_null() {
                        s["dono_sessao"] = json!(pessoa);
                    }
                    if s["dono_sessao"] != pessoa.as_str() {
                        return Err("sessão já tem outro dono".into());
                    }
                    if let Some(l) = &servidores_tx {
                        s[crate::ferramentas::CAMPO_SESSAO] = json!(l);
                    }
                    if let Some(ar) = &area_tx {
                        s["area"] = json!(ar);
                    }
                    if let Some(m) = &sessao_mae_tx
                        && m != &sessao_tx
                    {
                        s["sessao_mae"] = json!(m);
                        banco::registrar_vinculo_tx(tx, m, &sessao_tx)?;
                    }
                    if let Some(del) = &delegacao_tx {
                        s["delegacao"] = del.clone();
                    }
                    if let Some(tid) = &tarefa_id_tx {
                        s["tarefa_id"] = json!(tid);
                    }
                    if let Some(iid) = item_id {
                        s["item_id"] = json!(iid);
                    }
                    if let Some(resv) = dados_tx.get("reserva").filter(|v| v.is_array()) {
                        s["reserva"] = resv.clone();
                    }
                    if s.get("modo").is_none_or(Value::is_null) {
                        if let Some(m) = modo_res_tx.as_ref().filter(|v| v.is_object()) {
                            s["modo"] = m.clone();
                        } else if let Some(m) = dados_tx.get("modo").filter(|v| v.is_object()) {
                            s["modo"] = m.clone();
                        }
                    }
                    normalizar_modo_sessao(&mut s);
                    if let Some(mhd) = &modo_herdado_de_tx {
                        s["modo_herdado"] = json!(true);
                        s["modo_herdado_de"] = json!(mhd);
                    } else if sessao_mae_tx.is_some() {
                        s["modo_herdado"] = json!(false);
                        if let Some(o) = s.as_object_mut() {
                            o.remove("modo_herdado_de");
                        }
                    }
                    if filha_origem_bloqueada_tx {
                        s["origem_bloqueada"] = json!(true);
                    }
                    gravar_modo_rebaixado(&mut s, modo_rebaixado_tx.as_ref());
                    banco::gravar(tx, SESSOES, &sessao_tx, &s)
                });
                if let Err(e) = res {
                    srv.liberar_abertura(&no, abertura_id);
                    if let Some(ref orig) = abertura_anterior {
                        srv.liberar_abertura(&no, orig.id);
                    }
                    srv.notificar_abertura(&no);
                    crate::ferramentas::fim_da_abertura(&srv, &no, None);
                    *guarda = None;
                    return Err(ErroApi::interno(&e));
                }
            }
            // : concluída e já persistida em `SESSOES`; solta `em_voo` antes do `.await`
            // secundário de `registrar_conta_da_conversa` para não prender a vaga se cancelar.
            srv.liberar_abertura(&no, abertura_id);
            if let Some(ref orig) = abertura_anterior {
                srv.liberar_abertura(&no, orig.id);
            }
            srv.notificar_abertura(&no);
            crate::ferramentas::fim_da_abertura(&srv, &no, Some(sessao.as_str()));
            if util::id_valido(&sessao) {
                if sessao_mae.is_some() || delegacao.is_some() {
                    crate::equipe::notificar_atualizacao(&srv, &a.pessoa, &sessao);
                }
                if let Some(ref cr) = conta_resolvida {
                    let _ = crate::agentes_contas::registrar_conta_da_conversa(
                        &srv,
                        &sessao,
                        &a.pessoa,
                        &no,
                        &agente_req,
                        &cr.conta_id,
                        cr.escolha,
                    )
                    .await;
                }
            }
            if cliente_chave.is_some() {
                comandos::salvar_idempotencia_http(
                    &srv,
                    &a.pessoa,
                    "POST",
                    "sessao.abrir",
                    &chave_para_cache,
                    &resumo_para_cache,
                    200,
                    &v.to_string(),
                );
            }
            resposta_ok(&v)
        }
        Err(erro_ab) => {
            let (resp, recusa_definitiva_do_no) = match erro_ab {
                ErroAberturaNo::RecusaDoNo { codigo, resp } => {
                    let definitiva = codigo != "contrato.conflito_idempotencia";
                    (resp, definitiva)
                }
                ErroAberturaNo::EmAndamento(resp) | ErroAberturaNo::Local(resp) => (resp, false),
            };
            if resp.status() != StatusCode::ACCEPTED {
                let transitorio = matches!(
                    resp.status(),
                    StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
                );
                let mut liberou = false;
                if recusa_definitiva_do_no {
                    // O próprio nó respondeu `ok: false` para esta chave de idempotência:
                    // nenhuma sessão nasceu (inclusive se era repetição C-25 de uma original),
                    // então liberamos `em_voo` e eventuais entradas arquivadas sem restaurar
                    // a original morta.
                    liberou |= srv.liberar_abertura(&no, abertura_id);
                    if let Some(ref orig) = abertura_anterior {
                        liberou |= srv.liberar_abertura(&no, orig.id);
                    }
                } else {
                    // Falha local/transporte (429, 503, 504...): a original herdada em repetição
                    // C-25 pode ainda estar rodando no nó, então é restaurada — carimbando
                    // `reconectou_em` se a geração da conexão já mudou para nunca travar a graça.
                    let mut mapa = travar(&srv.em_voo);
                    if mapa.get(&no).is_some_and(|cur| cur.id == abertura_id) {
                        if let Some(mut orig) = abertura_anterior {
                            if transitorio && let Some(atual) = mapa.get(&no) {
                                for cid in &atual.cmd_ids {
                                    if !orig.cmd_ids.contains(cid) {
                                        orig.cmd_ids.push(cid.clone());
                                    }
                                }
                            }
                            if srv
                                .conexao(&no)
                                .is_some_and(|c| c.geracao != orig.geracao_conexao)
                            {
                                orig.reconectou_em
                                    .get_or_insert_with(std::time::Instant::now);
                            }
                            mapa.insert(no.clone(), orig);
                        } else if let Some(removida) = mapa.remove(&no) {
                            // Sonda H: o motor pode ter lido o comando antes de a conexão
                            // cair sem emitir `recebido`; arquivar em 503/504 mantém o
                            // vínculo (e o modo conservador sem vazamento S-23) se a
                            // resposta/evento antigo chegar na reconexão.
                            // : com a trava de `em_voo` tomada (ver `liberar_abertura`).
                            if transitorio {
                                srv.arquivar_abertura_tardia(&no, removida);
                            }
                            liberou = true;
                        }
                    }
                }
                if !transitorio && !recusa_definitiva_do_no {
                    liberou |= srv.liberar_abertura(&no, abertura_id);
                }
                if liberou {
                    srv.notificar_abertura(&no);
                }
            }
            // S-26, item 4: sem `ok: true`, as provisórias caem (também no
            // `202`: sem resposta, o servidor não dá a abertura por boa).
            crate::ferramentas::fim_da_abertura(&srv, &no, None);
            let sem_perfil = conta_resolvida.is_none()
                && dados
                    .get("perfil")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty());
            traduzir_erro_sem_perfil(*resp, &agente_req, sem_perfil).await
        }
    };
    *guarda = None;
    Ok(resposta)
}

/// Os filtros de `GET /v1/sessoes` já resolvidos: a área (autorizada para o ator), o nó, o
/// agente, a pasta e os estados. Serve à rota do Caderno 1 e à lista de `/api/v1/sessoes`.
pub(crate) struct FiltroSessoes {
    area: Option<String>,
    no: Option<String>,
    agente: Option<String>,
    pasta: Option<String>,
    estados: Option<Vec<String>>,
}

impl FiltroSessoes {
    /// Lê os filtros da consulta (`area`, `no`, `agente`, `pasta`, `estados`). Com `area`, a
    /// pessoa tem de poder ver a área (a recusa sai como erro da rota).
    pub(crate) async fn da_consulta(
        srv: &Srv,
        a: &Ator,
        q: &[(String, String)],
    ) -> Result<Self, ErroApi> {
        let area: Option<String> = match param(q, "area").map(str::trim).filter(|s| !s.is_empty()) {
            Some(aid) => {
                if let Some(n) = srv.nucleo() {
                    let (reg, _) = n.areas_srv.autorizar(a, aid).await?;
                    Some(reg.id)
                } else {
                    Some(aid.to_owned())
                }
            }
            None => None,
        };
        Ok(Self {
            area,
            no: param(q, "no").map(str::to_owned),
            agente: param(q, "agente").map(str::to_owned),
            pasta: param(q, "pasta").map(str::to_owned),
            estados: param(q, "estados").map(|e| e.split(',').map(str::to_owned).collect()),
        })
    }

    /// A sessão é do ator (S-23) e passa em todos os filtros.
    pub(crate) fn aceita(&self, srv: &Srv, a: &Ator, s: &Value) -> bool {
        if s["dono_sessao"].as_str() != Some(a.pessoa.as_str()) {
            return false;
        }
        // C-B3: com `?area=`, a área derivada da sessão (sem rótulo: raiz pela pasta ou a
        // padrão, em vez de sumir); sem ela (C-B2), só sessões de áreas que a pessoa vê.
        let na_area = match &self.area {
            Some(aid) => sessao_na_area(srv, s, aid),
            None => sessao_visivel(srv, a, s),
        };
        na_area
            && self.no.as_deref().is_none_or(|n| s["no"] == n)
            && self.agente.as_deref().is_none_or(|n| s["agente"] == n)
            && self.pasta.as_deref().is_none_or(|n| s["pasta"] == n)
            && self.estados.as_ref().is_none_or(|l| {
                s["estado"]
                    .as_str()
                    .is_some_and(|e| l.iter().any(|x| x == e))
            })
    }
}

pub(crate) async fn listar_sessoes(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    let q = consulta(&uri);
    let filtro = FiltroSessoes::da_consulta(&srv, &a, &q).await?;
    let todas: Vec<(String, Value)> = srv
        .banco
        .listar(SESSOES)
        .map_err(|e| ErroApi::interno(&e))?;
    let lista: Vec<Value> = todas
        .into_iter()
        .map(|(_, s)| s)
        .filter(|s| filtro.aceita(&srv, &a, s))
        .map(|mut s| {
            normalizar_modo_sessao(&mut s);
            s
        })
        .collect();
    ok(json!({"ok": true, "sessoes": lista}))
}

pub(crate) async fn ler_sessao(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(s): Path<String>,
) -> R {
    let a = ident.ator()?;
    let mut sess = sessao_autorizada(&srv, &a, &s, false).await?;
    normalizar_modo_sessao(&mut sess);
    ok(json!({"ok": true, "sessao": sess}))
}

pub(crate) async fn historico(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(s): Path<String>,
) -> R {
    let a = ident.ator()?;
    let sess = sessao_autorizada(&srv, &a, &s, false).await?;
    let q = consulta(&uri);
    let desde: u64 = param(&q, "desde_evento")
        .map(|x| {
            x.parse()
                .map_err(|_| ErroApi::invalido("desde_evento inteiro."))
        })
        .transpose()?
        .unwrap_or(0);
    let limite: usize = param(&q, "limite")
        .map(|x| x.parse().map_err(|_| ErroApi::invalido("limite inteiro.")))
        .transpose()?
        .unwrap_or(200);
    if !(1..=5000).contains(&limite) {
        return Err(ErroApi::invalido("limite de 1 a 5000."));
    }
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    if let Some(chamada) = param(&q, "saida_de") {
        // Repasse ao nó (S-43): a saída completa de um comando.
        if !util::id_valido(chamada) {
            return Err(ErroApi::invalido("saida_de inválido."));
        }
        return match executar(
            &srv,
            &a,
            "sessao.historico",
            &c,
            &no,
            "sessao.historico",
            json!({"sessao": s, "saida_de": chamada, "limite": 1}),
        )
        .await
        {
            Ok(v) => ok(json!({"ok": true, "saida": v["resultado"]["saida"]})),
            Err(r) => Ok(*r),
        };
    }
    let sessoes_thread =
        crate::troca_agente::sessoes_da_thread_de(srv.banco.pool_nucleo(), &s).await;
    let (mut ev, seq_snap) = if sessoes_thread.len() > 1 {
        srv.banco
            .eventos_das_sessoes_com_cursor(&sessoes_thread, desde, limite + 1)
            .map_err(|e| ErroApi::interno(&e))?
    } else {
        srv.banco
            .eventos_da_sessao_com_cursor(&s, desde, limite + 1)
            .map_err(|e| ErroApi::interno(&e))?
    };
    if sessoes_thread.len() > 1 {
        let mut no_por_sessao: std::collections::HashMap<String, String> =
            std::collections::HashMap::with_capacity(sessoes_thread.len());
        no_por_sessao.insert(s.clone(), no.clone());
        for sid_t in &sessoes_thread {
            if !no_por_sessao.contains_key(sid_t)
                && let Ok(Some(st)) = srv.banco.ler::<Value>(SESSOES, sid_t)
                && let Some(nt) = st["no"].as_str()
            {
                no_por_sessao.insert(sid_t.clone(), nt.to_owned());
            }
        }
        ev.retain(|(_, _, e)| {
            e["sessao"]
                .as_str()
                .and_then(|sid| no_por_sessao.get(sid))
                .is_some_and(|nt| e["no"].as_str() == Some(nt.as_str()))
        });
    } else {
        ev.retain(|(_, _, e)| e["no"] == no.as_str());
    }
    let mais = ev.len() > limite;
    ev.truncate(limite);
    // B1 (revisão 2208): quando a conversa recém-aberta está vazia, usa o cursor capturado no
    // MESMO snapshot WAL de `eventos_da_sessao_com_cursor`, nunca um `MAX(seq_global)` posterior.
    let max_seq = ev.iter().map(|(sg, _, _)| *sg).max().unwrap_or(seq_snap);
    srv.registrar_seq_entregue(&a.pessoa, max_seq);
    let mut eventos: Vec<Value> = ev.into_iter().map(|(_, _, e)| e).collect();
    enriquecer_eventos_perfil_trocado(&srv, &mut eventos).await;
    ok(json!({
        "ok": true,
        "eventos": eventos,
        "mais": mais,
        "seq_atual": formatar_cursor_global(max_seq),
    }))
}

/// `sessao.enviar`, `sessao.parar`, `sessao.definir`, `sessao.fechar`.
pub(crate) async fn comando_sessao(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path((s, acao)): Path<(String, String)>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    let nome = match acao.as_str() {
        "enviar" => "sessao.enviar",
        "parar" => "sessao.parar",
        "definir" => "sessao.definir",
        "fechar" => "sessao.fechar",
        _ => return Err(ErroApi::nao_encontrado("Ação desconhecida.")),
    };
    let d = corpo(&b)?;
    // S-45: o tamanho do texto vem antes de qualquer consulta.
    texto_no_limite(&srv, &d)?;
    if nome == "sessao.enviar" {
        return match enviar_na_sessao(&srv, &a, &s, &d, &c).await {
            Ok(v) => Ok(resposta_ok(&v)),
            Err(r) => Ok(*r),
        };
    }
    // C10-21.6 / TC10-36 / H7: serializa `sessao.fechar` (e `sessao.enviar`, em
    // `enviar_na_sessao`) sob `trava_sessao` contra `PUT /api/v1/sessoes/{s}/conta`,
    // failover assíncrono e retomada de espera.
    let _trava_sessao = if nome == "sessao.fechar" {
        Some(srv.agentes.trava_sessao(&s).lock_owned().await)
    } else {
        None
    };
    let sess = sessao_autorizada(&srv, &a, &s, true).await?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    let mut dados = json!({"sessao": s});
    let campos: &[&str] = match nome {
        "sessao.definir" => &["modo", "modelo", "esforco"],
        _ => &[],
    };
    for k in campos {
        if let Some(v) = d.get(*k) {
            dados[*k] = v.clone();
        }
    }
    let mudou_modo = nome == "sessao.definir" && dados.get("modo").is_some_and(|v| !v.is_null());
    let mut modo_rebaixado = None;
    if nome == "sessao.definir" {
        let tem_modelo = dados
            .get("modelo")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.trim().is_empty());
        let tem_esforco = dados
            .get("esforco")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.trim().is_empty());
        if !mudou_modo && !tem_modelo && !tem_esforco {
            return Err(ErroApi::invalido(
                "Informe ao menos um campo para alterar: modo, modelo ou esforco.",
            ));
        }
    }
    if mudou_modo {
        validar_troca_modo_sessao_filha(&srv, &a, &sess, &dados["modo"], None).await?;
        let agente_s = sess["agente"].as_str().unwrap_or_default().to_owned();
        modo_rebaixado = encaixar_modo_no_agente(&mut dados, &agente_s)?;
    }
    let modo_enviado = mudou_modo.then(|| dados["modo"].clone());
    match executar_com_visto_ate(&srv, &a, nome, &c, &no, nome, dados, Some(&d)).await {
        Ok(mut v) => {
            if mudou_modo {
                registrar_troca_modo_efetivada(
                    &srv,
                    &a,
                    &s,
                    &sess,
                    &mut v["resultado"],
                    modo_enviado.as_ref(),
                    modo_rebaixado.as_ref(),
                );
                if let Some(cls) = d.get("modo").and_then(|m| {
                    crate::nucleo::despachante::classe_do_modo_valor(
                        m,
                        sess["agente"].as_str().unwrap_or_default(),
                    )
                }) {
                    crate::troca_agente::atualizar_modo_canonico_sessao(&srv, &s, cls.as_str())
                        .await;
                }
            }
            if nome == "sessao.fechar" {
                let _ = crate::agentes_limites::cancelar_esperas_da_sessao(&srv, &s).await;
                // S-28: sessão fechada pela interface de consumo.
                crate::ferramentas::revogar_sessao(&srv, &no, &s, "sessao.fechar", |_| true);
            }
            Ok(resposta_ok(&v))
        }
        Err(r) => Ok(*r),
    }
}

/// R-WIRE etapa 3: `sessao.parar` pelo mesmo caminho de `comando_sessao` (dono e área com
/// escrita, C-B2; `Idempotency-Key` de `c`), para o subchat da equipe fora da rota HTTP.
pub(crate) async fn parar_na_sessao(
    srv: &Arc<Srv>,
    a: &Ator,
    s: &str,
    c: &HeaderMap,
) -> Result<Value, Box<Response>> {
    let caixa = |e: ErroApi| Box::new(e.into_response());
    let sess = sessao_autorizada(srv, a, s, true).await.map_err(caixa)?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    let d = json!({});
    executar_com_visto_ate(
        srv,
        a,
        "sessao.parar",
        c,
        &no,
        "sessao.parar",
        json!({"sessao": s}),
        Some(&d),
    )
    .await
}

/// `sessao.enviar` com tudo o que a rota confere, numa função só para a rota HTTP e para a
/// entrega do agendado de conversa (G8 parte 2): `trava_sessao`, dono e área com escrita
/// (C-B2), origem (S-8), limite do texto (S-45), rotina em provedor sem rotinas (C12-04.3),
/// conta bloqueada (R6), volta à primária (M11), `visto_ate` (CM-28/CM-31) e a
/// `Idempotency-Key` de `c` (C-25). Envio de pessoa aceito pelo nó cancela as esperas por
/// limite da sessão (M12).
pub(crate) async fn enviar_na_sessao(
    srv: &Arc<Srv>,
    a: &Ator,
    s: &str,
    d: &Value,
    c: &HeaderMap,
) -> Result<Value, Box<Response>> {
    enviar_na_sessao_com(srv, a, s, d, c, Envio::Comum).await
}

/// De quem é o envio de [`enviar_na_sessao_com`]. Privado deste módulo: a rota de mensagens e
/// todo outro chamador passam por [`enviar_na_sessao`], que só conhece `Comum`. É por aqui, e
/// não por campo do pedido, que o servidor sabe que o envio é o lembrete da própria conversa.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Envio {
    /// Vale o que a credencial pode dizer (S-8) e nada mais.
    Comum,
    /// Só de [`entregar_agendado`]: lembrete que o agente da conversa deixou para ela mesma, de
    /// uma ocorrência só (avulso ou evento único).
    LembreteProprio,
}

/// Campo opcional do `sessao.enviar` (contrato, seção 4.3): marca o lembrete que a própria
/// conversa deixou. Só o servidor o põe, em [`enviar_na_sessao_com`], e só com
/// [`Envio::LembreteProprio`]. Não está na lista de campos que o envio copia do pedido: o que
/// vier com este nome pela rota fica para trás.
const CAMPO_LEMBRETE_PROPRIO: &str = "lembrete_proprio";

/// [`enviar_na_sessao`], com a marca de quem envia.
async fn enviar_na_sessao_com(
    srv: &Arc<Srv>,
    a: &Ator,
    s: &str,
    d: &Value,
    c: &HeaderMap,
    envio: Envio,
) -> Result<Value, Box<Response>> {
    let caixa = |e: ErroApi| Box::new(e.into_response());
    texto_no_limite(srv, d).map_err(caixa)?;
    // Anti split-brain: se o chamador apontou para sessão hibernada da thread, roteia sempre
    // para a `sessao_ativa` corrente antes de adquirir a trava.
    let s_ativa_owned =
        crate::troca_agente::resolver_sessao_ativa_se_hibernada(srv.banco.pool_nucleo(), s).await;
    let s = s_ativa_owned.as_deref().unwrap_or(s);
    // C10-21.6 / TC10-36 / H7: serializa `sessao.enviar` sob `trava_sessao` contra
    // `PUT /api/v1/sessoes/{s}/conta`, failover assíncrono e retomada de espera.
    let _trava_sessao = srv.agentes.trava_sessao(s).lock_owned().await;
    let sess = sessao_autorizada(srv, a, s, true).await.map_err(caixa)?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    let mut dados = json!({"sessao": s});
    for k in ["texto", "anexos", "origem", "modo"] {
        if let Some(v) = d.get(k) {
            dados[k] = v.clone();
        }
    }
    if let Some(v) = d.get("prioridade").filter(|v| !v.is_null()) {
        let Some(p) = v
            .as_str()
            .filter(|p| matches!(*p, "normal" | "furar_fila" | "entrar_ja"))
        else {
            return Err(caixa(ErroApi::invalido(
                "Campo /prioridade deve ser normal, furar_fila ou entrar_ja.",
            )));
        };
        dados["prioridade"] = json!(p);
    }
    origem(a, &mut dados).map_err(caixa)?;
    texto_no_limite(srv, &dados).map_err(caixa)?;
    let mudou_modo = dados.get("modo").is_some_and(|v| !v.is_null());
    if mudou_modo {
        validar_troca_modo_sessao_filha(
            srv,
            a,
            &sess,
            &dados["modo"],
            dados.get("origem").and_then(Value::as_str),
        )
        .await
        .map_err(caixa)?;
    }
    let modo_rebaixado = if mudou_modo {
        let agente_s = sess["agente"].as_str().unwrap_or_default().to_owned();
        encaixar_modo_no_agente(&mut dados, &agente_s).map_err(caixa)?
    } else {
        None
    };
    let modo_enviado = mudou_modo.then(|| dados["modo"].clone());
    // Dúvida #102989: o lembrete que a própria conversa deixou entra no agente que tem
    // `lembrete_proprio_suportado`, mesmo sem `rotinas_suportadas`. A origem segue `rotina` (a
    // lista de origens é fechada, contrato seção 11); o que muda é o campo
    // `lembrete_proprio: true`, que o nó confere de novo contra a tabela dele. A decisão é
    // tomada aqui, com a sessão lida sob a trava, e só parte de `Envio::LembreteProprio`
    // (agendado de pessoa já virou `pessoa` em `origem`, acima). Agente sem a marca não leva o
    // campo: o envio sai igual a antes, e quem não roda rotina é recusado logo abaixo.
    let lembrete_proprio = envio == Envio::LembreteProprio
        && dados["origem"].as_str() == Some("rotina")
        && sess["agente"].as_str().is_some_and(|ag| {
            crate::agentes_catalogo::CatalogoAgentes::global().lembrete_proprio_suportado(ag)
        });
    if lembrete_proprio {
        dados[CAMPO_LEMBRETE_PROPRIO] = json!(true);
    }
    // C12-04.3 / TC12-20: provedor com `rotinas_suportadas = false` recusa `origem == "rotina"`
    // também em `sessao.enviar` (além de `sessao.abrir`). Só o lembrete próprio decidido acima
    // passa; o campo vindo no pedido não conta.
    if dados["origem"].as_str() == Some("rotina")
        && !lembrete_proprio
        && let Some(ag) = sess["agente"].as_str()
        && !crate::agentes_catalogo::CatalogoAgentes::global().rotinas_suportadas(ag)
    {
        return Err(caixa(crate::agentes_contas::erro_com_detalhes(
            422,
            "agente.recurso_nao_suportado",
            "Este provedor não suporta execução automática em rotinas nesta versão.",
            false,
            json!({ "recurso": "rotinas" }),
        )));
    }
    // R6 (ALTO / C10-07.9): sessão cujo perfil esteja bloqueado em `erro` crítico
    // (`identidade_divergente` / `isolamento_reprovado`) ou cujo provedor esteja desligado
    // neste nó não pode iniciar novo turno nem acordar (`409`).
    crate::agentes_contas::verificar_sessao_bloqueada_por_conta(
        srv,
        s,
        &no,
        sess["agente"].as_str(),
    )
    .await
    .map_err(caixa)?;
    // Teto diário da pessoa nesta conta (conta compartilhada ou do time): recusa só o turno dela.
    crate::agentes_concessoes::verificar_teto_pessoa_da_sessao(srv, s)
        .await
        .map_err(caixa)?;
    // Troca preventiva antes de acordar/enviar: se a conta vinculada à sessão está sem login,
    // pendente de verificação, pausada ou limitada e há outra conta saudável na fila, migra já
    // sem desperdiçar turno na conta indisponível.
    let _ = crate::agentes_limites::assegurar_conta_saudavel_antes_de_enviar(srv, s, &a.pessoa).await;
    // M11 (revisão R1) / C10-24.2 / C6-20.2: se `retornar_a_primaria = 1` e a conversa
    // estava em `contingencia`, tenta devolver à conta primária antes de enviar (sob `_trava_sessao`).
    crate::agentes_limites::tentar_retornar_a_primaria_antes_de_enviar(srv, s, &a.pessoa).await;
    // Se uma troca de conta (preventiva, retorno à primária ou manual) renovou a sessão ACP,
    // anexa o histórico recente da conversa ao primeiro envio para evitar amnésia.
    let injetou_continuidade =
        crate::agentes_limites::aplicar_continuidade_pendente_no_envio(srv, s, &no, &mut dados)
            .await;
    let mut criados_no_no: Vec<String> = Vec::new();
    // Anexos por referência (`anexos_ids`, ids de upload concluído): só de pessoa e só mídia
    // dela. O arquivo é entregue ao nó (`sessao.anexo_gravar`) e entra no pedido como
    // `arquivo_na_pasta`; o que não pôde ser entregue entra como nota, com `entregue: false`.
    // Fica por último, depois de todas as recusas acima (origem, texto, provedor sem rotinas,
    // conta bloqueada): pedido que seria recusado não grava nada no disco do nó.
    if let Some(ids) = d.get("anexos_ids").filter(|v| !v.is_null()) {
        if !a.humano() {
            return Err(caixa(ErroApi::proibido(
                "Só uma pessoa manda anexo por referência.",
            )));
        }
        let entrega = crate::anexo_entrega::anexos_do_pedido(srv, &a.pessoa, &no, s, ids)
            .await
            .map_err(caixa)?;
        criados_no_no = entrega.novos;
        let por_referencia = entrega.itens;
        if !por_referencia.is_empty() {
            let mut lista = dados
                .get("anexos")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            lista.extend(por_referencia);
            dados["anexos"] = Value::Array(lista);
        }
    }
    // M1 (reservas de modelo): conversa de funcionário leva a reserva de agora (sob
    // `_trava_sessao`, como o failover que a lê). Nunca segura o envio.
    crate::reserva_modelos::atualizar_reserva_da_sessao(
        srv,
        sess["dono_sessao"].as_str().unwrap_or(&a.pessoa),
        s,
        &no,
        sess["modelo"].as_str(),
        util::agora_unix().saturating_mul(1000),
    )
    .await;
    // Retomada de sessão em `erro`: ao reenviar mensagem para uma sessão existente
    // com `estado = "erro"`, o nó acorda o agente e pede `credencial.emitir` antes
    // de emitir `sessao.estado = "ocupada"`. Sem limpar `"erro"` antes do envio,
    // `ferramentas::emitir` recusa com `sem abertura em voo` (`ferramentas.credencial_indisponivel`).
    // Não altera `"fechada"` e não limpa `"erro"` em replay idempotente (BF-06).
    let retomada_de_erro =
        preparar_retomada_erro(srv, &a.pessoa, c, "sessao.enviar", &sess, &dados).map_err(caixa)?;
    let mut v = match finalizar_retomada_erro(
        srv,
        s,
        &no,
        retomada_de_erro,
        executar_com_visto_ate(
            srv,
            a,
            "sessao.enviar",
            c,
            &no,
            "sessao.enviar",
            dados,
            Some(d),
        )
        .await,
    ) {
        Ok(v) => v,
        Err(r) => {
            if r.status().is_client_error() {
                crate::anexo_entrega::desfazer_entrega(srv, &no, s, &criados_no_no).await;
            }
            return Err(r);
        }
    };
    if injetou_continuidade {
        crate::agentes_limites::limpar_continuidade_pendente_sessao(srv, s);
    }
    if mudou_modo {
        registrar_troca_modo_efetivada(
            srv,
            a,
            s,
            &sess,
            &mut v["resultado"],
            modo_enviado.as_ref(),
            modo_rebaixado.as_ref(),
        );
    }
    // M12 (revisão R1) / C6-21.4 / TC6-26: só cancela espera ativa após o nó aceitar o envio humano!
    if a.humano() {
        let _ = crate::agentes_limites::cancelar_esperas_da_sessao(srv, s).await;
        if envio == Envio::Comum {
            let dono_s = sess["dono_sessao"].as_str().unwrap_or(&a.pessoa);
            crate::nucleo::situacao::ao_pessoa_enviar_na_sessao(srv, dono_s, s).await;
        }
    }
    Ok(v)
}

/// G8 parte 2: entrega o agendado de conversa vencido pela mesma `enviar_na_sessao` da rota.
/// Montado em `lib.rs` e passado ao laço do passo (`nucleo::passo::iniciar_loop_com_entrega`).
pub struct EnviadorAgendadoSrv {
    srv: Arc<Srv>,
}

impl EnviadorAgendadoSrv {
    pub fn novo(srv: Arc<Srv>) -> Self {
        Self { srv }
    }
}

impl crate::nucleo::passo::EnviadorConversa for EnviadorAgendadoSrv {
    /// Com prazo menor que o do comando (metade dele, entre 1 e 10 s): um nó lento não segura
    /// o passo (rotinas, risco, conectores) pelo prazo inteiro a cada entrega. Estourou, é
    /// passageira: a próxima tentativa vai com a mesma chave e o nó não duplica. Cancelar no
    /// meio solta a vaga de comando e a trava da sessão; o pendente do comando fica até a
    /// resposta do nó chegar ou a conexão cair, como num comando sem resposta.
    fn entregar<'a>(
        &'a self,
        pedido: &'a crate::nucleo::passo::PedidoEntregaConversa,
    ) -> crate::nucleo::passo::FutEntrega<'a> {
        let prazo = Duration::from_secs(self.srv.cfg.prazo_comando_s / 2)
            .clamp(Duration::from_secs(1), Duration::from_secs(10));
        Box::pin(async move {
            match tokio::time::timeout(prazo, entregar_agendado(&self.srv, pedido)).await {
                Ok(r) => r,
                Err(_) => crate::nucleo::passo::EntregaConversa::Retida(
                    "a entrega passou do prazo".to_owned(),
                ),
            }
        })
    }
}

/// G8 parte 2: a entrega de um agendado de conversa.
/// - Retida, passageira (volta e tenta de novo depois, sem fim): sessão desconhecida aqui
///   (`conversas.sessao` que ainda não é sessão da casca: antes da virada N6 é o caso de
///   todas, e cancelar seria perder os agendados), conversa em turno, nó fora, nó recebeu e
///   ainda não respondeu (`202`; a repetição vai com a mesma chave e o nó não duplica),
///   sessão desconhecida no nó (`404`), limite (`429`) e falha do nó ou do servidor (`5xx`).
/// - Bloqueada (`409`): conta bloqueada (`identidade_divergente`, `isolamento_reprovado`),
///   provedor desligado no nó ou área arquivada. A pessoa ou o administrador desfazem, então
///   é passageira até o teto do passo (`TETO_BLOQUEADA_MS`) e depois permanente.
/// - Recusada, permanente: sessão fechada, e os outros `4xx` (dono ou área `403`,
///   provedor sem rotinas `422`, pedido inválido `400`, texto grande `413`).
/// - Guardada (P-2 do motor): o nó aceitou e a fila da sessão está parada de propósito (a
///   pessoa parou, freio contra laço, ou sessão anterior ao motivo da parada). A ocorrência
///   fecha uma vez e nada abre: quem solta é a pessoa. Sessão em `erro` não é mais recusada
///   aqui: se a fila parou porque o agente caiu, este envio é a mensagem que o reabre.
///
/// Quem fala é o dono do agendado: agendado da pessoa vai como pessoa (origem `pessoa`, S-8);
/// o que o agente deixou vai como serviço com origem `rotina` (o texto já diz que não autoriza
/// nada). A chave `agendado-<id>-<quando>` faz da ocorrência uma entrega só.
///
/// Dúvida #102989: o lembrete que a própria conversa deixou (do agente, uma ocorrência só:
/// avulso ou evento único) vai marcado como [`Envio::LembreteProprio`], e no agente com
/// `lembrete_proprio_suportado` segue ao nó com `lembrete_proprio: true`, ainda com a origem
/// `rotina`. O que repete (`repetir > 0`) e a rotina por evento contínua (`evento_sempre`) não
/// são lembrete: vão sem o campo, recusados (`422`) no provedor sem rotinas.
async fn entregar_agendado(
    srv: &Arc<Srv>,
    p: &crate::nucleo::passo::PedidoEntregaConversa,
) -> crate::nucleo::passo::EntregaConversa {
    use crate::config::{Papel, TipoAtor};
    use crate::nucleo::passo::EntregaConversa as E;
    let Some(n) = srv.nucleo() else {
        return E::Retida("núcleo desligado".to_owned());
    };
    if !util::id_valido(&p.sessao) {
        return E::Retida("a conversa não tem sessão da casca".to_owned());
    }
    let sessao_alvo =
        crate::troca_agente::resolver_sessao_ativa_se_hibernada(srv.banco.pool_nucleo(), &p.sessao)
            .await
            .unwrap_or_else(|| p.sessao.clone());
    let sess = match srv.banco.ler::<Value>(SESSOES, &sessao_alvo) {
        Ok(Some(s)) => s,
        Ok(None) => return E::Retida("sessão desconhecida neste servidor".to_owned()),
        Err(e) => return E::Retida(format!("ler a sessão: {e}")),
    };
    // O texto da recusa não muda: quem classifica a falha lê esta frase.
    if sess["estado"].as_str() == Some("fechada") {
        return E::Recusada("a sessão da conversa está fechada ou em erro".to_owned());
    }
    if !sess["turno"].is_null() {
        return E::Retida("conversa em turno".to_owned());
    }
    if !srv.conectado(sess["no"].as_str().unwrap_or_default()) {
        return E::Retida("nó desconectado".to_owned());
    }
    let ident = match n.areas_srv.resolver_identidade_sync(&p.email) {
        Ok(i) => i,
        Err(e) => return E::Recusada(format!("identidade: {}", e.mensagem)),
    };
    let a = Ator {
        pessoa: ident.pessoa_casca.clone(),
        nome: String::new(),
        papel: Papel::Usuario,
        tipo_ator: if p.como_pessoa {
            TipoAtor::Pessoa
        } else {
            TipoAtor::Servico
        },
        escopos: Vec::new(),
    };
    let corpo = json!({"texto": p.texto, "origem": "rotina"});
    let mut c = HeaderMap::new();
    if let Ok(v) =
        axum::http::HeaderValue::from_str(&format!("agendado-{}-{}", p.agendado_id, p.quando))
    {
        c.insert("idempotency-key", v);
    }
    // Único lugar em que nasce a marca do lembrete próprio: do agente (nunca como pessoa) e de
    // uma ocorrência só. Série e rotina contínua vão como `Comum`: rotina sem campo nenhum.
    let envio = if p.de_agente && !p.como_pessoa && p.ocorrencia_unica {
        Envio::LembreteProprio
    } else {
        Envio::Comum
    };
    match enviar_na_sessao_com(srv, &a, &sessao_alvo, &corpo, &c, envio).await {
        Ok(v) if guardado_em_fila_parada(&v) => E::Guardada(aviso_do_guardado(&v)),
        Ok(_) => E::Aceita,
        Err(r) => match r.status().as_u16() {
            202 => E::Retida("o nó recebeu e ainda não respondeu".to_owned()),
            st @ (404 | 429 | 500..=599) => E::Retida(format!("o envio voltou {st}")),
            409 => E::Bloqueada(
                "o envio voltou 409 (conta bloqueada, provedor desligado ou área arquivada)"
                    .to_owned(),
            ),
            st => E::Recusada(format!("o envio voltou {st}")),
        },
    }
}

pub(crate) async fn listar_fila(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(s): Path<String>,
) -> R {
    let a = ident.ator()?;
    let sess = sessao_autorizada(&srv, &a, &s, false).await?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    match executar(
        &srv,
        &a,
        "fila.listar",
        &c,
        &no,
        "fila.listar",
        json!({"sessao": s}),
    )
    .await
    {
        Ok(mut v) => {
            // : o item que veio de outra conversa leva a origem estrutural.
            crate::nucleo::origem::anotar_fila(&srv, &s, &mut v["fila"]);
            Ok(resposta_ok(&v))
        }
        Err(r) => Ok(*r),
    }
}

pub(crate) async fn comando_fila(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path((s, acao)): Path<(String, String)>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    let (nome, campos): (&str, &[&str]) = match acao.as_str() {
        "editar" => ("fila.editar", &["item", "texto"]),
        "tirar" => ("fila.tirar", &["item"]),
        "soltar" => ("fila.soltar", &[]),
        "promover" => ("fila.promover", &["item", "interromper", "apenas_fila"]),
        _ => return Err(ErroApi::nao_encontrado("Ação desconhecida.")),
    };
    let d = corpo(&b)?;
    // S-45: o tamanho do texto vem antes de qualquer consulta.
    texto_no_limite(&srv, &d)?;
    let _trava_sessao = if matches!(acao.as_str(), "soltar" | "promover") {
        Some(srv.agentes.trava_sessao(&s).lock_owned().await)
    } else {
        None
    };
    let sess = sessao_autorizada(&srv, &a, &s, true).await?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    // Follow-up (MÉDIO / C10-07.9): `fila.soltar` retoma a fila no nó; bloqueia com 409
    // se o perfil estiver em `erro (identidade_divergente | isolamento_reprovado)` ou o provedor
    // estiver desligado no nó (`fila.editar` e `fila.tirar` seguem permitidos para limpeza).
    let mut fez_failover = false;
    if matches!(acao.as_str(), "soltar" | "promover") {
        crate::agentes_contas::verificar_sessao_bloqueada_por_conta(
            &srv,
            &s,
            &no,
            sess["agente"].as_str(),
        )
        .await?;
        if acao == "soltar"
            && crate::agentes_limites::tentar_failover_antes_de_soltar_fila(&srv, &s, &a.pessoa)
                .await
        {
            // P-2: a troca de conta solta só o que se desfaz sozinho (`fila.soltar`
            // automático). Quem pediu este `soltar` foi alguém: na troca de conta no mesmo
            // agente o comando de sempre segue abaixo; na troca para outro agente a sessão
            // antiga já foi fechada e substituída (a nova abriu levando a fila pendente),
            // então não mandamos `fila.soltar` à sessão morta.
            fez_failover = true;
            if a.humano() {
                let _ = crate::agentes_limites::cancelar_esperas_da_sessao(&srv, &s).await;
            }
            if let Some(nova) = sessao_substituida_por(&srv, &s) {
                return Ok(resposta_ok(&json!({
                    "ok": true,
                    "resultado": {
                        "retomou": true,
                        "failover": true,
                        "substituida_por": nova,
                    }
                })));
            }
        } else {
            let _ = crate::agentes_limites::assegurar_conta_saudavel_antes_de_enviar(
                &srv, &s, &a.pessoa,
            )
            .await;
            crate::agentes_limites::injetar_continuidade_antes_de_soltar_fila(&srv, &s, &no).await;
        }
    }
    let mut dados = json!({"sessao": s});
    for k in campos {
        if let Some(v) = d.get(*k) {
            dados[*k] = v.clone();
        }
    }
    texto_no_limite(&srv, &dados)?;
    if let Some(i) = dados.get("item")
        && !i.as_str().is_some_and(util::id_valido)
    {
        return Err(ErroApi::invalido("item inválido."));
    }
    // : o item da fila que veio de outra conversa (`origem: colega`) não é texto da pessoa:
    // não se edita como se fosse dela. Sobram `tirar` (descartar) e `soltar` (a fila inteira).
    if acao == "editar"
        && let Some(item) = dados["item"].as_str()
        && crate::nucleo::origem::item_de_colega(&sess, item)
    {
        return Err(ErroApi::novo(
            409,
            "fila.item_de_outra_conversa",
            "Esse item veio de outra conversa: não dá pra editar como se fosse teu. Dá pra tirá-lo da fila.",
            false,
        ));
    }
    let retomada_de_erro = if matches!(acao.as_str(), "soltar" | "promover") {
        preparar_retomada_erro(&srv, &a.pessoa, &c, nome, &sess, &dados)?
    } else {
        None
    };
    match finalizar_retomada_erro(
        &srv,
        &s,
        &no,
        retomada_de_erro,
        executar(&srv, &a, nome, &c, &no, nome, dados).await,
    ) {
        Ok(mut v) => {
            if matches!(acao.as_str(), "soltar" | "promover") {
                duvidas_guardadas_seguem(&srv, &s, &acao, &v).await;
            }
            if fez_failover {
                v["resultado"]["retomou"] = json!(true);
                v["resultado"]["failover"] = json!(true);
            }
            Ok(resposta_ok(&v))
        }
        // Só vale responder ok no erro do `fila.soltar` quando a sessão foi substituída por
        // outra na troca para outro agente: na troca de conta na mesma sessão, erro real do nó
        // volta ao chamador em vez de fingir sucesso.
        Err(r) if fez_failover => {
            if let Some(nova) = sessao_substituida_por(&srv, &s) {
                Ok(resposta_ok(&json!({
                    "ok": true,
                    "resultado": {
                        "retomou": true,
                        "failover": true,
                        "substituida_por": nova,
                    }
                })))
            } else {
                Ok(*r)
            }
        }
        Err(r) => Ok(*r),
    }
}

/// Solta a fila de uma sessão pelo operador local (`servico operar fila soltar`), usando o mesmo
/// miolo e validações de `POST /api/v1/sessoes/{id}/fila/soltar` (trava da sessão, failover,
/// `preparar_retomada_erro`, encaminhamento `fila.soltar` ao nó e `duvidas_guardadas_seguem`).
pub(crate) async fn soltar_fila_pelo_operador(
    srv: &Arc<Srv>,
    a: &Ator,
    s: &str,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    if !util::id_valido(s) {
        return Err(ErroApi::invalido("sessao inválida."));
    }
    let _trava_sessao = srv.agentes.trava_sessao(s).lock_owned().await;
    let sess = sessao_autorizada(srv, a, s, true).await?;
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    let fila = &sess["fila"];
    let parada = fila["parada"].as_bool().unwrap_or(false);
    let parada_por = fila["parada_por"].as_str().unwrap_or("");
    let itens_qtd = fila["itens"].as_array().map_or(0, Vec::len);
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "sessao": s,
            "no": no,
            "estado": sess["estado"],
            "parada": parada,
            "parada_por": if parada_por.is_empty() { Value::Null } else { json!(parada_por) },
            "itens_qtd": itens_qtd,
        }));
    }
    crate::agentes_contas::verificar_sessao_bloqueada_por_conta(
        srv,
        s,
        &no,
        sess["agente"].as_str(),
    )
    .await?;
    let mut fez_failover = false;
    if crate::agentes_limites::tentar_failover_antes_de_soltar_fila(srv, s, &a.pessoa).await {
        fez_failover = true;
        if a.humano() {
            let _ = crate::agentes_limites::cancelar_esperas_da_sessao(srv, s).await;
        }
        if let Some(nova) = sessao_substituida_por(srv, s) {
            return Ok(json!({
                "ok": true,
                "sessao": s,
                "retomou": true,
                "failover": true,
                "substituida_por": nova,
            }));
        }
    } else {
        let _ = crate::agentes_limites::assegurar_conta_saudavel_antes_de_enviar(srv, s, &a.pessoa)
            .await;
        crate::agentes_limites::injetar_continuidade_antes_de_soltar_fila(srv, s, &no).await;
    }
    let dados = json!({ "sessao": s });
    let cab = HeaderMap::new();
    let retomada_de_erro =
        preparar_retomada_erro(srv, &a.pessoa, &cab, "fila.soltar", &sess, &dados)?;
    let chave = comandos::chave(srv, &a.pessoa, "fila.soltar", None, &no, "fila.soltar")?;
    let res = comandos::encaminhar(
        srv,
        &no,
        "fila.soltar",
        dados,
        Some(chave),
        prazo(srv, "fila.soltar"),
    )
    .await;
    match res {
        Ok(Resultado::Resposta(mut v)) if v["ok"] == true => {
            if let Some(ultimo_evento_antes) = retomada_de_erro
                && guardado_em_fila_parada(&v)
            {
                reverter_guardado_no_banco(&srv.banco, s, &no, ultimo_evento_antes);
            }
            duvidas_guardadas_seguem(srv, s, "soltar", &v).await;
            if fez_failover {
                v["resultado"]["retomou"] = json!(true);
                v["resultado"]["failover"] = json!(true);
            }
            Ok(json!({
                "ok": true,
                "sessao": s,
                "no": no,
                "resultado": v["resultado"],
            }))
        }
        Ok(Resultado::Resposta(v)) => {
            if let Some(ultimo_evento_antes) = retomada_de_erro {
                reverter_retomada_erro(srv, s, &no, ultimo_evento_antes);
            }
            if fez_failover
                && let Some(nova) = sessao_substituida_por(srv, s)
            {
                return Ok(json!({
                    "ok": true,
                    "sessao": s,
                    "retomou": true,
                    "failover": true,
                    "substituida_por": nova,
                }));
            }
            Err(ErroApi::do_no(&v["erro"]))
        }
        Ok(Resultado::EmAndamento { chave }) => Ok(json!({
            "ok": true,
            "sessao": s,
            "situacao": "em_andamento",
            "chave": chave,
        })),
        Err(e) => {
            if let Some(ultimo_evento_antes) = retomada_de_erro {
                reverter_retomada_erro(srv, s, &no, ultimo_evento_antes);
            }
            if fez_failover
                && let Some(nova) = sessao_substituida_por(srv, s)
            {
                return Ok(json!({
                    "ok": true,
                    "sessao": s,
                    "retomou": true,
                    "failover": true,
                    "substituida_por": nova,
                }));
            }
            Err(e)
        }
    }
}

/// Sessão substituta gravada na cópia local quando a troca para outro agente fechou `sessao`.
fn sessao_substituida_por(srv: &Srv, sessao: &str) -> Option<String> {
    let s = srv.banco.ler::<Value>(SESSOES, sessao).ok().flatten()?;
    s["substituida_por"]
        .as_str()
        .filter(|id| util::id_valido(id))
        .map(str::to_owned)
}

// ------------------------------------------------------------ permissões

const CAMPOS_PERMISSAO: &[&str] = &[
    "pedido",
    "sessao",
    // C-24: o nó de origem também (campo a mais; S-43 segue igual).
    "no",
    "turno",
    "chamada",
    "tipo_ferramenta",
    "titulo",
    "conteudo_cru",
    "resumo",
    "caminhos",
    "fora_da_pasta",
    "opcoes",
    "vence_em",
    "sinais_texto",
    "mascarado",
];

pub(crate) async fn listar_permissoes(
    State(srv): State<Arc<Srv>>,
    _c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> R {
    let a = ident.ator()?;
    // C-B4 (R M-1): `?area=` autoriza a área e filtra pelas sessões dela; sem ela, só as
    // sessões de áreas que a pessoa vê agora (C-B2).
    let q = consulta(&uri);
    let filtro_area: Option<String> =
        match param(&q, "area").map(str::trim).filter(|x| !x.is_empty()) {
            Some(aid) => match srv.nucleo() {
                Some(n) => Some(n.areas_srv.autorizar(&a, aid).await?.0.id),
                None => Some(aid.to_owned()),
            },
            None => None,
        };
    let sessoes: HashSet<String> = srv
        .banco
        .listar::<Value>(SESSOES)
        .map_err(|e| ErroApi::interno(&e))?
        .into_iter()
        .filter(|(_, s)| s["dono_sessao"].as_str() == Some(a.pessoa.as_str()))
        .filter(|(_, s)| match &filtro_area {
            Some(aid) => sessao_na_area(&srv, s, aid),
            None => sessao_visivel(&srv, &a, s),
        })
        .map(|(k, _)| k)
        .collect();
    let todas: Vec<(String, Value)> = srv
        .banco
        .listar(PERMISSOES)
        .map_err(|e| ErroApi::interno(&e))?;
    let lista: Vec<Value> = todas
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| {
            p["pendente"] == true && p["sessao"].as_str().is_some_and(|s| sessoes.contains(s))
        })
        .map(|p| {
            let mut o = json!({});
            for k in CAMPOS_PERMISSAO {
                o[*k] = p.get(*k).cloned().unwrap_or(Value::Null);
            }
            o
        })
        .collect();
    ok(json!({"ok": true, "permissoes": lista}))
}

fn motivo_tardio(m: &str) -> &'static str {
    match m {
        "vencida" => "vencida",
        "turno_cancelado" => "turno_cancelado",
        "sessao_reiniciou" => "sessao_reiniciou",
        "teto_de_pedidos" => "teto_de_pedidos",
        _ => "ja_respondida",
    }
}

/// S-24: só o dono da sessão, como pessoa; `quem` vem da identidade;
/// resumo conferido em tempo constante contra o de `permissao.pedida`.
pub(crate) async fn responder_permissao(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(pedido): Path<String>,
    b: Bytes,
) -> R {
    let a = ident.ator()?;
    if !a.humano() {
        return Err(ErroApi::proibido(
            "Credencial de serviço não responde permissão (S-8, S-24).",
        ));
    }
    let d = corpo(&b)?;
    let (Some(s), Some(turno), Some(opcao)) = (
        d["sessao"].as_str(),
        d["turno"].as_str(),
        d["opcao"].as_str(),
    ) else {
        return Err(ErroApi::invalido("Faltam sessao, turno ou opcao."));
    };
    if !util::id_valido(&pedido) || !util::id_valido(turno) || opcao.is_empty() || opcao.len() > 256
    {
        return Err(ErroApi::invalido("Identificadores inválidos."));
    }
    // C-B2: responder permissão é comando na sessão: escrita na área dela.
    let sess = sessao_autorizada(&srv, &a, s, true).await?;
    let resumo = d["resumo"]
        .as_str()
        .filter(|r| r.starts_with("hmac-sha256:") && r.len() <= 256);
    let Some(resumo) = resumo else {
        return Err(ErroApi::invalido("resumo ausente ou mal formado (M-26)."));
    };
    // CM-31 F-4: replay idempotente devolve a resposta original mesmo após 24 h ou encerramento.
    let no_perm = sess["no"].as_str().unwrap_or_default().to_owned();
    let dados_perm = json!({"sessao": s, "turno": turno, "pedido": pedido, "resumo": resumo, "opcao": opcao, "quem": {"pessoa": a.pessoa, "nome": a.nome}});
    if let Some(cliente) = c.get("idempotency-key").and_then(|v| v.to_str().ok()) {
        let k = comandos::chave(
            &srv,
            &a.pessoa,
            "permissao.responder",
            Some(cliente),
            &no_perm,
            "permissao.responder",
        )?;
        let corpo_sha256 = util::sha256_hex(dados_perm.to_string().as_bytes());
        if let Some((_, resp_json)) = comandos::verificar_idempotencia_http(
            &srv,
            &a.pessoa,
            "POST",
            "permissao.responder",
            &k,
            &corpo_sha256,
        )? && let Ok(mut v) = serde_json::from_str::<Value>(&resp_json)
        {
            v["repetida"] = json!(true);
            return Ok(resposta_ok(&v));
        }
    }
    validar_visto_ate(&srv, &a, &d)?;
    let p: Option<Value> = srv
        .banco
        .ler(PERMISSOES, &projecao::chave_permissao(s, &pedido))
        .map_err(|e| ErroApi::interno(&e))?;
    let sem_efeito = |motivo: &str| -> R {
        srv.banco.auditar(json!({"tipo": "permissao.resposta", "pessoa": a.pessoa, "sessao": s, "pedido": pedido, "opcao": opcao, "resultado": "sem_efeito", "motivo": motivo, "encaminhada": false}));
        ok(json!({"ok": true, "resultado": {"situacao": "sem_efeito", "motivo": motivo}}))
    };
    let Some(p) = p else {
        return sem_efeito("nao_encontrado");
    };
    if p["turno"].as_str() != Some(turno) {
        return sem_efeito("turno_diferente");
    }
    if p["pendente"] != true {
        return sem_efeito(motivo_tardio(
            p["motivo_encerramento"].as_str().unwrap_or_default(),
        ));
    }
    let original = p["resumo"].as_str().unwrap_or_default();
    if !util::iguais(resumo.as_bytes(), original.as_bytes()) {
        return sem_efeito("resumo_diferente");
    }
    let no = sess["no"].as_str().unwrap_or_default().to_owned();
    let dados = json!({"sessao": s, "turno": turno, "pedido": pedido, "resumo": original, "opcao": opcao, "quem": {"pessoa": a.pessoa, "nome": a.nome}});
    let r = executar(
        &srv,
        &a,
        "permissao.responder",
        &c,
        &no,
        "permissao.responder",
        dados,
    )
    .await;
    let (resultado, resp) = match r {
        Ok(v) => (v["resultado"].clone(), resposta_ok(&v)),
        Err(resp) => (json!({"http": resp.status().as_u16()}), *resp),
    };
    srv.banco.auditar(json!({"tipo": "permissao.resposta", "pessoa": a.pessoa, "sessao": s, "pedido": pedido, "opcao": opcao, "resultado": resultado, "encaminhada": true}));
    Ok(resp)
}

// ------------------------------------------------------------ fluxo ao vivo

/// S-42: assina o canal em memória antes de ler o banco, manda o que está
/// gravado depois de `desde_evento` e passa ao vivo sem repetir.
///
/// C-13, S-42 (Base-3, item 3.1): com o cookie de navegador, o fluxo do
/// Caderno 1 também assina a derrubada da sessão e a revalida depois de
/// assinar, igual ao de `/api/v1`; `sair` derruba as duas correntes. Com
/// `Bearer` e proxy, nada muda.
async fn fluxo(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<crate::seguranca::Credencial>,
) -> R {
    let a = ident.ator()?;
    let derrubar = crate::api_v1::derrubar(&srv, &cred)?;
    let q = consulta(&uri);
    let filtro = param(&q, "sessao").map(str::to_owned);
    // C-B4 (G B-01.4): o fluxo legado tem a mesma conferência do `/api/v1/fluxo`. Com o
    // núcleo, o fluxo de uma sessão vale pela área dela; o global, pela área ativa da
    // pessoa. Os dois assinam a derrubada (tirar da área ou arquivar derruba na hora).
    let (area, derrubar_area) = match srv.nucleo() {
        Some(n) => {
            let alvo = match &filtro {
                Some(sid) => {
                    let sess = sessao_minha(&srv, &a, sid)?;
                    n.areas_srv.area_da_sessao_sync(&sess)
                }
                None => n.areas_srv.area_ativa_efetiva(&a).await?.0,
            };
            let (reg, _) = n.areas_srv.autorizar_ativa(&a, &alvo, false).await?;
            let rx = srv.assinar_derrubada_area(&a.pessoa, &reg.id);
            if !n.areas_srv.eh_membro_sync(&a.pessoa, &reg.id) {
                return Err(ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Sem permissão para esta área.",
                    false,
                ));
            }
            (filtro.is_none().then_some(reg.id), Some(rx))
        }
        None => (None, None),
    };
    fluxo_com(
        srv,
        a,
        &c,
        &uri,
        OpFluxo {
            sessao: filtro,
            area,
            api_v1: false,
            derrubar,
            derrubar_area,
        },
    )
}

/// Como o fluxo é servido: `/v1/fluxo` (Caderno 1) ou `/api/v1/*/fluxo`
/// (Caderno 2, C-21).
pub(crate) struct OpFluxo {
    pub sessao: Option<String>,
    /// PS-C1: filtro explícito por área no fluxo global (`/api/v1/fluxo?area=<id>`).
    pub area: Option<String>,
    /// `event: <nome>` (C-21) em vez de `event: evento`; no fluxo global,
    /// só os eventos de estado e os avisos de nó e pareamento.
    pub api_v1: bool,
    /// C-13, S-42: a saída da sessão de navegador derruba o fluxo.
    pub derrubar: Option<tokio::sync::watch::Receiver<bool>>,
    /// PS-C1: remoção de membro ou arquivamento da área derruba o fluxo imediatamente.
    pub derrubar_area: Option<tokio::sync::watch::Receiver<bool>>,
}

/// C-21: eventos de mudança de estado entregues no fluxo global.
pub const EVENTOS_GLOBAIS: &[&str] = &[
    "sessao.aberta",
    "sessao.estado",
    "sessao.info",
    "permissao.pedida",
    "permissao.encerrada",
    "turno.inicio",
    "turno.fim",
    "fila.mudou",
];

/// O aviso vai a esta pessoa? (S-13, S-22, PS-C1, C10-32.2)
fn aviso_visivel(
    srv: &Srv,
    a: &Ator,
    eh_so_apps: bool,
    av: &crate::Aviso,
    area_filtro: Option<&str>,
) -> bool {
    if (av.nome.starts_with("agente_conta.")
        || av.nome.starts_with("limite.")
        || av.nome.starts_with("espera.limite_")
        || av.nome.starts_with("ideia.")
        || av.nome.starts_with("colab."))
        && (!a.humano() || eh_so_apps)
    {
        return false;
    }
    match &av.publico {
        crate::Publico::Pareamento(criador) => a.humano() && (criador == &a.pessoa || a.admin()),
        crate::Publico::No(no) => srv
            .banco
            .ler::<No>(NOS, no)
            .ok()
            .flatten()
            .is_some_and(|n| pode_usar_no(a, &n) || a.admin()),
        crate::Publico::DetalheDoNo(no) => srv
            .banco
            .ler::<No>(NOS, no)
            .ok()
            .flatten()
            .is_some_and(|n| pode_usar_no(a, &n)),
        crate::Publico::Pessoa(pessoa) => {
            pessoa == &a.pessoa
                || srv
                    .nucleo()
                    .is_some_and(|n| n.areas_srv.mesma_pessoa_sync(&a.pessoa, pessoa))
        }
        crate::Publico::Area { area, pessoa } => {
            if let Some(filtro) = area_filtro
                && filtro != area
            {
                return false;
            }
            let Some(n) = srv.nucleo() else {
                return false;
            };
            if !n.areas_srv.eh_membro_sync(&a.pessoa, area) {
                return false;
            }
            if let Some(p) = pessoa
                && !n.areas_srv.mesma_pessoa_sync(&a.pessoa, p)
            {
                return false;
            }
            true
        }
        // : a mesma regra da lista de sessões (dono e nó por `sessao_minha`, área da
        // sessão no filtro do fluxo e membro dela) e o dono é a pessoa da conversa.
        crate::Publico::Sessao { sessao, pessoa } => {
            let Ok(sess) = sessao_minha(srv, a, sessao) else {
                return false;
            };
            let Some(n) = srv.nucleo() else {
                return false;
            };
            if !n.areas_srv.mesma_pessoa_sync(&a.pessoa, pessoa) {
                return false;
            }
            let area = n.areas_srv.area_da_sessao_sync(&sess);
            if area_filtro.is_some_and(|f| f != area) {
                return false;
            }
            n.areas_srv.eh_membro_sync(&a.pessoa, &area)
        }
    }
}

// `ErroApi` passa de 128 bytes só com a unificação de recursos do espaço de
// trabalho inteiro; é o mesmo padrão das 39 funções do Caderno 1 (B-1).
#[allow(clippy::result_large_err)]
pub(crate) fn fluxo_com(srv: Arc<Srv>, a: Ator, c: &HeaderMap, uri: &Uri, op: OpFluxo) -> R {
    let filtro = op.sessao.clone();
    if let Some(s) = &filtro {
        sessao_minha(&srv, &a, s)?;
    }
    let q = consulta(uri);
    let ultimo_cab = c
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let desde_txt = ultimo_cab
        .or_else(|| {
            param(&q, "desde_seq")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            param(&q, "desde_evento")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    // CM-29: cursor público é sempre versionado `g1:<seq_global>`.
    // Qualquer valor sem versão (ex.: `42`) ou versão desconhecida (`g2:1`) dispara
    // `event: reconectar` com `motivo: "ressincronizar"` + `seq_atual` e fecha a corrente.
    let desde: u64 = match desde_txt {
        None => 0,
        Some(raw) => match parsear_cursor_global(&raw) {
            Some(n) => n,
            None => {
                // M2 (revisão 2208): aplica backoff explícito (`retry: 10000`) para clientes SSE
                // pré-deploy enviando `Last-Event-ID` numérico legado, evitando laço apertado.
                let atual = srv.banco.ultimo_seq_global().unwrap_or(0);
                let ev = Event::default()
                    .retry(Duration::from_secs(10))
                    .event("reconectar")
                    .data(
                        json!({
                            "motivo": "ressincronizar",
                            "seq_atual": formatar_cursor_global(atual),
                            "tentar_em_ms": 10_000,
                        })
                        .to_string(),
                    );
                let corrente =
                    futures_util::stream::once(async move { Ok::<Event, Infallible>(ev) });
                return Ok(Sse::new(corrente).into_response());
            }
        },
    };
    let area_filtro = op.area.clone();
    let api_v1 = op.api_v1;
    let global_v1 = api_v1 && filtro.is_none();
    let passa = move |e: &Value| {
        !global_v1
            || e["nome"]
                .as_str()
                .is_some_and(|n| EVENTOS_GLOBAIS.contains(&n))
    };
    let srv_fmt = srv.clone();
    let formatar = move |seq_global: u64, e: &Value| {
        let enriquecido = enriquecer_evento_modo(&srv_fmt, e);
        let alvo = enriquecido.as_ref().unwrap_or(e);
        if api_v1 {
            evento_sse_v1(seq_global, alvo)
        } else {
            evento_sse(seq_global, alvo)
        }
    };
    // S-45: no máximo N fluxos simultâneos por pessoa. A vaga vai com a
    // corrente e volta quando o cliente sai.
    let vaga = srv
        .fluxos
        .pegar(&a.pessoa, srv.cfg.limites.fluxos_por_pessoa)
        .ok_or_else(|| seguranca::muitos("Fluxos ao vivo simultâneos acima do limite."))?;
    let mut rx = srv.ao_vivo.subscribe();
    let mut avisos = global_v1.then(|| srv.avisos.subscribe());
    // S-42, contrapressão: fila limitada por cliente. A tarefa nunca espera
    // o cliente ao vivo (`try_send`); estourou, marca e sai, e a corrente
    // fecha com `reconectar` a partir do último `seq_global` entregue (`CM-29`).
    let (tx, out) = tokio::sync::mpsc::channel::<(Option<(u64, Option<u64>)>, Event)>(
        srv.cfg.limites.fila_fluxo,
    );
    let estourou = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let estourou2 = estourou.clone();
    let srv2 = srv.clone();
    let srv_estado = srv.clone();
    let pessoa = a.pessoa.clone();
    let pessoa_estado = a.pessoa.clone();
    let ator = a.clone();
    let eh_so_apps = srv
        .banco
        .ler::<Value>(banco::CONTAS, &a.pessoa)
        .ok()
        .flatten()
        .is_some_and(|c| c["escopo_acesso"].as_str() == Some("so_apps"));
    // S-45: a vaga do fluxo fica com a corrente e com a tarefa; só volta
    // quando as duas saem (uma tarefa órfã contaria contra o teto).
    let vaga = Arc::new(vaga);
    let vaga_tarefa = vaga.clone();
    tokio::spawn(async move {
        let _vaga = vaga_tarefa;
        let marcar = || estourou2.store(true, std::sync::atomic::Ordering::SeqCst);
        let minhas = |srv: &Srv| -> Vec<String> {
            match &filtro {
                Some(s) => crate::troca_agente::sessoes_da_thread_de_sync(srv, s),
                None => srv
                    .banco
                    .listar::<Value>(SESSOES)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, s)| s["dono_sessao"].as_str() == Some(pessoa.as_str()))
                    .filter(|(_, s)| {
                        area_filtro
                            .as_deref()
                            .is_none_or(|aid| sessao_na_area(srv, s, aid))
                    })
                    .map(|(k, _)| k)
                    .collect(),
            }
        };
        let mut ultimo = desde;
        let sessoes = minhas(&srv2);
        let ler_pessoa = global_v1 && ator.humano() && !eh_so_apps;
        // M10 (revisão R1) / CM-29 / C10-32.1 / TC10-33: drena eventos de sessões e eventos por
        // pessoa intercalados em ordem estritamente monotônica de `seq_global`, sem emitir cursores
        // fora de ordem nem pular evento de sessão chegado entre lotes.
        let mut cursor_s = desde;
        let mut cursor_p = desde;
        let mut buf_s: std::collections::VecDeque<(u64, u64, Value)> =
            std::collections::VecDeque::new();
        let mut buf_p: std::collections::VecDeque<(u64, String, Value)> =
            std::collections::VecDeque::new();
        let mut fim_s = false;
        let mut fim_p = !ler_pessoa;
        loop {
            if buf_s.is_empty() && !fim_s {
                let lote = srv2
                    .banco
                    .eventos_consumo_sessoes_desde(&sessoes, cursor_s, 500)
                    .unwrap_or_default();
                if lote.len() < 500 {
                    fim_s = true;
                }
                if let Some((ult_sg, _, _)) = lote.last() {
                    cursor_s = *ult_sg;
                }
                buf_s.extend(lote);
            }
            if buf_p.is_empty() && !fim_p {
                let lote_p = srv2
                    .banco
                    .eventos_consumo_pessoa_desde(&pessoa, cursor_p, 500)
                    .unwrap_or_default();
                if lote_p.len() < 500 {
                    fim_p = true;
                }
                if let Some((ult_sg, _, _)) = lote_p.last() {
                    cursor_p = *ult_sg;
                }
                if fim_s
                    && buf_s.is_empty()
                    && lote_p.first().is_some_and(|(sg_p, _, _)| *sg_p > cursor_s)
                {
                    let extra = srv2
                        .banco
                        .eventos_consumo_sessoes_desde(&sessoes, cursor_s, 500)
                        .unwrap_or_default();
                    if let Some((ult_sg, _, _)) = extra.last() {
                        cursor_s = *ult_sg;
                    }
                    buf_s.extend(extra);
                }
                buf_p.extend(lote_p);
            }
            match (buf_s.front().map(|x| x.0), buf_p.front().map(|x| x.0)) {
                (None, None) => break,
                (Some(sg_s), Some(sg_p)) if sg_s <= sg_p => {
                    if let Some((sg, ev_id, e)) = buf_s.pop_front()
                        && sg > ultimo
                    {
                        if passa(&e)
                            && tx
                                .send((Some((sg, Some(ev_id))), formatar(sg, &e)))
                                .await
                                .is_err()
                        {
                            return;
                        }
                        ultimo = sg;
                    }
                }
                (Some(_), None) => {
                    if let Some((sg, ev_id, e)) = buf_s.pop_front()
                        && sg > ultimo
                    {
                        if passa(&e)
                            && tx
                                .send((Some((sg, Some(ev_id))), formatar(sg, &e)))
                                .await
                                .is_err()
                        {
                            return;
                        }
                        ultimo = sg;
                    }
                }
                (_, Some(_)) => {
                    if let Some((sg, nome_p, dados_p)) = buf_p.pop_front()
                        && sg > ultimo
                    {
                        let mut d =
                            json!({"nome": nome_p, "dados": dados_p, "hora": util::agora()});
                        if let Some(no) = dados_p.get("no") {
                            d["no"] = no.clone();
                        }
                        let ev = Event::default()
                            .id(formatar_cursor_global(sg))
                            .event(nome_p)
                            .data(d.to_string());
                        if tx.send((Some((sg, None)), ev)).await.is_err() {
                            return;
                        }
                        ultimo = sg;
                    }
                }
            }
        }
        let mut conhecidas: HashSet<String> = sessoes.into_iter().collect();
        // H2: rastreia até qual `seq_global` ambos os canais (`ao_vivo` + `avisos` persistidos)
        // já foram drenados em ordem estrita; sempre que qualquer canal entregar `sg > cursor_drenado + 1`,
        // busca a lacuna `(cursor_drenado, sg)` no banco (garantidamente já commitada sob `srv.gravacao`)
        // e entrega tudo `< sg` antes de emitir `sg`.
        let mut cursor_drenado = ultimo.max(cursor_s).max(cursor_p);
        enum DrenarRes {
            Ok,
            Cheio,
            Fechado,
        }
        let drenar_lacuna = |alvo_sg: u64,
                             cursor_drenado: &mut u64,
                             conhecidas: &mut HashSet<String>|
         -> DrenarRes {
            if alvo_sg <= *cursor_drenado + 1 {
                return DrenarRes::Ok;
            }
            if filtro.is_none() {
                for sid in minhas(&srv2) {
                    conhecidas.insert(sid);
                }
            } else if let Some(ref s_f) = filtro {
                for sid in crate::troca_agente::sessoes_da_thread_de_sync(&srv2, s_f) {
                    conhecidas.insert(sid);
                }
            }
            let sess_vec: Vec<String> = conhecidas.iter().cloned().collect();
            let mut cs = *cursor_drenado;
            let mut cp = *cursor_drenado;
            let mut bs: std::collections::VecDeque<(u64, u64, Value)> =
                std::collections::VecDeque::new();
            let mut bp: std::collections::VecDeque<(u64, String, Value)> =
                std::collections::VecDeque::new();
            let mut fs = false;
            let mut fp = !ler_pessoa;
            loop {
                if bs.is_empty() && !fs {
                    let lote = srv2
                        .banco
                        .eventos_consumo_sessoes_desde(&sess_vec, cs, 200)
                        .unwrap_or_default();
                    if lote.len() < 200 {
                        fs = true;
                    }
                    if let Some((u, _, _)) = lote.last() {
                        cs = *u;
                        if *u >= alvo_sg {
                            fs = true;
                        }
                    }
                    bs.extend(lote.into_iter().filter(|(sg, _, _)| *sg < alvo_sg));
                }
                if bp.is_empty() && !fp {
                    let lote_p = srv2
                        .banco
                        .eventos_consumo_pessoa_desde(&pessoa, cp, 200)
                        .unwrap_or_default();
                    if lote_p.len() < 200 {
                        fp = true;
                    }
                    if let Some((u, _, _)) = lote_p.last() {
                        cp = *u;
                        if *u >= alvo_sg {
                            fp = true;
                        }
                    }
                    bp.extend(lote_p.into_iter().filter(|(sg, _, _)| *sg < alvo_sg));
                }
                match (bs.front().map(|x| x.0), bp.front().map(|x| x.0)) {
                    (None, None) => break,
                    (Some(sg_s), Some(sg_p)) if sg_s <= sg_p => {
                        if let Some((sg, ev_id, e)) = bs.pop_front()
                            && sg > *cursor_drenado
                            && sg < alvo_sg
                        {
                            if passa(&e) {
                                match tx.try_send((Some((sg, Some(ev_id))), formatar(sg, &e))) {
                                    Ok(()) => {}
                                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                        return DrenarRes::Cheio;
                                    }
                                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                        return DrenarRes::Fechado;
                                    }
                                }
                            }
                            *cursor_drenado = sg;
                        }
                    }
                    (Some(_), None) => {
                        if let Some((sg, ev_id, e)) = bs.pop_front()
                            && sg > *cursor_drenado
                            && sg < alvo_sg
                        {
                            if passa(&e) {
                                match tx.try_send((Some((sg, Some(ev_id))), formatar(sg, &e))) {
                                    Ok(()) => {}
                                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                        return DrenarRes::Cheio;
                                    }
                                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                        return DrenarRes::Fechado;
                                    }
                                }
                            }
                            *cursor_drenado = sg;
                        }
                    }
                    (_, Some(_)) => {
                        if let Some((sg, nome_p, dados_p)) = bp.pop_front()
                            && sg > *cursor_drenado
                            && sg < alvo_sg
                        {
                            let mut d =
                                json!({"nome": nome_p, "dados": dados_p, "hora": util::agora()});
                            if let Some(no) = dados_p.get("no") {
                                d["no"] = no.clone();
                            }
                            let ev = Event::default()
                                .id(formatar_cursor_global(sg))
                                .event(nome_p)
                                .data(d.to_string());
                            match tx.try_send((Some((sg, None)), ev)) {
                                Ok(()) => *cursor_drenado = sg,
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    return DrenarRes::Cheio;
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                    return DrenarRes::Fechado;
                                }
                            }
                        }
                    }
                }
            }
            if alvo_sg > 0 {
                *cursor_drenado = (*cursor_drenado).max(alvo_sg - 1);
            }
            DrenarRes::Ok
        };
        loop {
            // C-13, S-42 (Base-2, item 2.3): o cliente fechou (a corrente
            // caiu e levou o receptor), a tarefa sai na hora, mesmo sem
            // nenhum evento novo; nada de tarefa órfã esperando o canal.
            let recebido = match avisos.as_mut() {
                Some(av) => tokio::select! {
                    r = rx.recv() => Ok(r),
                    r = av.recv() => Err(r),
                    _ = tx.closed() => return,
                },
                None => tokio::select! {
                    r = rx.recv() => Ok(r),
                    _ = tx.closed() => return,
                },
            };
            let r = match recebido {
                Ok(r) => r,
                Err(Ok(av)) => {
                    if let Some(sg) = av.seq_global {
                        if sg <= cursor_drenado {
                            continue;
                        }
                        match drenar_lacuna(sg, &mut cursor_drenado, &mut conhecidas) {
                            DrenarRes::Ok => {}
                            DrenarRes::Cheio => return marcar(),
                            DrenarRes::Fechado => return,
                        }
                    }
                    if aviso_visivel(&srv2, &ator, eh_so_apps, &av, area_filtro.as_deref()) {
                        let mut d =
                            json!({"nome": av.nome, "dados": av.dados, "hora": util::agora()});
                        if let Some(no) = av.dados.get("no") {
                            d["no"] = no.clone();
                        }
                        let mut ev = Event::default().event(av.nome.clone()).data(d.to_string());
                        let marcacao = if let Some(sg) = av.seq_global {
                            ev = ev.id(formatar_cursor_global(sg));
                            Some((sg, None))
                        } else {
                            None
                        };
                        match tx.try_send((marcacao, ev)) {
                            Ok(()) => {
                                if let Some(sg) = av.seq_global {
                                    cursor_drenado = cursor_drenado.max(sg);
                                }
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                return marcar();
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    } else if let Some(sg) = av.seq_global {
                        cursor_drenado = cursor_drenado.max(sg);
                    }
                    continue;
                }
                Err(Err(RecvError::Lagged(_))) => return marcar(),
                Err(Err(RecvError::Closed)) => {
                    avisos = None;
                    continue;
                }
            };
            match r {
                Ok(ev) => {
                    if ev.seq_global <= cursor_drenado {
                        continue;
                    }
                    match drenar_lacuna(ev.seq_global, &mut cursor_drenado, &mut conhecidas) {
                        DrenarRes::Ok => {}
                        DrenarRes::Cheio => return marcar(),
                        DrenarRes::Fechado => return,
                    }
                    let Some(s) = &ev.sessao else {
                        cursor_drenado = cursor_drenado.max(ev.seq_global);
                        continue;
                    };
                    let minha = match &filtro {
                        Some(_) => {
                            if ev.envelope["nome"].as_str() == Some("thread.troca_aplicada")
                                && ev.envelope["dados"]["de"]["sessao"]
                                    .as_str()
                                    .is_some_and(|de| conhecidas.contains(de))
                                && let Some(para_s) = ev.envelope["dados"]["para"]["sessao"]
                                    .as_str()
                                    .filter(|x| !x.is_empty())
                            {
                                conhecidas.insert(para_s.to_owned());
                            }
                            conhecidas.contains(s)
                        }
                        None => {
                            if !conhecidas.contains(s) {
                                let dono =
                                    srv2.banco.ler::<Value>(SESSOES, s).ok().flatten().map(|x| {
                                        x["dono_sessao"].as_str() == Some(pessoa.as_str())
                                            && area_filtro
                                                .as_deref()
                                                .is_none_or(|aid| sessao_na_area(&srv2, &x, aid))
                                    });
                                if dono == Some(true) {
                                    conhecidas.insert(s.clone());
                                }
                            }
                            conhecidas.contains(s)
                        }
                    };
                    if !minha {
                        cursor_drenado = cursor_drenado.max(ev.seq_global);
                        continue;
                    }
                    if !passa(&ev.envelope) {
                        // H2: só avança `cursor_drenado` DEPOIS de `drenar_lacuna(ev.seq_global)`,
                        // garantindo que nenhum aviso persistido `< ev.seq_global` foi descartado.
                        cursor_drenado = cursor_drenado.max(ev.seq_global);
                        continue;
                    }
                    match tx.try_send((
                        Some((ev.seq_global, Some(ev.evento_id))),
                        formatar(ev.seq_global, &ev.envelope),
                    )) {
                        Ok(()) => cursor_drenado = cursor_drenado.max(ev.seq_global),
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            util::registrar(
                                "fluxo ao vivo: cliente lento estourou a fila; desconectado",
                            );
                            return marcar();
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    util::registrar(
                        "fluxo ao vivo: cliente ficou para trás do canal; desconectado",
                    );
                    return marcar();
                }
                Err(RecvError::Closed) => return,
            }
        }
    });
    type ItemSaidaSse = (Option<(u64, Option<u64>)>, Event);
    struct Estado {
        srv: Arc<Srv>,
        pessoa: String,
        out: tokio::sync::mpsc::Receiver<ItemSaidaSse>,
        entregue_seq: u64,
        entregue_evento: u64,
        estourou: Arc<std::sync::atomic::AtomicBool>,
        fim: bool,
        derrubar: Option<tokio::sync::watch::Receiver<bool>>,
        derrubar_area: Option<tokio::sync::watch::Receiver<bool>>,
        _vaga: Arc<seguranca::Vaga>,
    }
    let reconectar = |seq_g: u64, ev_id: u64| {
        Event::default().event("reconectar").data(
            json!({
                "motivo": "atraso",
                "desde_seq": formatar_cursor_global(seq_g),
                "desde_evento": ev_id,
            })
            .to_string(),
        )
    };
    let inicio = Estado {
        srv: srv_estado,
        pessoa: pessoa_estado,
        out,
        entregue_seq: desde,
        entregue_evento: 0,
        estourou,
        fim: false,
        derrubar: op.derrubar,
        derrubar_area: op.derrubar_area,
        _vaga: vaga,
    };
    let corrente = futures_util::stream::unfold(inicio, move |mut e| async move {
        if e.fim {
            return None;
        }
        let parar = |e: &Estado| e.estourou.load(std::sync::atomic::Ordering::SeqCst);
        if !parar(&e) {
            let derrubada = async {
                match e.derrubar.as_mut() {
                    Some(d) => {
                        if d.wait_for(|x| *x).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let derrubada_area = async {
                match e.derrubar_area.as_mut() {
                    Some(d) => {
                        if d.wait_for(|x| *x).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            // G B-01.4: `biased` com a derrubada primeiro. Sem ele, o `select!` sorteia o
            // braço e podia ainda entregar o que estava na fila depois da remoção.
            let proximo = tokio::select! {
                biased;
                _ = derrubada => None,
                _ = derrubada_area => None,
                p = e.out.recv() => Some(p),
            };
            let Some(proximo) = proximo else {
                // C-13: a sessão saiu; o fluxo cai sem `reconectar`.
                return None;
            };
            if let Some((ids, ev)) = proximo {
                if !parar(&e) {
                    if let Some((sg, ev_id)) = ids {
                        e.entregue_seq = sg;
                        if let Some(eid) = ev_id {
                            e.entregue_evento = eid;
                        }
                        e.srv.registrar_seq_entregue(&e.pessoa, sg);
                    }
                    return Some((Ok::<Event, Infallible>(ev), e));
                }
            } else if !parar(&e) {
                return None;
            }
        }
        // Estourou: o que estava na fila fica, e o cliente volta do último
        // `seq_global` que recebeu.
        e.fim = true;
        let r = reconectar(e.entregue_seq, e.entregue_evento);
        Some((Ok(r), e))
    });
    Ok(Sse::new(corrente)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("vida"),
        )
        .into_response())
}

fn area_da_sessao_para_modo(srv: &Srv, s: &Value) -> Option<String> {
    match srv.nucleo() {
        Some(n) => Some(n.areas_srv.area_da_sessao_sync(s)),
        None => s
            .get("area")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned),
    }
}

/// Detecta payload `modo` malformado para chamadas de serviço em filha: `classe` não nula
/// desconhecida ou `id` não nulo que resolve para classe desconhecida ou superior à `classe`.
fn modo_tem_classe_ou_id_incompativel(modo_valor: &Value, agente: &str) -> bool {
    use crate::nucleo::despachante::{ClasseModo, classe_do_modo_valor};
    let Some(obj) = modo_valor.as_object() else {
        return false;
    };
    if let Some(cls_v) = obj.get("classe").filter(|v| !v.is_null())
        && cls_v.as_str().and_then(ClasseModo::parse_str).is_none()
    {
        return true;
    }
    let Some(classe_pedida) = classe_do_modo_valor(modo_valor, agente) else {
        return true;
    };
    if let Some(id_v) = obj.get("id").filter(|v| !v.is_null()) {
        let cls_id = id_v
            .as_str()
            .and_then(|id| classe_do_modo_valor(&json!({ "id": id }), agente));
        if cls_id.is_none_or(|c| c > classe_pedida) {
            return true;
        }
    }
    false
}

/// Helper único (usado em `sessao.definir` e `sessao.enviar`): valida que uma chamada de serviço
/// (`!a.humano()`) em sessão filha (`sessao_mae`) nunca eleva o modo acima do teto permitido,
/// operando sempre em modo *fail-closed* (mãe ausente de `SESSOES`, divergência de pessoa ou área,
/// origem bloqueada, `modo_herdado == false` ou modo desconhecido/inválido -> `403 acesso.escalada_modo`).
async fn validar_troca_modo_sessao_filha(
    srv: &Srv,
    a: &Ator,
    sess: &Value,
    modo_valor: &Value,
    origem_pedido: Option<&str>,
) -> Result<(), ErroApi> {
    if a.humano() || sess.get("sessao_mae").is_none_or(Value::is_null) {
        return Ok(());
    }
    use crate::nucleo::despachante::{
        ClasseModo, classe_do_modo_valor, classe_modo_da_sessao, modo_efetivo_e_base_da_sessao,
        origem_bloqueada_para_heranca,
    };
    let agente_filha = sess["agente"].as_str().unwrap_or_default();
    if modo_tem_classe_ou_id_incompativel(modo_valor, agente_filha) {
        return Err(ErroApi::novo(
            403,
            "acesso.escalada_modo",
            "Modo desconhecido ou inválido recusado para chamada de serviço em sessão filha.",
            false,
        ));
    }
    let Some(classe_pedida) = classe_do_modo_valor(modo_valor, agente_filha) else {
        return Err(ErroApi::novo(
            403,
            "acesso.escalada_modo",
            "Modo desconhecido ou inválido recusado para chamada de serviço em sessão filha.",
            false,
        ));
    };

    let modo_atual_filha = classe_modo_da_sessao(sess);
    let teto_restrito = modo_atual_filha.map_or(ClasseModo::PerguntaSempre, |atual| {
        atual.min(ClasseModo::PerguntaSempre)
    });

    let origem_filha_bloqueada = sess
        .get("origem_bloqueada")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || sess
            .get("origem")
            .and_then(Value::as_str)
            .is_some_and(origem_bloqueada_para_heranca)
        || sess
            .get("primeiro_pedido")
            .and_then(|p| p.get("origem"))
            .and_then(Value::as_str)
            .is_some_and(origem_bloqueada_para_heranca)
        || origem_pedido.is_some_and(origem_bloqueada_para_heranca);

    let modo_nao_herdado = sess.get("modo_herdado").and_then(Value::as_bool) == Some(false);

    let mae_sess = sess
        .get("sessao_mae")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .and_then(|mae_id| srv.banco.ler::<Value>(SESSOES, mae_id).ok().flatten());

    let teto = if origem_filha_bloqueada || modo_nao_herdado {
        teto_restrito
    } else if let Some(mae) = mae_sess {
        let dono_filha = sess
            .get("dono_sessao")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let dono_mae = mae
            .get("dono_sessao")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let mesma_pessoa = dono_filha.is_some() && dono_filha == dono_mae;

        let area_filha = area_da_sessao_para_modo(srv, sess);
        let area_mae = area_da_sessao_para_modo(srv, &mae);
        let mesma_area = match (&area_filha, &area_mae) {
            (Some(af), Some(am)) => af == am,
            (None, None) => srv.cfg.area.is_empty(),
            _ => false,
        };

        if !mesma_pessoa || !mesma_area {
            teto_restrito
        } else {
            let (modo_mae, modo_antes_p22) = modo_efetivo_e_base_da_sessao(srv, &mae).await;
            match (modo_antes_p22, modo_mae) {
                (Some(base), Some(atual)) => base.min(atual),
                (Some(base), None) => base,
                (None, Some(atual)) => atual,
                (None, None) => teto_restrito,
            }
        }
    } else {
        teto_restrito
    };

    if classe_pedida > teto {
        return Err(ErroApi::novo(
            403,
            "acesso.escalada_modo",
            "Chamada de serviço não pode elevar o modo da sessão filha acima do teto permitido.",
            false,
        ));
    }
    Ok(())
}

/// Reflete em `SESSOES` (e na projeção da equipe) uma troca de modo efetivada com sucesso em
/// `sessao.definir` ou `sessao.enviar`, limpando `modo_herdado` / `modo_herdado_de`.
fn registrar_troca_modo_efetivada(
    srv: &Srv,
    a: &Ator,
    s: &str,
    sess: &Value,
    resultado: &mut Value,
    modo_enviado: Option<&Value>,
    modo_rebaixado: Option<&Value>,
) {
    let agente_s = sess["agente"].as_str().unwrap_or_default();
    if let Some(m) = resultado.get_mut("modo") {
        crate::nucleo::despachante::normalizar_modo_valor(m, agente_s);
    }
    let modo_res = resultado.get("modo").filter(|x| x.is_object()).cloned();
    let modo_env = modo_enviado.filter(|x| x.is_object()).cloned();
    let rebaixado_tx = modo_rebaixado.cloned();
    if let Some(r) = &rebaixado_tx
        && resultado.is_object()
    {
        resultado["modo_rebaixado"] = r.clone();
    }
    let s_tx = s.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? {
            if let Some(m) = modo_res {
                cur["modo"] = m;
            } else if let Some(mut m) = modo_env {
                let ag = cur["agente"].as_str().unwrap_or_default();
                crate::nucleo::despachante::normalizar_modo_valor(&mut m, ag);
                let cur_cls = crate::nucleo::despachante::classe_modo_da_sessao(&cur);
                let env_cls = crate::nucleo::despachante::classe_do_modo_valor(&m, ag);
                if cur_cls != env_cls || m.get("id").and_then(Value::as_str).is_some() {
                    cur["modo"] = m;
                }
            }
            normalizar_modo_sessao(&mut cur);
            gravar_modo_rebaixado(&mut cur, rebaixado_tx.as_ref());
            cur["modo_herdado"] = json!(false);
            if let Some(o) = cur.as_object_mut() {
                o.remove("modo_herdado_de");
            }
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
        }
        Ok(())
    });
    if sess.get("sessao_mae").and_then(Value::as_str).is_some() {
        crate::equipe::notificar_atualizacao(srv, &a.pessoa, s);
    }
}

/// : encaixa `dados["modo"]` nas classes do agente de `dados["agente"]` (sem agente, o
/// motor escolhe e valida). Devolve o registro `modo_rebaixado` quando caiu de classe.
fn encaixar_modo_de_dados(dados: &mut Value) -> Result<Option<Value>, ErroApi> {
    let agente = dados["agente"].as_str().unwrap_or_default().to_owned();
    encaixar_modo_no_agente(dados, &agente)
}

/// : como [`encaixar_modo_de_dados`], com o agente dado (o da sessão, em `definir`/`enviar`).
fn encaixar_modo_no_agente(dados: &mut Value, agente: &str) -> Result<Option<Value>, ErroApi> {
    use crate::nucleo::despachante::{EncaixeModoValor, encaixar_modo_valor_no_agente};
    let Some(m) = dados.get_mut("modo").filter(|m| !m.is_null()) else {
        return Ok(None);
    };
    match encaixar_modo_valor_no_agente(m, agente) {
        EncaixeModoValor::SemMudanca => Ok(None),
        EncaixeModoValor::Rebaixado(r) => Ok(Some(r)),
        EncaixeModoValor::Recusa(msg) => {
            Err(ErroApi::novo(422, "agente.modo_indisponivel", &msg, false))
        }
    }
}

/// : grava (ou limpa) `modo_rebaixado` na sessão: a tela mostra o aviso discreto.
fn gravar_modo_rebaixado(s: &mut Value, rebaixado: Option<&Value>) {
    match rebaixado {
        Some(r) => s["modo_rebaixado"] = r.clone(),
        None => {
            if let Some(o) = s.as_object_mut() {
                o.remove("modo_rebaixado");
            }
        }
    }
}

pub(crate) fn normalizar_modo_sessao(s: &mut Value) {
    let agente = s["agente"].as_str().unwrap_or_default().to_owned();
    if let Some(m) = s.get_mut("modo") {
        crate::nucleo::despachante::normalizar_modo_valor(m, &agente);
    }
}

async fn montar_modo_herdado_de(
    srv: &Srv,
    mae_id: &str,
    mae_sess: &Value,
) -> crate::nucleo::despachante::ModoHerdadoDe {
    let mut titulo = mae_sess["titulo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut slug = mae_sess
        .get("delegacao")
        .and_then(|d| d.get("slug"))
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if (titulo.is_none() || slug.is_none())
        && let Some(n) = srv.nucleo()
        && let Some(dono) = mae_sess["dono_sessao"].as_str()
        && let Ok(ident) = n.areas_srv.resolver_identidade_sync(dono)
        && let Ok(Some(row)) = sqlx::query(
            "SELECT c.titulo, f.slug FROM conversas c \
             LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
             WHERE c.email = ?1 AND c.sessao = ?2 LIMIT 1",
        )
        .bind(&ident.email)
        .bind(mae_id)
        .fetch_optional(n.pool_nucleo())
        .await
    {
        if titulo.is_none()
            && let Ok(Some(t)) = sqlx::Row::try_get::<Option<String>, _>(&row, "titulo")
            && !t.trim().is_empty()
        {
            titulo = Some(t.trim().to_owned());
        }
        if slug.is_none()
            && let Ok(Some(sl)) = sqlx::Row::try_get::<Option<String>, _>(&row, "slug")
            && !sl.trim().is_empty()
        {
            slug = Some(sl.trim().to_owned());
        }
    }
    let titulo = titulo
        .or_else(|| {
            mae_sess["pasta"]
                .as_str()
                .map(|p| {
                    p.trim_end_matches(['/', '\\'])
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(p)
                        .trim()
                        .to_owned()
                })
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| mae_id.to_owned());
    let agente = mae_sess["agente"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    crate::nucleo::despachante::ModoHerdadoDe {
        sessao: mae_id.to_owned(),
        titulo,
        slug,
        agente,
    }
}

/// Enriquece eventos `sessao.perfil_trocado` no histórico com o apelido amigável das contas
/// (`perfil_anterior_rotulo`, `perfil_novo_rotulo`) e metadados da sessão (`agente`, `modelo`)
/// para exibição legível na linha do tempo sem expor IDs crus (`c10-ct_...`).
async fn enriquecer_eventos_perfil_trocado(srv: &Srv, eventos: &mut [Value]) {
    let indices: Vec<usize> = eventos
        .iter()
        .enumerate()
        .filter_map(|(i, e)| (e["nome"].as_str() == Some("sessao.perfil_trocado")).then_some(i))
        .collect();
    if indices.is_empty() {
        return;
    }

    let pool = srv.banco.pool_nucleo();
    let mut cache_rotulo: std::collections::HashMap<(String, String), Option<String>> =
        std::collections::HashMap::new();
    let mut cache_sessao: std::collections::HashMap<String, Option<(String, String)>> =
        std::collections::HashMap::new();

    for idx in indices {
        let no_id = eventos[idx]["no"].as_str().unwrap_or_default().to_owned();
        let sid = eventos[idx]["sessao"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let (sess_agente, sess_modelo) = if sid.is_empty() {
            (String::new(), String::new())
        } else {
            cache_sessao
                .entry(sid.clone())
                .or_insert_with(|| {
                    srv.banco.ler::<Value>(SESSOES, &sid).ok().flatten().map(|s| {
                        (
                            s["agente"].as_str().unwrap_or_default().to_owned(),
                            s["modelo"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                })
                .clone()
                .unwrap_or_default()
        };

        let perfis: [(&str, &str); 2] = [
            ("perfil_anterior", "perfil_anterior_rotulo"),
            ("perfil_novo", "perfil_novo_rotulo"),
        ];
        let mut resolvidos: [Option<String>; 2] = [None, None];
        for (pos, (campo_perfil, campo_rotulo)) in perfis.iter().enumerate() {
            let ja_tem = eventos[idx]["dados"][*campo_rotulo]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty());
            if ja_tem {
                continue;
            }
            let Some(perfil) = eventos[idx]["dados"][*campo_perfil]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            else {
                continue;
            };
            let chave = (no_id.clone(), perfil.clone());
            if let Some(rot) = cache_rotulo.get(&chave) {
                resolvidos[pos] = rot.clone();
                continue;
            }
            let apelido = resolver_apelido_perfil(pool, &no_id, &perfil).await;
            cache_rotulo.insert(chave, apelido.clone());
            resolvidos[pos] = apelido;
        }

        if !eventos[idx]["dados"].is_object() {
            eventos[idx]["dados"] = json!({});
        }
        let d = &mut eventos[idx]["dados"];
        if let Some(rot) = resolvidos[0].take() {
            d["perfil_anterior_rotulo"] = json!(rot);
        }
        if let Some(rot) = resolvidos[1].take() {
            d["perfil_novo_rotulo"] = json!(rot);
        }
        if d["agente"].as_str().is_none_or(|s| s.trim().is_empty()) && !sess_agente.is_empty() {
            d["agente"] = json!(sess_agente);
        }
        if d["modelo"].as_str().is_none_or(|s| s.trim().is_empty()) && !sess_modelo.is_empty() {
            d["modelo"] = json!(sess_modelo);
        }
    }
}

async fn resolver_apelido_perfil(
    pool: &sqlx::SqlitePool,
    no_id: &str,
    perfil: &str,
) -> Option<String> {
    if !no_id.is_empty()
        && let Ok(Some(ap)) = sqlx::query_scalar::<_, String>(
            "SELECT c.apelido FROM agentes_contas_perfis p \
             JOIN agentes_contas c ON c.conta_id = p.conta_id \
             WHERE p.no_id = ?1 AND p.perfil_nome = ?2 \
             LIMIT 1",
        )
        .bind(no_id)
        .bind(perfil)
        .fetch_optional(pool)
        .await
        && !ap.trim().is_empty()
    {
        return Some(ap.trim().to_owned());
    }
    let conta_id = perfil.strip_prefix("c10-").unwrap_or(perfil);
    if !conta_id.is_empty()
        && let Ok(Some(ap)) = sqlx::query_scalar::<_, String>(
            "SELECT apelido FROM agentes_contas WHERE conta_id = ?1 LIMIT 1",
        )
        .bind(conta_id)
        .fetch_optional(pool)
        .await
        && !ap.trim().is_empty()
    {
        return Some(ap.trim().to_owned());
    }
    None
}

/// Garante `dados.modo.classe` e o campo opcional `dados.modo_herdado_de` em eventos SSE
/// `sessao.estado` e `sessao.aberta` (e normaliza `dados.modo` em `sessao.info`), além de
/// anexar `agente` e `modelo` da sessão em `sessao.perfil_trocado`.
fn enriquecer_evento_modo(srv: &Srv, e: &Value) -> Option<Value> {
    let nome = e["nome"].as_str()?;
    if !matches!(
        nome,
        "sessao.estado" | "sessao.aberta" | "sessao.info" | "sessao.perfil_trocado"
    ) {
        return None;
    }
    let sid = e["sessao"].as_str().filter(|s| !s.is_empty())?;
    let sess = srv.banco.ler::<Value>(SESSOES, sid).ok().flatten();
    if nome == "sessao.perfil_trocado" {
        let s = sess.as_ref()?;
        let mut out = e.clone();
        let mut mudou = false;
        if !out["dados"].is_object() {
            out["dados"] = json!({});
        }
        if out["dados"]["agente"]
            .as_str()
            .is_none_or(|v| v.trim().is_empty())
            && let Some(ag) = s["agente"].as_str().filter(|v| !v.trim().is_empty())
        {
            out["dados"]["agente"] = json!(ag);
            mudou = true;
        }
        if out["dados"]["modelo"]
            .as_str()
            .is_none_or(|v| v.trim().is_empty())
            && let Some(m) = s["modelo"].as_str().filter(|v| !v.trim().is_empty())
        {
            out["dados"]["modelo"] = json!(m);
            mudou = true;
        }
        return mudou.then_some(out);
    }
    let agente = e["dados"]["agente"]
        .as_str()
        .or_else(|| sess.as_ref().and_then(|s| s["agente"].as_str()))
        .unwrap_or_default();

    let mut out = e.clone();
    let mut mudou = false;
    if !out["dados"].is_object() {
        out["dados"] = json!({});
    }
    if let Some(m) = out["dados"].get_mut("modo").filter(|v| v.is_object()) {
        mudou |= crate::nucleo::despachante::normalizar_modo_valor(m, agente);
    } else if matches!(nome, "sessao.estado" | "sessao.aberta")
        && let Some(mut m) = sess
            .as_ref()
            .and_then(|s| s.get("modo"))
            .filter(|v| v.is_object())
            .cloned()
    {
        crate::nucleo::despachante::normalizar_modo_valor(&mut m, agente);
        out["dados"]["modo"] = m;
        mudou = true;
    }
    if matches!(nome, "sessao.estado" | "sessao.aberta")
        && out["dados"].get("modo_herdado_de").is_none()
        && let Some(mhd) = sess
            .as_ref()
            .and_then(|s| s.get("modo_herdado_de"))
            .filter(|v| v.is_object())
    {
        out["dados"]["modo_herdado_de"] = mhd.clone();
        mudou = true;
    }
    mudou.then_some(out)
}

fn evento_sse(seq_global: u64, e: &Value) -> Event {
    let mut v = e.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("v");
        o.remove("tipo");
    }
    let ev = Event::default().event("evento").data(v.to_string());
    if seq_global > 0 {
        ev.id(formatar_cursor_global(seq_global))
    } else {
        ev
    }
}

/// C-21 / CM-29: `id: g1:<seq_global>`, `event: <nome>`, `data: <evento S-41>`.
/// Avisos efêmeros (`seq_global == 0`, B-4) saem sem campo `id:` para não mover `Last-Event-ID`.
fn evento_sse_v1(seq_global: u64, e: &Value) -> Event {
    let mut v = e.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("v");
        o.remove("tipo");
    }
    let nome = e["nome"].as_str().unwrap_or("evento");
    let nome: String = nome.chars().filter(|c| !c.is_control()).take(128).collect();
    let ev = Event::default().event(nome).data(v.to_string());
    if seq_global > 0 {
        ev.id(formatar_cursor_global(seq_global))
    } else {
        ev
    }
}

/// S-45: `texto` de pedido até 200.000 bytes UTF-8, recusado antes do nó.
fn texto_no_limite(srv: &Srv, d: &Value) -> Result<(), ErroApi> {
    if d["texto"]
        .as_str()
        .is_some_and(|t| t.len() > srv.cfg.limites.texto_bytes)
    {
        return Err(ErroApi::novo(
            413,
            "pedido.texto_grande_demais",
            "texto acima de 200.000 bytes.",
            false,
        ));
    }
    Ok(())
}

/// S-38: a limpeza agora, por um administrador (pessoa). Devolve as
/// contagens; a rotina também roda sozinha a cada `retencao.intervalo_s`.
async fn limpeza(State(srv): State<Arc<Srv>>, Extension(ident): Extension<Identidade>) -> R {
    let a = ident.ator()?;
    if !a.admin() || !a.humano() {
        return Err(ErroApi::proibido(
            "Só administrador (pessoa) roda a limpeza.",
        ));
    }
    let s2 = srv.clone();
    let r = tokio::task::spawn_blocking(move || crate::retencao::limpar(&s2))
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
        .map_err(|e| ErroApi::interno(&e))?;
    srv.banco
        .auditar(json!({"tipo": "limpeza.pedida", "por": a.pessoa}));
    ok(json!({"ok": true, "limpeza": r}))
}

fn parsear_autorizados(d: &Value) -> Result<Vec<String>, ErroApi> {
    let Some(itens) = d["autorizados"].as_array() else {
        return Err(ErroApi::invalido(
            "autorizados: lista de identificadores de pessoa.",
        ));
    };
    let mut lista = Vec::with_capacity(itens.len());
    for item in itens {
        let Some(p) = item.as_str() else {
            return Err(ErroApi::invalido(
                "autorizados: todos os elementos devem ser identificadores de pessoa válidos.",
            ));
        };
        if !util::pessoa_valida(p) {
            return Err(ErroApi::invalido(
                "autorizados: lista de identificadores de pessoa.",
            ));
        }
        lista.push(p.to_owned());
    }
    if lista.len() > 1000 {
        return Err(ErroApi::invalido(
            "autorizados: lista de identificadores de pessoa.",
        ));
    }
    Ok(lista)
}

/// O aviso de um envio que o nó só guardou ([`guardado_em_fila_parada`]): o que quem manda lê
/// ("guardada: fila parada"), com o item da fila da sessão que guarda o envio.
pub(crate) fn aviso_do_guardado(v: &Value) -> String {
    let r = v.get("resultado").unwrap_or(v);
    nucleo_regras::regras::aviso_fila_parada(r["item"].as_str())
}

/// A resposta de um `sessao.enviar` aceito diz que o pedido ficou guardado numa fila parada
/// (`na_fila` com `motivo_espera: parada`)? É a fila que a pessoa parou, a do freio contra
/// laço ou a de uma sessão anterior ao motivo da parada: nada roda até `fila.soltar`. A fila
/// parada pela queda do agente não chega aqui assim: o próprio envio a solta (P-2 do motor).
pub(crate) fn guardado_em_fila_parada(v: &Value) -> bool {
    let r = v.get("resultado").unwrap_or(v);
    r["situacao"] == "na_fila" && r["motivo_espera"] == "parada"
}

/// A cópia da sessão neste servidor diz que a fila parou pela queda do agente
/// (`fila.parada_por: queda`)? Só essa parada se desfaz com o `sessao.enviar` seguinte.
pub(crate) fn fila_parada_por_queda(sess: &Value) -> bool {
    sess["fila"]["parada"] == true && sess["fila"]["parada_por"] == "queda"
}

/// Limpa `estado = "erro"` para `"livre"` antes de retomar uma sessão via `sessao.enviar` ou
/// `fila.soltar`, permitindo `credencial.emitir` durante a reabertura sem abrir brecha para
/// `"fechada"` nem mexer no estado em replays idempotentes.
fn preparar_retomada_erro(
    srv: &Srv,
    pessoa: &str,
    c: &HeaderMap,
    cmd_nome: &str,
    sess: &Value,
    dados: &Value,
) -> Result<Option<Option<Value>>, ErroApi> {
    if sess["estado"].as_str() != Some("erro") {
        return Ok(None);
    }
    let no = sess["no"].as_str().unwrap_or_default();
    let s = sess["sessao"].as_str().unwrap_or_default();
    if no.is_empty() || s.is_empty() {
        return Ok(None);
    }
    let cliente_idem = c.get("idempotency-key").and_then(|v| v.to_str().ok());
    let em_replay_idem = if let Some(cli) = cliente_idem
        && motor_contrato::contrato::comando(cmd_nome).is_some_and(|x| x.muda_estado)
    {
        let corpo_sha = util::sha256_hex(dados.to_string().as_bytes());
        let k = comandos::chave(srv, pessoa, cmd_nome, Some(cli), no, cmd_nome)?;
        comandos::verificar_idempotencia_http(srv, pessoa, "POST", cmd_nome, &k, &corpo_sha)?
            .is_some()
    } else {
        false
    };
    if em_replay_idem {
        return Ok(None);
    }
    let s_tx = s.to_owned();
    let no_tx = no.to_owned();
    let dono_tx = sess["dono_sessao"].as_str().map(str::to_owned);
    srv.banco
        .transacao(move |tx| {
            let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? else {
                return Ok(None);
            };
            if cur["no"] != no_tx.as_str()
                || cur["dono_sessao"].as_str() != dono_tx.as_deref()
                || cur["estado"].as_str() != Some("erro")
            {
                return Ok(None);
            }
            let ultimo_evento_antes = cur.get("ultimo_evento_id").cloned();
            cur["estado"] = json!("livre");
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
            Ok(Some(ultimo_evento_antes))
        })
        .map_err(|e| ErroApi::interno(&e))
}

fn finalizar_retomada_erro(
    srv: &Srv,
    s: &str,
    no: &str,
    retomada_de_erro: Option<Option<Value>>,
    resultado: Result<Value, Box<Response>>,
) -> Result<Value, Box<Response>> {
    match resultado {
        Ok(v) => {
            if let Some(ultimo_evento_antes) = retomada_de_erro {
                if guardado_em_fila_parada(&v) {
                    // P-2 do motor: o nó só guardou o envio numa fila parada de propósito.
                    // O agente não reabre, e a sessão segue em `erro` no nó.
                    reverter_guardado_no_banco(&srv.banco, s, no, ultimo_evento_antes);
                } else if v.get("repetida").and_then(Value::as_bool) == Some(true) {
                    reverter_retomada_erro(srv, s, no, ultimo_evento_antes);
                }
            }
            Ok(v)
        }
        Err(r) => {
            if let Some(ultimo_evento_antes) = retomada_de_erro
                && r.status() != StatusCode::ACCEPTED
            {
                reverter_retomada_erro(srv, s, no, ultimo_evento_antes);
            }
            Err(r)
        }
    }
}

fn reverter_retomada_erro(srv: &Srv, s: &str, no: &str, ultimo_evento_antes: Option<Value>) {
    reverter_retomada_erro_no_banco(&srv.banco, s, no, ultimo_evento_antes);
}

fn reverter_retomada_erro_no_banco(
    banco_dados: &banco::Banco,
    s: &str,
    no: &str,
    ultimo_evento_antes: Option<Value>,
) {
    let s_tx = s.to_owned();
    let no_tx = no.to_owned();
    let _ = banco_dados.transacao(move |tx| {
        let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? else {
            return Ok(());
        };
        if cur["no"] == no_tx.as_str()
            && cur["estado"].as_str() == Some("livre")
            && cur.get("ultimo_evento_id") == ultimo_evento_antes.as_ref()
        {
            cur["estado"] = json!("erro");
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
        }
        Ok(())
    });
}

/// [`reverter_retomada_erro_no_banco`] para o envio que o nó só guardou numa fila parada de
/// propósito. O `fila.mudou` desse mesmo envio pode chegar antes da resposta e mudar o
/// `ultimo_evento_id`; aí vale a fila ainda parada na cópia, sinal de que ninguém a soltou
/// nesse meio tempo (quem solta reabre o agente, e a cópia tem de seguir `livre`).
fn reverter_guardado_no_banco(
    banco_dados: &banco::Banco,
    s: &str,
    no: &str,
    ultimo_evento_antes: Option<Value>,
) {
    let s_tx = s.to_owned();
    let no_tx = no.to_owned();
    let _ = banco_dados.transacao(move |tx| {
        let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? else {
            return Ok(());
        };
        if cur["no"] == no_tx.as_str()
            && cur["estado"].as_str() == Some("livre")
            && (cur.get("ultimo_evento_id") == ultimo_evento_antes.as_ref()
                || cur["fila"]["parada"] == true)
        {
            cur["estado"] = json!("erro");
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
        }
        Ok(())
    });
}

/// P-2 do motor: a fila parada de propósito guarda respostas de dúvida, e essas dúvidas ficam
/// em `guardada`. Solta a fila (`fila.soltar`, ou o `fila.promover` que roda o item e destrava
/// o resto), as respostas seguem para o agente na ordem e as dúvidas passam a `entregue`. O
/// `fila.promover` nem sempre solta: o que só injeta o item no turno em curso (`injetado`)
/// vale só para a dúvida daquele item, e o que só leva o item à frente de uma fila que segue
/// parada (`na_fila` com `motivo_espera: parada`) não muda dúvida nenhuma. Falha aqui não
/// desfaz o comando: fica no registro.
pub(crate) async fn duvidas_guardadas_seguem(srv: &Arc<Srv>, sessao: &str, acao: &str, v: &Value) {
    let Some(n) = srv.nucleo() else {
        return;
    };
    let r = v.get("resultado").unwrap_or(v);
    let so_o_item = if acao != "promover" {
        None
    } else if guardado_em_fila_parada(v) {
        return;
    } else if r["injetado"] == true {
        match r["item"].as_str() {
            Some(i) => Some(i),
            None => return,
        }
    } else {
        None
    };
    if let Err(e) = n
        .regras
        .duvidas_guardadas_seguiram(
            sessao,
            so_o_item,
            "servidor",
            crate::nucleo::estado::agora_ms(),
        )
        .await
    {
        util::registrar(&format!(
            "fila {acao}: as dúvidas guardadas da sessão não passaram a entregue ({})",
            e.mensagem
        ));
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    /// P-2 do motor: o envio que o nó só guardou devolve a cópia a `erro` mesmo quando o
    /// `fila.mudou` dele chegou antes da resposta; se alguém soltou a fila no meio, não.
    #[test]
    fn p2_envio_guardado_devolve_a_copia_a_erro() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let b = banco::Banco::abrir(dir.path()).unwrap();
        let gravar = |fila: Value, ultimo: i64| {
            b.transacao(move |tx| {
                banco::gravar(
                    tx,
                    SESSOES,
                    "ses-p2",
                    &json!({
                        "id": "ses-p2",
                        "no": "no-1",
                        "estado": "livre",
                        "ultimo_evento_id": ultimo,
                        "fila": fila,
                    }),
                )
            })
            .unwrap();
        };
        let estado = || {
            let lida: Value = b.ler(SESSOES, "ses-p2").unwrap().unwrap();
            lida["estado"].clone()
        };
        // O `fila.mudou` do envio guardado chegou antes da resposta: o evento andou (7 -> 8)
        // e a fila segue parada.
        gravar(json!({"parada": true, "itens": [{"item": "i1"}]}), 8);
        reverter_guardado_no_banco(&b, "ses-p2", "no-1", Some(json!(7)));
        assert_eq!(estado(), json!("erro"));
        // Sem evento no meio, volta pelo `ultimo_evento_id` igual, como a reversão antiga.
        gravar(json!({"parada": false, "itens": []}), 7);
        reverter_guardado_no_banco(&b, "ses-p2", "no-1", Some(json!(7)));
        assert_eq!(estado(), json!("erro"));
        // Alguém soltou a fila no meio (evento novo, fila solta): a cópia segue `livre`.
        gravar(json!({"parada": false, "itens": []}), 9);
        reverter_guardado_no_banco(&b, "ses-p2", "no-1", Some(json!(7)));
        assert_eq!(estado(), json!("livre"));
        // Outro nó: nada muda.
        gravar(json!({"parada": true, "itens": []}), 7);
        reverter_guardado_no_banco(&b, "ses-p2", "no-2", Some(json!(7)));
        assert_eq!(estado(), json!("livre"));
    }

    #[test]
    fn p2_resposta_do_no_diz_se_so_guardou() {
        let guardada = json!({"ok": true, "resultado": {
            "situacao": "na_fila", "item": "i-9", "posicao": 2, "motivo_espera": "parada"}});
        assert!(guardado_em_fila_parada(&guardada));
        assert_eq!(
            aviso_do_guardado(&guardada),
            "guardada: fila parada · item i-9"
        );
        // Na fila por outro motivo, ou atrás de um turno, não é guardada.
        for r in [
            json!({"situacao": "na_fila", "item": "i", "motivo_espera": "limite"}),
            json!({"situacao": "na_fila", "item": "i", "posicao": 1}),
            json!({"situacao": "entregue_agora", "item": "i", "turno": "t"}),
        ] {
            assert!(
                !guardado_em_fila_parada(&json!({"ok": true, "resultado": r})),
                "{r}"
            );
        }
        // A cópia da sessão: só `parada_por: queda` é a fila que o envio seguinte solta.
        assert!(fila_parada_por_queda(
            &json!({"fila": {"parada": true, "parada_por": "queda"}})
        ));
        for f in [
            json!({"parada": true}),
            json!({"parada": true, "parada_por": "pessoa"}),
            json!({"parada": true, "parada_por": "laco"}),
            json!({"parada": true, "parada_por": "anfitriao_vivo"}),
            json!({"parada": false, "parada_por": "queda"}),
            Value::Null,
        ] {
            assert!(!fila_parada_por_queda(&json!({"fila": f})), "{f}");
        }
    }

    #[test]
    fn bf17_parsear_autorizados_recusa_nao_string_sem_descartar() {
        let ok =
            parsear_autorizados(&json!({ "autorizados": ["ana@exemplo.com", "bob@exemplo.com"] }))
                .unwrap();
        assert_eq!(ok.len(), 2);

        for invalido in [
            json!({ "autorizados": ["ana@exemplo.com", 123] }),
            json!({ "autorizados": [null] }),
            json!({ "autorizados": ["ana@exemplo.com", { "pessoa": "bob" }] }),
            json!({ "autorizados": "ana@exemplo.com" }),
        ] {
            let err = parsear_autorizados(&invalido).unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn bf06_reverter_retomada_erro_preserva_erro_no_banco() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let b = banco::Banco::abrir(dir.path()).unwrap();
        b.transacao(|tx| {
            banco::gravar(
                tx,
                SESSOES,
                "ses-bf06",
                &json!({
                    "id": "ses-bf06",
                    "no": "no-1",
                    "estado": "livre",
                    "ultimo_evento_id": 7
                }),
            )
        })
        .unwrap();
        reverter_retomada_erro_no_banco(&b, "ses-bf06", "no-1", Some(json!(7)));
        let lida: Value = b.ler(SESSOES, "ses-bf06").unwrap().unwrap();
        assert_eq!(lida["estado"], json!("erro"));
    }

    #[test]
    fn recusa_de_bilhete_no_journal_sem_sobra() {
        let e = ErroApi::novo(404, "publicado.nao_encontrado", "x", false);
        assert_eq!(
            texto_recusa_bilhete("publicado", "rea-seo-pelando", &e),
            "bilhete de publicado recusado: slug=rea-seo-pelando status=404 codigo=publicado.nao_encontrado"
        );
        // Slug do caminho é entrada: quebra de linha, espaço e controle saem; corta em 64.
        let sujo = format!("a\nb c\u{1b}[31m{}", "z".repeat(80));
        let t = texto_recusa_bilhete("app", &sujo, &e);
        assert!(!t.contains('\n') && !t.contains('\u{1b}') && !t.contains("b c"));
        assert!(
            t.contains(&format!("slug=abc31m{} ", "z".repeat(58))),
            "{t}"
        );
    }

    #[test]
    fn agente_aceita_instrucoes_automaticas_restringe_ao_claude() {
        assert!(agente_aceita_instrucoes_automaticas("claude"));
        assert!(agente_aceita_instrucoes_automaticas("Claude"));
        for outro in [
            "antigravity",
            "opencode",
            "codex",
            "grok",
            "gemini",
            "falso",
            "",
        ] {
            assert!(!agente_aceita_instrucoes_automaticas(outro), "{outro}");
        }
    }

    #[tokio::test]
    async fn sondar_coalescida_unifica_rajada_concorrente_e_nao_cacheia_sequencial() {
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::{mpsc, watch};

        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg = crate::config::Config {
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 5,
            prazo_abrir_s: 10,
            token: Vec::new(),
            origens_permitidas: Vec::new(),
            limites: crate::config::Limites::default(),
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: crate::retencao::Retencao::default(),
            pasta_ativos: None,
            raiz_areas: None,
            raizes_proibidas_extras: Vec::new(),
            area_padrao: None,
            area: Vec::new(),
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            instalacao: Default::default(),
            gasto: Default::default(),
            distribuicao: Default::default(),
            permitir_token_pessoa_teste: false,
            cadernos: Default::default(),
        };
        let srv = Srv::novo(cfg).expect("Srv::novo");

        let (tx_saida, mut rx_saida) = mpsc::unbounded_channel::<Saida>();
        let (_tx_fechada, rx_fechada) = watch::channel(false);
        let con = Arc::new(crate::Conexao {
            no: "no-0G0bCwSIUt2PVpQk".to_owned(),
            geracao: 1,
            saida: tx_saida,
            pendentes: std::sync::Mutex::new(std::collections::HashMap::new()),
            fechada: rx_fechada,
            compativel: true,
        });
        travar(&srv.conexoes).insert("no-0G0bCwSIUt2PVpQk".to_owned(), con.clone());

        let envios_claude = Arc::new(AtomicUsize::new(0));
        let envios_codex = Arc::new(AtomicUsize::new(0));
        let con_bg = con.clone();
        let ec = envios_claude.clone();
        let ex = envios_codex.clone();
        let responder = tokio::spawn(async move {
            while let Some(Saida::Texto(txt)) = rx_saida.recv().await {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v["nome"] == "agente.sondar" {
                    let ag = v["dados"]["agente"].as_str().unwrap_or_default().to_owned();
                    let n = if ag == "claude" {
                        ec.fetch_add(1, Ordering::SeqCst) + 1
                    } else {
                        ex.fetch_add(1, Ordering::SeqCst) + 1
                    };
                    let id = v["id"].as_str().unwrap().to_owned();
                    let con_r = con_bg.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                        if let Some(p) = travar(&con_r.pendentes).remove(&id) {
                            let _ = p.resposta.send(json!({
                                "v": 1,
                                "tipo": "resposta",
                                "id": id,
                                "ok": true,
                                "resultado": {"agente": ag, "instalado": true, "rodada": n}
                            }));
                        }
                    });
                }
            }
        });

        // 4 chamadas concorrentes para (no, claude) + 1 concorrente para (no, codex).
        let (r1, r2, r3, r4, rx) = tokio::join!(
            sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "claude"),
            sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "claude"),
            sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "claude"),
            sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "claude"),
            sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "codex"),
        );
        for r in [&r1, &r2, &r3, &r4] {
            let v = r.as_ref().expect("sonda claude ok");
            assert_eq!(v["resultado"]["agente"], "claude");
            assert_eq!(v["resultado"]["rodada"], 1);
        }
        assert_eq!(rx.expect("sonda codex ok")["resultado"]["agente"], "codex");
        assert_eq!(
            envios_claude.load(Ordering::SeqCst),
            1,
            "rajada de 4 sondagens simultâneas deve enviar apenas 1 comando ao nó"
        );
        assert_eq!(envios_codex.load(Ordering::SeqCst), 1);
        assert!(
            travar(&srv.sondas_em_voo).is_empty(),
            "tabela sondas_em_voo deve ficar vazia após término"
        );

        // Chamada sequencial posterior deve sondar ao vivo de novo (sem cache obsoleto).
        let r5 = sondar_coalescida(&srv, "no-0G0bCwSIUt2PVpQk", "claude")
            .await
            .expect("2ª sonda sequencial ok");
        assert_eq!(r5["resultado"]["rodada"], 2);
        assert_eq!(envios_claude.load(Ordering::SeqCst), 2);
        assert!(travar(&srv.sondas_em_voo).is_empty());

        responder.abort();
    }

    #[test]
    fn resumo_conteudo_abertura_ignora_rotacao_automatica_de_perfil() {
        let base = json!({
            "agente": "claude",
            "pasta": "/srv/corppane/areas/trabalho/produtos/exemplo",
            "modo": {"classe": "sem_permissao"},
            "perfil": "c10-ct_conta_a",
        });
        let rotacionado = json!({
            "agente": "claude",
            "pasta": "/srv/corppane/areas/trabalho/produtos/exemplo",
            "modo": {"classe": "sem_permissao"},
            "perfil": "c10-ct_conta_b",
        });
        // Sem perfil/conta explícitos: rotação automática mantém o mesmo resumo.
        let r_a = resumo_conteudo_abertura("no-1", &base, None, None, Some("trabalho"), None, None, None, None);
        let r_b = resumo_conteudo_abertura("no-1", &rotacionado, None, None, Some("trabalho"), None, None, None, None);
        assert_eq!(r_a, r_b);

        // Com perfil explícito divergente: continua gerando resumo diferente (409).
        let r_exp_a = resumo_conteudo_abertura("no-1", &base, None, Some("c10-ct_conta_a"), Some("trabalho"), None, None, None, None);
        let r_exp_b = resumo_conteudo_abertura("no-1", &rotacionado, None, Some("c10-ct_conta_b"), Some("trabalho"), None, None, None, None);
        assert_ne!(r_exp_a, r_exp_b);

        // Com conta_id explícita divergente: continua gerando resumo diferente (409).
        let r_cid_a = resumo_conteudo_abertura("no-1", &base, Some("ct_a"), None, Some("trabalho"), None, None, None, None);
        let r_cid_b = resumo_conteudo_abertura("no-1", &rotacionado, Some("ct_b"), None, Some("trabalho"), None, None, None, None);
        assert_ne!(r_cid_a, r_cid_b);

        // Com nó divergente: continua gerando resumo diferente (409).
        let r_no2 = resumo_conteudo_abertura("no-2", &base, None, None, Some("trabalho"), None, None, None, None);
        assert_ne!(r_a, r_no2);
    }
}
