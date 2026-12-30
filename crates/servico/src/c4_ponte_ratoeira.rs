//! , etapa 4: `/_ratoeira/*` no host da hospedagem por caminho, para os apps escritos para o
//! contrato de apps da Ratoeira (`APPS.md`, seção "Tela") rodarem sem mudar nada.
//!
//! - `GET`/`HEAD /_ratoeira/app.js`: a ponte `window.ratoeira`, escrita aqui a partir do contrato
//!   documentado (não é cópia do script da Ratoeira). Fala com o portal pela lista fechada de
//!   mensagens do palco (`apps-palco.js`, CM-22.5): `tela` → `nucleo:tela`, a altura →
//!   `nucleo:altura`, e ouve `nucleo:tema` e `nucleo:terminou` (`aoTerminar`), sempre com a
//!   origem exata do portal. As funções que dependem do chat da Ratoeira (`chat.nova`,
//!   `chat.escrever`, `chat.abrir`, `conversas.permitir`) existem, mas não fazem nada e devolvem
//!   `false`/`null` (`ratoeira.chat.disponivel === false`), e as listas `chat.opcoes` e
//!   `chat.opcoesAbrir` vêm vazias, que é como a ponte antiga da Ratoeira avisa que não leva opção.
//! - Rotas da Ratoeira que exigem o portal dela (chat, conversas, MCP, entrar): `501
//!   hospedagem.ponte_ratoeira_indisponivel`, com o nome da rota no corpo.
//! - O resto de `/_ratoeira/*`: `404`.
//! - Etapa 5: `POST /_ratoeira/aviso` fora do host por caminho, só de processo desta
//!   máquina no laço (`RATOEIRA_URL=http://127.0.0.1:<porta do servico>`, [`pedido_do_laco`]),
//!   no contrato da Ratoeira (`x-ratoeira-app`, `x-ratoeira-assinatura` com o HMAC do corpo cru,
//!   `em` em ±5 min, o mesmo corpo uma vez só), traduzido para a entrega do
//!   `POST /api/v1/apps/{app}/avisos` (`c6_avisos::entregar_aviso_app`). Pelo endereço público,
//!   `404`; no host por caminho, o `501` de cima.
//!
//! Nada aqui lê cookie nem sessão: são arquivos públicos, sem segredo, iguais para todos os apps
//! do host.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use nucleo_subir::c4::dominios_e_proxy::{ClasseRotaCsp, gerar_cabecalhos_seguros};

use std::sync::Arc;

use axum::http::HeaderMap;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    AVISO_APP_MAX_DESTINATARIOS, DestinoAvisoApp, DestinoListaPessoas, DestinoPorPapelApp,
    PayloadAvisoApp,
};
use serde::Deserialize;
use serde_json::Value;

use crate::Srv;
use crate::api::ErroApi;
use crate::i2_comum::erro_c4;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Par, ViaPar};

/// A ponte `window.ratoeira` para o host por caminho. `__PORTAL__` vira a origem do portal (JSON).
pub(crate) const APP_JS_RATOEIRA: &str = r#"(function(){"use strict";
if(window.ratoeira)return;
var PORTAL=__PORTAL__;
var embutido=window.parent!==window;
var raiz=document.documentElement;
function mandar(m){if(embutido&&PORTAL){try{window.parent.postMessage(m,PORTAL);}catch(e){}}}
function corta(v,n){return v==null?null:String(v).slice(0,n);}
function doSistema(){try{return window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"escuro":"claro";}catch(e){return "claro";}}
function baseApp(){var seg=(location.pathname||"").split("/")[1]||"";return /^[a-z0-9][a-z0-9-]{0,62}$/.test(seg)?"/"+seg:"";}
function postPonte(c,b){return fetch(baseApp()+c,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}).then(function(r){return r.json();});}
var tema=doSistema();
raiz.setAttribute("data-ratoeira-tema",tema);
var aoTerminar=[],aoMudarTema=[];
function chamar(l,a){for(var i=0;i<l.length;i++){try{l[i](a);}catch(e){}}}
window.addEventListener("message",function(e){
if(!embutido||e.origin!==PORTAL||e.source!==window.parent||!e.data||typeof e.data.tipo!=="string")return;
if(e.data.tipo==="nucleo:terminou"){chamar(aoTerminar);return;}
if(e.data.tipo==="nucleo:tema"){var t=e.data.tema==="escuro"?"escuro":e.data.tema==="claro"?"claro":e.data.tema==="sistema"?doSistema():null;
if(t&&t!==tema){tema=t;raiz.setAttribute("data-ratoeira-tema",tema);chamar(aoMudarTema,tema);}}
});
var tela={titulo:null,detalhe:null};
function tituloDaPagina(){var t=document.title.split(" · ");return t.length>1?t.slice(0,-1).join(" · "):document.title;}
function avisarTela(){mandar({tipo:"nucleo:tela",titulo:corta(tela.titulo||tituloDaPagina(),120),detalhe:corta(tela.detalhe,140)});}
function rotearChat(texto,opts,nova){var b=Object.assign({},opts||{},{texto:String(texto||""),nova_conversa:!!nova});return postPonte("/_nucleo/ponte/rotear",b);}
function abrirChat(id){if(typeof id==="string"&&id){mandar({tipo:"nucleo:abrir_sessao",sessao:id.slice(0,128)});return true;}return false;}
window.ratoeira={
embutido:embutido,
get tema(){return tema;},
aoMudarTema:function(fn){if(typeof fn==="function")aoMudarTema.push(fn);},
tela:function(t){t=t||{};if("titulo" in t)tela.titulo=t.titulo;if("detalhe" in t)tela.detalhe=t.detalhe;avisarTela();},
chat:{
disponivel:true,
opcoes:[],
opcoesAbrir:[],
nova:function(texto,opts){return rotearChat(texto,opts,true);},
escrever:function(texto,opts){return rotearChat(texto,opts,false);},
abrir:abrirChat,
status:function(id){return fetch(baseApp()+"/_nucleo/ponte/rotear/"+encodeURIComponent(String(id)),{credentials:"same-origin"}).then(function(r){return r.json();});}
},
aoTerminar:function(fn){if(typeof fn==="function")aoTerminar.push(fn);},
conversas:{
permitir:function(){var seg=(location.pathname||"").split("/")[1]||"";if(PORTAL&&seg){window.open(PORTAL+"/apps?consentir="+encodeURIComponent(seg),"_blank","noopener");}return true;},
listar:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"listar"}));},
ler:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"ler"}));},
mandar:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"mandar"}));},
esperar:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"esperar"}));},
parar:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"parar"}));},
visibilidade:function(opts){return postPonte("/_nucleo/ponte/conversas",Object.assign({},opts||{},{acao:"visibilidade"}));}
}
};
avisarTela();
var pS=history.pushState,rS=history.replaceState;
history.pushState=function(){var r=pS.apply(this,arguments);avisarTela();return r;};
history.replaceState=function(){var r=rS.apply(this,arguments);avisarTela();return r;};
window.addEventListener("popstate",avisarTela);window.addEventListener("hashchange",avisarTela);
if(embutido)window.addEventListener("DOMContentLoaded",function(){
function medir(){mandar({tipo:"nucleo:altura",px:Math.ceil(document.body.getBoundingClientRect().height)});}
medir();try{new ResizeObserver(medir).observe(document.body);}catch(e){}
});
})();
"#;

/// Rotas de `/_ratoeira/*` que só existem com o portal da Ratoeira (chat, conversas, MCP, login e
/// API do portal): no host por caminho respondem `501` com código próprio. `/aviso` e
/// `/conversas/*` vão do servidor do app para `RATOEIRA_URL`, não para este host (o aviso o
/// núcleo atende no laço, [`atender_laco`]); `/api/*` é API do portal chamada pelo navegador.
/// `tema.css` e as fontes ficam `404`: o app cai na fonte e nas cores próprias.
pub(crate) const ROTAS_RATOEIRA_SEM_PORTAL: &[&str] =
    &["/aviso", "/conversas", "/mcp", "/entrar", "/sair", "/api"];

fn com_cabecalhos(mut r: Response, classe: &ClasseRotaCsp) -> Result<Response, ErroApi> {
    let c = gerar_cabecalhos_seguros(classe).map_err(erro_c4)?;
    for (k, v) in &c.cabecalhos {
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(v),
        ) {
            r.headers_mut().insert(n, val);
        }
    }
    Ok(r)
}

/// Atende `/_ratoeira<resto>` no host por caminho. `portal` é o FQDN do portal, se gravado.
pub(crate) fn atender(
    metodo: &Method,
    resto: &str,
    portal: Option<&str>,
) -> Result<Response, ErroApi> {
    if resto == "/app.js" {
        if !matches!(*metodo, Method::GET | Method::HEAD) {
            let mut r = ErroApi::novo(405, "pedido.metodo", "Só GET.", false).into_response();
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Ok(r);
        }
        let origem = portal.map(|p| format!("https://{p}"));
        let literal = serde_json::to_string(&origem)
            .map_err(|_| ErroApi::interno("ponte ratoeira: origem do portal"))?;
        let js = APP_JS_RATOEIRA.replacen("__PORTAL__", &literal, 1);
        let corpo = if *metodo == Method::HEAD {
            Body::empty()
        } else {
            Body::from(js)
        };
        let mut r = Response::new(corpo);
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/javascript; charset=utf-8"),
        );
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return com_cabecalhos(r, &ClasseRotaCsp::AtivosPonte);
    }
    let rota = resto.split('?').next().unwrap_or_default();
    if ROTAS_RATOEIRA_SEM_PORTAL
        .iter()
        .any(|p| rota == *p || rota.starts_with(&format!("{p}/")))
    {
        let mut e = ErroApi::novo(
            501,
            "hospedagem.ponte_ratoeira_indisponivel",
            &format!(
                "/_ratoeira{rota} depende do portal da Ratoeira e não existe na hospedagem por caminho."
            ),
            false,
        );
        e.detalhes = Some(Box::new(
            serde_json::json!({ "rota": format!("/_ratoeira{rota}") }),
        ));
        return Ok(e.into_response());
    }
    let mut r =
        ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false).into_response();
    *r.status_mut() = StatusCode::NOT_FOUND;
    Ok(r)
}

// ------------------------------------------------- POST /_ratoeira/aviso no laço local

/// Cabeçalhos que só um proxy (a borda, um túnel) põe: com qualquer um deles o pedido não é do
/// laço local, mesmo chegando por `127.0.0.1`.
const CABECALHOS_DE_PROXY: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "cf-connecting-ip",
    "cf-ray",
    "cdn-loop",
    "true-client-ip",
];

/// O pedido veio de um processo desta máquina direto no laço (`RATOEIRA_URL=http://127.0.0.1:<porta>`):
/// TCP (nunca o soquete do proxy da borda), par de loopback, um `Host` só e de loopback, e nenhum
/// cabeçalho de proxy.
pub(crate) fn pedido_do_laco(par: &Par, cab: &HeaderMap) -> bool {
    if par.1 != ViaPar::Tcp
        || !nucleo_equipe::c3::middleware_e_ip::normalizar_ip(par.0.ip()).is_loopback()
    {
        return false;
    }
    let mut hosts = cab.get_all(header::HOST).iter();
    let host_ok = matches!(
        (hosts.next(), hosts.next()),
        (Some(v), None) if v
            .to_str()
            .ok()
            .and_then(crate::c4_ponte::host_normalizado)
            .is_some_and(|h| crate::c4_ponte::host_loopback(&h))
    );
    host_ok && !CABECALHOS_DE_PROXY.iter().any(|n| cab.contains_key(*n))
}

/// Corpo do aviso no contrato da Ratoeira (`APPS.md`, "Avisar no sino").
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AvisoRatoeira {
    para: Value,
    texto: String,
    #[serde(default)]
    detalhe: Option<String>,
    #[serde(default)]
    grave: bool,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    chave: Option<String>,
    em: i64,
}

/// `para`: um e-mail, uma lista de e-mails ou `{"papel": "<papel no app>"}`.
#[derive(Debug, PartialEq, Eq)]
enum ParaRatoeira {
    Emails(Vec<String>),
    Papel(String),
}

fn ler_para(v: &Value) -> Option<ParaRatoeira> {
    match v {
        Value::String(e) => Some(ParaRatoeira::Emails(vec![e.trim().to_owned()])),
        Value::Array(a) => {
            let lista: Option<Vec<String>> = a
                .iter()
                .map(|x| x.as_str().map(|e| e.trim().to_owned()))
                .collect();
            let mut lista = lista?;
            lista.dedup();
            (!lista.is_empty() && lista.len() <= AVISO_APP_MAX_DESTINATARIOS)
                .then_some(ParaRatoeira::Emails(lista))
        }
        Value::Object(o) if o.len() == 1 => o
            .get("papel")?
            .as_str()
            .map(|p| ParaRatoeira::Papel(p.to_owned())),
        _ => None,
    }
}

fn email_plausivel(e: &str) -> bool {
    e.len() <= 254 && e.contains('@') && !e.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `x-ratoeira-assinatura` = base64url sem `=` do HMAC-SHA256 do corpo cru com o segredo do app,
/// comparado em tempo constante. Segredo curto (< 32 bytes) nunca confere.
pub(crate) fn assinatura_ratoeira_confere(segredo: &[u8], corpo: &[u8], assinatura: &str) -> bool {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let Ok(esperada) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(assinatura.trim())
    else {
        return false;
    };
    let Ok(mut m) = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(segredo) else {
        return false;
    };
    m.update(corpo);
    m.verify_slice(&esperada).is_ok() & (segredo.len() >= 32)
}

/// Nonce do aviso da Ratoeira: o mesmo corpo só passa uma vez (`apps_avisos_nonces`, 64 hex).
fn nonce_aviso_ratoeira(app: &str, corpo: &[u8]) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(b"ratoeira-aviso\n");
    h.update(app.as_bytes());
    h.update(b"\n");
    h.update(corpo);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn falha_ratoeira() -> ErroApi {
    crate::c6_avisos::falha_assinatura_app()
}

/// Pessoa da conta ativa com este e-mail (sem diferenciar maiúscula). `None` sem conta, conta
/// inativa ou e-mail repetido.
async fn pessoa_do_email(nucleo: &NucleoDominio, email: &str) -> Result<Option<String>, ErroApi> {
    let pessoas: Vec<String> = sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas WHERE email = ?1 COLLATE NOCASE AND estado = 'ativa' LIMIT 2",
    )
    .bind(email)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ponte ratoeira: e-mail do aviso: {e}")))?;
    Ok(match pessoas.as_slice() {
        [p] => Some(p.clone()),
        _ => None,
    })
}

async fn email_da_pessoa(nucleo: &NucleoDominio, pessoa: &str) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar("SELECT email FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ponte ratoeira: e-mail do aviso: {e}")))
}

/// `POST /_ratoeira/aviso` no contrato da Ratoeira, traduzido para a entrega do
/// `POST /api/v1/apps/{app}/avisos` (`C4-26`, `c6_avisos`). Ordem: baldes por IP e global →
/// `x-ratoeira-app` → segredo do app → assinatura do corpo cru (tempo constante, app `no_ar`) →
/// corpo (`em` em ±5 min) → destinatários com acesso → nonce do corpo (`409` repetido, `429` teto
/// de 60/h) → emissão. Resposta da Ratoeira: `{"avisados": [e-mails], "ignorados": [e-mails]}`.
async fn aviso_ratoeira(
    srv: &Arc<Srv>,
    ip: std::net::IpAddr,
    cab: &HeaderMap,
    corpo: &[u8],
) -> Result<Response, ErroApi> {
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    crate::c6_avisos::contar_tentativa_aviso_app(srv, ip)?;
    let app = cab
        .get("x-ratoeira-app")
        .and_then(|v| v.to_str().ok())
        .map(|a| a.trim().trim_start_matches('/').to_owned())
        .unwrap_or_default();
    let assinatura = cab
        .get("x-ratoeira-assinatura")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if app.is_empty() || app.len() > 32 || assinatura.is_empty() {
        return Err(falha_ratoeira());
    }
    let segredo = crate::c6_avisos::segredo_do_app(nucleo, &app).await?;
    let confere = match &segredo {
        Some((claro, no_ar)) => {
            assinatura_ratoeira_confere(claro.as_bytes(), corpo, assinatura) & *no_ar
        }
        None => {
            let _ = assinatura_ratoeira_confere(&[0x5a; 32], corpo, assinatura);
            false
        }
    };
    let (true, Some((claro, _))) = (confere, segredo) else {
        return Err(falha_ratoeira());
    };
    let aviso: AvisoRatoeira = serde_json::from_slice(corpo).map_err(|_| {
        ErroApi::novo(
            400,
            "app.aviso_payload_invalido",
            "Corpo do aviso inválido ou com campos desconhecidos.",
            false,
        )
    })?;
    if crate::util::agora_unix().abs_diff(aviso.em) > 300 {
        return Err(falha_ratoeira());
    }
    let Some(para) = ler_para(&aviso.para) else {
        return Err(ErroApi::novo(
            400,
            "app.aviso_destino_invalido",
            "para: um e-mail, uma lista de 1 a 50 e-mails ou {\"papel\": \"...\"}.",
            false,
        ));
    };
    let mut pedidos: Vec<String> = Vec::new();
    let mut ignorados: Vec<String> = Vec::new();
    let destino = match para {
        ParaRatoeira::Emails(emails) => {
            let mut pessoas = Vec::new();
            for e in emails {
                let pessoa = if email_plausivel(&e) {
                    pessoa_do_email(nucleo, &e).await?
                } else {
                    None
                };
                match pessoa {
                    Some(p) => {
                        pessoas.push(p);
                        pedidos.push(e);
                    }
                    None => ignorados.push(e),
                }
            }
            if pessoas.is_empty() {
                return Ok(resposta_ratoeira(&[], &ignorados));
            }
            DestinoAvisoApp::ListaPessoas(DestinoListaPessoas { pessoas })
        }
        ParaRatoeira::Papel(papel_app) => {
            DestinoAvisoApp::PorPapelApp(DestinoPorPapelApp { papel_app })
        }
    };
    let payload = PayloadAvisoApp {
        destino,
        titulo: aviso.texto,
        detalhe: aviso.detalhe.unwrap_or_default(),
        grave: aviso.grave,
        caminho_app: aviso.caminho,
        assunto_id: aviso.chave,
    };
    crate::c6_avisos::validar_payload_app(&payload)?;
    let destinatarios =
        crate::c6_avisos::destinatarios_autorizados(nucleo, &app, &payload.destino).await?;
    let nonce = nonce_aviso_ratoeira(&app, corpo);
    let agora = crate::util::agora_unix();
    let entregues = match crate::c6_avisos::entregar_aviso_app(
        srv,
        nucleo,
        &app,
        &payload,
        destinatarios,
        &nonce,
        claro,
        agora,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let mut avisados = Vec::new();
    for p in &entregues {
        if let Some(e) = email_da_pessoa(nucleo, p).await? {
            avisados.push(e);
        }
    }
    // Pedido por e-mail: quem foi pedido e não recebeu (sem papel no app agora) volta em
    // `ignorados`, com o e-mail como veio.
    for e in pedidos {
        if !avisados.iter().any(|a| a.eq_ignore_ascii_case(&e)) {
            ignorados.push(e);
        }
    }
    Ok(resposta_ratoeira(&avisados, &ignorados))
}

fn resposta_ratoeira(avisados: &[String], ignorados: &[String]) -> Response {
    let mut r = axum::Json(serde_json::json!({ "avisados": avisados, "ignorados": ignorados }))
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `/_ratoeira/*` fora do host por caminho (portal e laço). Aceita `POST /_ratoeira/aviso`,
/// `POST /_ratoeira/rotear`, `POST /_ratoeira/conversas` e `POST /_ratoeira/texto`, sempre só em
/// [`pedido_do_laco`]; pelo endereço público, `404` (como na Ratoeira).
pub(crate) async fn atender_laco(
    srv: &Arc<Srv>,
    par: &Par,
    req: axum::extract::Request,
) -> Response {
    let nao_achou = || {
        ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false).into_response()
    };
    let caminho = req.uri().path().to_owned();
    if !matches!(
        caminho.as_str(),
        "/_ratoeira/aviso" | "/_ratoeira/rotear" | "/_ratoeira/conversas" | "/_ratoeira/texto"
    ) || !pedido_do_laco(par, req.headers())
    {
        return nao_achou();
    }
    if *req.method() != Method::POST {
        let mut r = ErroApi::novo(405, "pedido.metodo", "Só POST.", false).into_response();
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return r;
    }
    let (partes, corpo) = req.into_parts();
    let limite = match caminho.as_str() {
        "/_ratoeira/aviso" => crate::c6_avisos::LIMITE_CORPO_AVISO_APP_BYTES,
        "/_ratoeira/texto" => crate::c4_roteador::LIMITE_CORPO_TEXTO_APP_BYTES,
        _ => crate::c4_roteador::LIMITE_CORPO_ROTEADOR_APP_BYTES,
    };
    let Ok(corpo) = axum::body::to_bytes(corpo, limite).await else {
        return ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
            false,
        )
        .into_response();
    };
    let ip = nucleo_equipe::c3::middleware_e_ip::normalizar_ip(par.0.ip());
    let res = match caminho.as_str() {
        "/_ratoeira/aviso" => aviso_ratoeira(srv, ip, &partes.headers, &corpo).await,
        "/_ratoeira/rotear" => rotear_ratoeira(srv, ip, &partes.headers, &corpo).await,
        "/_ratoeira/conversas" => conversas_ratoeira(srv, ip, &partes.headers, &corpo).await,
        "/_ratoeira/texto" => texto_ratoeira(srv, ip, &partes.headers, &corpo).await,
        _ => return nao_achou(),
    };
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn autenticar_laco_roteador(
    srv: &Arc<Srv>,
    ip: std::net::IpAddr,
    cab: &HeaderMap,
    corpo: &[u8],
    prefixo_nonce: &str,
) -> Result<(Arc<NucleoDominio>, String, String), ErroApi> {
    let Some(nucleo) = srv.nucleo().cloned() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    crate::c4_roteador::contar_tentativa_roteador_app(srv, ip)?;
    let app = cab
        .get("x-ratoeira-app")
        .and_then(|v| v.to_str().ok())
        .map(|a| a.trim().trim_start_matches('/').to_owned())
        .unwrap_or_default();
    let assinatura = cab
        .get("x-ratoeira-assinatura")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if app.is_empty() || app.len() > 64 || assinatura.is_empty() {
        return Err(falha_ratoeira());
    }
    let segredo = crate::c6_avisos::segredo_do_app(&nucleo, &app).await?;
    let confere = match &segredo {
        Some((claro, no_ar)) => {
            assinatura_ratoeira_confere(claro.as_bytes(), corpo, assinatura) & *no_ar
        }
        None => {
            let _ = assinatura_ratoeira_confere(&[0x5a; 32], corpo, assinatura);
            false
        }
    };
    if !confere {
        return Err(falha_ratoeira());
    }
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(prefixo_nonce.as_bytes());
    h.update(b"\n");
    h.update(app.as_bytes());
    h.update(b"\n");
    h.update(corpo);
    let nonce: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((nucleo, app, nonce))
}

async fn rotear_ratoeira(
    srv: &Arc<Srv>,
    ip: std::net::IpAddr,
    cab: &HeaderMap,
    corpo: &[u8],
) -> Result<Response, ErroApi> {
    let (nucleo, app, nonce) =
        autenticar_laco_roteador(srv, ip, cab, corpo, "ratoeira-rotear").await?;
    let entrada: crate::c4_roteador::EntradaRotearApp = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido ou com campos desconhecidos."))?;
    let Some(em) = entrada.em else {
        return Err(falha_ratoeira());
    };
    if crate::util::agora_unix().abs_diff(em) > 300 {
        return Err(falha_ratoeira());
    }
    let pessoa = crate::c4_roteador::resolver_pessoa_alvo(
        &nucleo,
        entrada.pessoa.as_deref(),
        entrada.email.as_deref(),
    )
    .await?;
    crate::c4_roteador::registrar_nonce_roteador_app(
        nucleo.pool_nucleo(),
        &app,
        &nonce,
        crate::util::agora_unix(),
    )
    .await?;
    let (st, val) = crate::c4_roteador::executar_rotear_app(
        srv,
        &nucleo,
        &app,
        &pessoa,
        "ratoeira_laco",
        &entrada,
    )
    .await?;
    let mut r = (st, axum::Json(val)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn conversas_ratoeira(
    srv: &Arc<Srv>,
    ip: std::net::IpAddr,
    cab: &HeaderMap,
    corpo: &[u8],
) -> Result<Response, ErroApi> {
    let (nucleo, app, nonce) =
        autenticar_laco_roteador(srv, ip, cab, corpo, "ratoeira-conversas").await?;
    let entrada: crate::c4_roteador::EntradaConversasApp = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido ou com campos desconhecidos."))?;
    let Some(em) = entrada.em else {
        return Err(falha_ratoeira());
    };
    if crate::util::agora_unix().abs_diff(em) > 300 {
        return Err(falha_ratoeira());
    }
    let pessoa = crate::c4_roteador::resolver_pessoa_alvo(
        &nucleo,
        entrada.pessoa.as_deref(),
        entrada.email.as_deref(),
    )
    .await?;
    crate::c4_roteador::registrar_nonce_roteador_app(
        nucleo.pool_nucleo(),
        &app,
        &nonce,
        crate::util::agora_unix(),
    )
    .await?;
    let (st, val) = crate::c4_roteador::executar_conversas_app(
        srv,
        &nucleo,
        &app,
        &pessoa,
        "ratoeira_laco",
        &entrada,
    )
    .await?;
    let mut r = (st, axum::Json(val)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn texto_ratoeira(
    srv: &Arc<Srv>,
    ip: std::net::IpAddr,
    cab: &HeaderMap,
    corpo: &[u8],
) -> Result<Response, ErroApi> {
    let (nucleo, app, nonce) =
        autenticar_laco_roteador(srv, ip, cab, corpo, "ratoeira-texto").await?;
    let entrada: crate::c4_roteador::EntradaTextoApp = serde_json::from_slice(corpo)
        .map_err(|_| ErroApi::invalido("Corpo JSON inválido ou com campos desconhecidos."))?;
    let Some(em) = entrada.em else {
        return Err(falha_ratoeira());
    };
    if crate::util::agora_unix().abs_diff(em) > 300 {
        return Err(falha_ratoeira());
    }
    let pessoa = crate::c4_roteador::resolver_pessoa_alvo(
        &nucleo,
        entrada.pessoa.as_deref(),
        entrada.email.as_deref(),
    )
    .await?;
    crate::c4_roteador::registrar_nonce_texto_app(
        nucleo.pool_nucleo(),
        &app,
        &nonce,
        crate::util::agora_unix(),
    )
    .await?;
    let (st, val) = crate::c4_roteador::executar_texto_app(
        srv,
        &nucleo,
        &app,
        &pessoa,
        "ratoeira_laco",
        &entrada,
    )
    .await?;
    let mut r = (st, axum::Json(val)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn app_js_leva_a_origem_do_portal_e_a_api_inteira() {
        let r = atender(&Method::GET, "/app.js", Some("portal.exemplo.invalid"));
        let r = r.ok().map(|r| r.status());
        assert_eq!(r, Some(StatusCode::OK));
        let js = APP_JS_RATOEIRA.replacen("__PORTAL__", "\"https://portal.exemplo.invalid\"", 1);
        for parte in [
            "window.ratoeira=",
            "aoTerminar:",
            "aoMudarTema:",
            "tela:function",
            "disponivel:true",
            "rotearChat(texto,opts,true)",
            "rotearChat(texto,opts,false)",
            "abrir:abrirChat",
            "permitir:function",
            "\"nucleo:tela\"",
            "\"nucleo:altura\"",
            "\"nucleo:terminou\"",
            "\"nucleo:tema\"",
            "\"nucleo:abrir_sessao\"",
            "e.origin!==PORTAL",
            "data-ratoeira-tema",
        ] {
            assert!(js.contains(parte), "{parte}");
        }
        assert!(!js.contains("__PORTAL__"));
    }

    #[test]
    fn rotas_do_portal_da_ratoeira_dao_501_e_o_resto_404() {
        for rota in [
            "/aviso",
            "/conversas",
            "/conversas/deixar?app=/x",
            "/conversas/ultimo-turno",
            "/mcp/x",
            "/entrar",
            "/api/espacos",
        ] {
            let r = atender(&Method::POST, rota, None).ok().map(|r| r.status());
            assert_eq!(r, Some(StatusCode::NOT_IMPLEMENTED), "{rota}");
        }
        for rota in [
            "/qualquer",
            "/app.jsx",
            "/avisos",
            "/tema.css",
            "/geist.woff2",
            "/apix",
        ] {
            let r = atender(&Method::GET, rota, None).ok().map(|r| r.status());
            assert_eq!(r, Some(StatusCode::NOT_FOUND), "{rota}");
        }
        let r = atender(&Method::POST, "/app.js", None)
            .ok()
            .map(|r| r.status());
        assert_eq!(r, Some(StatusCode::METHOD_NOT_ALLOWED));
    }
}
